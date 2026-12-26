// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 0 P0.1 Unit & Integration Test Suite:
//   - Idempotent PG migration 005-execution-policy-and-tenants.sql verification
//   - Account Vault Store executionPolicy / tenantId / productId & least-privilege default perms
//   - Gateway cloud_only hard interception on /api/workspaces/accounts/:id/local/* & /api/sync/pull-profile
//   - hybrid / local_sync pass-through verification
//   - /api/health product & executionPolicy reporting (options + env vars)
//   - Raw secret reveal blocking under cloud_only & CLOUD_ALLOW_RAW_SECRET_REVEAL=0
//
// SAFETY GUARANTEES (AGENTS.md):
//   - NEVER connects to or touches production PostgreSQL, /opt/camoufox-cloud, or ~/.local/state.
//   - All HTTP servers bind strictly to 127.0.0.1 ephemeral ports and clean up temp dirs in finally/after.

process.env.PING0_GATE = 'off';

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { VAULT_ERROR_CODES } from '../ops/cloud-server/account-vault-contract.mjs';
import { generateKekRing } from '../ops/cloud-server/account-vault-crypto.mjs';
import { createAccountVaultBlobStore } from '../ops/cloud-server/account-vault-blobs.mjs';
import {
    VAULT_EXECUTION_POLICIES,
    VAULT_MIGRATION_FILES,
    createAccountVaultStore
} from '../ops/cloud-server/account-vault-store.mjs';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const MIGRATION_005_PATH = path.join(
    REPO_ROOT,
    'ops',
    'cloud-server',
    'migrations',
    '005-execution-policy-and-tenants.sql'
);

const trackedTempDirs = new Set();

function makeTempDir(prefix = 'cfx-p01-policy-') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    trackedTempDirs.add(dir);
    return dir;
}

test.after(() => {
    for (const dir of [...trackedTempDirs]) {
        try {
            fs.rmSync(dir, { recursive: true, force: true });
        } catch {
            // best-effort
        }
        trackedTempDirs.delete(dir);
    }
});

function cloneVal(val) {
    if (val === null || val === undefined) return val;
    if (Buffer.isBuffer(val)) return Buffer.from(val);
    if (val instanceof Date) return new Date(val.getTime());
    if (Array.isArray(val)) return val.map((item) => cloneVal(item));
    if (typeof val === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(val)) {
            out[k] = cloneVal(v);
        }
        return out;
    }
    return val;
}

function makePgError(message, code) {
    const err = new Error(message);
    err.code = code;
    return err;
}

function makeSampleProfileSpec(deviceId) {
    return {
        id: deviceId,
        profileId: deviceId,
        os: 'windows',
        targetOs: 'windows',
        presetId: 'win-dell-xps13-9340-ultra7-32g',
        window: [1360, 900],
        resolvedLocale: 'en-US',
        resolvedTimezoneId: 'America/New_York',
        country: 'US',
        proxy: {
            server: 'socks5://198.51.100.10:1080',
            username: 'scanner+SN_POLICY',
            password: 'SYNTH_PROXY_PASSWORD_01'
        }
    };
}

function makeSampleStorageState(prefix = 'SYNTH_POLICY_') {
    const exp = Math.floor(Date.now() / 1000) + 86400 * 30;
    return {
        cookies: ['SID', 'HSID', 'SSID', '__Secure-1PSID', '__Secure-3PSID'].map((name, i) => ({
            name,
            value: `${prefix}${i + 1}_${name}`,
            domain: '.google.com',
            path: '/',
            secure: true,
            httpOnly: true,
            expires: exp
        })),
        origins: []
    };
}

// ---------------------------------------------------------------------------
// V5-Aware Deterministic In-Memory PostgreSQL Simulator (001..005)
// ---------------------------------------------------------------------------

function createV5PolicyPgSimulator({
    v1Ready = true,
    v2Ready = true,
    v3Ready = true,
    v4Ready = true,
    v5Ready = true,
    nowFn = () => new Date()
} = {}) {
    const state = {
        v1Ready,
        v2Ready,
        v3Ready,
        v4Ready,
        v5Ready,
        migrationsExecuted: [],
        postProbeSelects: [],
        accounts: [],
        account_credentials: [],
        account_oauth_tokens: [],
        devices: [],
        device_snapshots: [],
        account_leases: [],
        resource_leases: [],
        machine_tokens: [],
        audit_logs: [],
        account_grants: [],
        cloud_stream_sessions: [],
        seq: { audit: 1 }
    };

    async function exec(rawSql, params = []) {
        const norm = String(rawSql || '').replace(/\s+/g, ' ').trim();
        if (norm === 'BEGIN' || norm === 'COMMIT' || norm === 'ROLLBACK') {
            return { rows: [] };
        }
        if (norm === 'SELECT NOW() AS db_now') {
            return { rows: [{ db_now: nowFn() }] };
        }

        // Migration readiness probe (001..005)
        if (norm.includes('to_regclass(') && norm.includes('AS v1_ready')) {
            return {
                rows: [{
                    v1_ready: state.v1Ready,
                    v2_ready: state.v2Ready,
                    v3_ready: state.v3Ready,
                    v4_ready: state.v4Ready,
                    v5_ready: state.v5Ready
                }]
            };
        }

        // Post-probe verification queries
        if (norm.endsWith('LIMIT 0')) {
            state.postProbeSelects.push(norm);
            return { rows: [] };
        }

        // DDL scripts 001..005
        if (norm.includes('CREATE SCHEMA IF NOT EXISTS vault')) {
            state.migrationsExecuted.push('001');
            state.v1Ready = true;
            return { rows: [] };
        }
        if (norm.includes('CREATE TABLE IF NOT EXISTS vault.resource_leases')) {
            state.migrationsExecuted.push('002');
            state.v2Ready = true;
            return { rows: [] };
        }
        if (norm.includes('CREATE TABLE IF NOT EXISTS vault.account_grants')) {
            state.migrationsExecuted.push('003');
            state.v3Ready = true;
            return { rows: [] };
        }
        if (norm.includes('ADD COLUMN IF NOT EXISTS proxy_override_meta_json')) {
            state.migrationsExecuted.push('004');
            state.v4Ready = true;
            return { rows: [] };
        }
        if (
            norm.includes('vault_account_grants_execution_policy_chk')
            || norm.includes('ADD COLUMN execution_policy')
        ) {
            state.migrationsExecuted.push('005');
            if (!state.v5Ready) {
                for (const g of state.account_grants) {
                    if (g.revoked_at === null && !g.execution_policy) {
                        g.execution_policy = 'hybrid';
                    }
                    if (!g.tenant_id) g.tenant_id = 'default';
                    if (!g.product_id) g.product_id = 'platform-studio';
                }
            }
            state.v5Ready = true;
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
            return { rows: [cloneVal(row)] };
        }

        // Accounts
        if (norm.includes('FROM vault.accounts a LEFT JOIN vault.account_oauth_tokens ot')) {
            let rows = state.accounts.map((a) => {
                const effDev = a.primary_device_id
                    ? state.devices.find((d) => d.device_id === a.primary_device_id) || null
                    : state.devices.find((d) => d.account_id === a.id) || null;
                const ls = effDev?.latest_snapshot_id
                    ? state.device_snapshots.find((s) => s.id === effDev.latest_snapshot_id) || null
                    : null;
                const gs = effDev?.good_snapshot_id
                    ? state.device_snapshots.find((s) => s.id === effDev.good_snapshot_id) || null
                    : null;
                const lease = state.account_leases.find((l) => l.account_id === a.id) || null;
                return {
                    ...cloneVal(a),
                    has_password: state.account_credentials.some((c) => c.account_id === a.id && c.cred_type === 'password' && c.is_current),
                    has_2fa: false,
                    has_rt: false,
                    oauth_scope: null,
                    oauth_tier_id: null,
                    oauth_expires_at: null,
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
            const row = {
                id,
                email,
                acct_id: acctId,
                stage,
                last_event: lastEvent,
                gmail_ok: true,
                primary_device_id: null,
                exit_sn: null,
                exit_ip: null,
                exit_org: null,
                exit_city: null,
                exit_country: 'US',
                exit_carrier: null,
                tunnel_lost_since: null,
                recovery_phone_enc: null,
                recovery_phone_iv: null,
                recovery_phone_auth_tag: null,
                recovery_phone_wrapped_dek: null,
                recovery_phone_kek_version: null,
                recovery_phone_mask: null,
                recovery_email: null,
                eligibility: 'ready',
                validation_required: false,
                project_id: null,
                models_count: null,
                risk: null,
                risk_flags: [],
                cooldown_until: null,
                last_checked_at: null,
                tenant_id: 'default',
                product_id: 'platform-studio',
                row_version: 1,
                created_at: nowIso,
                updated_at: nowIso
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
        if (norm.startsWith('UPDATE vault.accounts SET primary_device_id = $2,')) {
            const row = state.accounts.find((a) => a.id === params[0]);
            if (row) {
                row.primary_device_id = params[1];
                row.updated_at = params[2];
            }
            return { rows: [] };
        }

        // Credentials
        if (norm.includes("FROM vault.account_credentials WHERE account_id = $1::uuid AND cred_type = 'password' AND is_current = TRUE")) {
            const row = state.account_credentials.find(
                (c) => c.account_id === params[0] && c.cred_type === 'password' && c.is_current === true
            );
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.includes('FROM vault.account_credentials WHERE account_id = $1::uuid AND cred_type = $2 AND is_current = TRUE')) {
            const row = state.account_credentials.find(
                (c) => c.account_id === params[0] && c.cred_type === params[1] && c.is_current === true
            );
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.includes('FROM vault.account_credentials WHERE account_id = $1::uuid AND cred_type = ANY($2::text[])')) {
            const types = Array.isArray(params[1]) ? params[1] : [];
            const found = state.account_credentials.find(
                (c) => c.account_id === params[0] && types.includes(c.cred_type) && c.is_current === true
            );
            return { rows: found ? [cloneVal(found)] : [] };
        }
        if (norm.startsWith('UPDATE vault.account_credentials SET is_current = FALSE WHERE id = $1::uuid')) {
            const row = state.account_credentials.find((c) => c.id === params[0]);
            if (row) row.is_current = false;
            return { rows: [] };
        }
        if (norm.includes('MAX(version), 0) AS max_v FROM vault.account_credentials')) {
            const maxV = state.account_credentials
                .filter((c) => c.account_id === params[0] && c.cred_type === params[1])
                .reduce((m, c) => Math.max(m, Number(c.version || 0)), 0);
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
                created_at: params[11]
            });
            return { rows: [] };
        }

        // Devices & Snapshots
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
        if (norm.startsWith('SELECT device_id FROM vault.devices WHERE account_id = $1::uuid ORDER BY updated_at DESC LIMIT 1')) {
            const rows = state.devices
                .filter((d) => d.account_id === params[0])
                .sort((a, b) => String(b.updated_at).localeCompare(String(a.updated_at)));
            return { rows: rows[0] ? [{ device_id: rows[0].device_id }] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.devices WHERE account_id = $1::uuid ORDER BY updated_at DESC LIMIT 1')) {
            const rows = state.devices
                .filter((d) => d.account_id === params[0])
                .sort((a, b) => String(b.updated_at).localeCompare(String(a.updated_at)));
            return { rows: rows[0] ? [cloneVal(rows[0])] : [] };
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
                identity_sha256: params[16] || null,
                spec_schema_version: params[17] !== undefined ? Number(params[17]) : 1,
                latest_snapshot_id: null,
                good_snapshot_id: null,
                created_at: params[15],
                updated_at: params[15]
            });
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.devices SET account_id = $2::uuid')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            if (row) {
                row.account_id = params[1];
                row.updated_at = params[2];
            }
            return { rows: [] };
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
                if (params[16]) row.identity_sha256 = params[16];
                if (params[17] !== undefined) row.spec_schema_version = Number(params[17]);
            }
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.devices SET latest_snapshot_id =')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            if (row) {
                row.latest_snapshot_id = params[1];
                row.good_snapshot_id = params[2];
                row.updated_at = params[3];
                if (params[4]) row.identity_sha256 = params[4];
                if (params[5]) row.camoufox_version = params[5];
            }
            return { rows: [] };
        }
        if (norm.includes('MAX(revision), 0) AS max_rev FROM vault.device_snapshots WHERE device_id = $1')) {
            const maxRev = state.device_snapshots
                .filter((s) => s.device_id === params[0])
                .reduce((m, s) => Math.max(m, Number(s.revision || 0)), 0);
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
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('INSERT INTO vault.device_snapshots (')) {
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
                created_at: params[16]
            });
            return { rows: [] };
        }

        // Leases
        if (norm.startsWith('SELECT * FROM vault.account_leases WHERE account_id = $1::uuid')) {
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('INSERT INTO vault.account_leases (')) {
            const [
                accountId, deviceId, tokenHash, fencingToken,
                machineId, hostname, pid, actor, nowIso, expiresIso, uncleanFlag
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
            if (existing) Object.assign(existing, nextRow);
            else state.account_leases.push(nextRow);
            return { rows: [] };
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

        // Resource leases
        if (norm.startsWith('INSERT INTO vault.resource_leases (')) {
            const [key, tokenHash, machineId, hostname, pid, actor, metaJson, nowOrTtl, maybeExpires] = params;
            const usingDbClock = norm.includes('make_interval');
            const nowMs = usingDbClock ? nowFn().getTime() : Date.parse(nowOrTtl);
            const nowIso = new Date(nowMs).toISOString();
            const expiresIso = usingDbClock
                ? new Date(nowMs + Number(nowOrTtl) * 1000).toISOString()
                : maybeExpires;
            const existing = state.resource_leases.find((r) => r.resource_key === key);
            if (existing) {
                if (Date.parse(existing.expires_at) > nowMs) return { rows: [] };
                existing.lease_token_hash = tokenHash;
                existing.fencing_token = Number(existing.fencing_token) + 1;
                existing.holder_machine_id = machineId;
                existing.expires_at = expiresIso;
                return { rows: [{ resource_key: existing.resource_key, fencing_token: existing.fencing_token, expires_at: existing.expires_at, holder_machine_id: existing.holder_machine_id }] };
            }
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
                expires_at: expiresIso
            };
            state.resource_leases.push(created);
            return { rows: [{ resource_key: created.resource_key, fencing_token: created.fencing_token, expires_at: created.expires_at, holder_machine_id: created.holder_machine_id }] };
        }
        if (norm.startsWith('UPDATE vault.resource_leases SET last_heartbeat_at =')) {
            const [key, tokenHash, fencing, machineId, nowOrTtl, maybeExpires] = params;
            const usingDbClock = norm.includes('make_interval');
            const nowMs = usingDbClock ? nowFn().getTime() : Date.parse(nowOrTtl);
            const nowIso = new Date(nowMs).toISOString();
            const expiresIso = usingDbClock
                ? new Date(nowMs + Number(nowOrTtl) * 1000).toISOString()
                : maybeExpires;
            const row = state.resource_leases.find((r) =>
                r.resource_key === key
                && r.lease_token_hash === tokenHash
                && Date.parse(r.expires_at) > nowMs
                && (fencing === null || fencing === undefined || Number(r.fencing_token) === Number(fencing))
                && (machineId === null || machineId === undefined || r.holder_machine_id === machineId)
            );
            if (!row) return { rows: [] };
            row.last_heartbeat_at = nowIso;
            row.expires_at = expiresIso;
            return { rows: [{ resource_key: row.resource_key, fencing_token: row.fencing_token, expires_at: row.expires_at, holder_machine_id: row.holder_machine_id }] };
        }
        if (norm.startsWith('UPDATE vault.resource_leases SET lease_token_hash = $5')) {
            const [key, tokenHash, fencing, machineId, scrubbedHash, pastIso] = params;
            const row = state.resource_leases.find((r) =>
                r.resource_key === key
                && r.lease_token_hash === tokenHash
                && (fencing === null || fencing === undefined || Number(r.fencing_token) === Number(fencing))
                && (machineId === null || machineId === undefined || r.holder_machine_id === machineId)
            );
            if (!row) return { rows: [] };
            row.lease_token_hash = scrubbedHash;
            row.expires_at = pastIso || new Date(0).toISOString();
            return { rows: [{ resource_key: row.resource_key }] };
        }

        // Account Grants (v3 + v4 + v5 execution_policy / tenant_id / product_id)
        if (norm.startsWith('SELECT * FROM vault.account_grants WHERE id = $1::uuid')) {
            const mustBeActive = norm.includes('revoked_at IS NULL');
            const row = state.account_grants.find(
                (g) => g.id === params[0] && (!mustBeActive || g.revoked_at === null)
            );
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.account_grants WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL')) {
            const row = state.account_grants.find(
                (g) => g.user_id === params[0] && g.account_id === params[1] && g.revoked_at === null
            );
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('SELECT proxy_override_meta_json FROM vault.account_grants WHERE account_id = $1::uuid')) {
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.account_grants SET username_snapshot = $2,')) {
            const row = state.account_grants.find((g) => g.id === params[0]);
            if (!row) return { rows: [] };
            row.username_snapshot = params[1];
            row.perms = Array.isArray(params[2]) ? [...params[2]] : [];
            row.execution_mode = params[3];
            row.max_session_minutes = Number(params[4]);
            row.expires_at = params[5];
            row.note = params[6];
            row.granted_by = params[7];
            row.updated_at = params[8];
            row.allow_proxy_geo_mismatch = Boolean(params[9]);
            if (params.length >= 13) {
                row.execution_policy = params[10];
                row.tenant_id = params[11];
                row.product_id = params[12];
            }
            return { rows: [cloneVal(row)] };
        }
        if (norm.startsWith('INSERT INTO vault.account_grants (')) {
            const [
                id, userId, usernameSnapshot, accountId, perms, executionMode,
                maxSessionMinutes, expiresAt, grantedBy, note, nowIso, allowProxyGeoMismatch,
                executionPolicy, tenantId, productId
            ] = params;
            if (state.account_grants.some((g) => g.user_id === userId && g.account_id === accountId && g.revoked_at === null)) {
                throw makePgError('duplicate active account grant', '23505');
            }
            const row = {
                id,
                user_id: userId,
                username_snapshot: usernameSnapshot,
                account_id: accountId,
                perms: Array.isArray(perms) ? [...perms] : [],
                execution_mode: executionMode,
                execution_policy: executionPolicy || 'cloud_only',
                tenant_id: tenantId || 'default',
                product_id: productId || 'platform-studio',
                max_session_minutes: Number(maxSessionMinutes),
                expires_at: expiresAt,
                revoked_at: null,
                revoked_by: null,
                granted_by: grantedBy,
                note,
                allow_proxy_geo_mismatch: Boolean(allowProxyGeoMismatch),
                proxy_override_enc: null,
                proxy_override_meta_json: null,
                proxy_override_kek_version: null,
                proxy_override_updated_at: null,
                proxy_override_updated_by: null,
                created_at: nowIso,
                updated_at: nowIso
            };
            state.account_grants.push(row);
            return { rows: [cloneVal(row)] };
        }
        if (norm.includes('FROM vault.account_grants g JOIN vault.accounts a ON a.id = g.account_id')) {
            if (norm.includes('WHERE g.id = $1::uuid')) {
                const mustBeActive = norm.includes('g.revoked_at IS NULL');
                const g = state.account_grants.find((r) => r.id === params[0] && (!mustBeActive || r.revoked_at === null));
                if (!g) return { rows: [] };
                const a = state.accounts.find((x) => x.id === g.account_id);
                if (!a) return { rows: [] };
                return {
                    rows: [{
                        ...cloneVal(g),
                        email: a.email,
                        acct_id: a.acct_id,
                        stage: a.stage,
                        primary_device_id: a.primary_device_id,
                        exit_sn: a.exit_sn,
                        exit_city: a.exit_city,
                        exit_country: a.exit_country
                    }]
                };
            }
            if (norm.includes('LEFT JOIN LATERAL (')) {
                const [userId, nowIso] = params;
                const nowMs = Date.parse(nowIso);
                const matching = state.account_grants
                    .filter((g) => g.user_id === userId && g.revoked_at === null && (!g.expires_at || Date.parse(g.expires_at) > nowMs))
                    .map((g) => {
                        const a = state.accounts.find((x) => x.id === g.account_id);
                        if (!a) return null;
                        const d = a.primary_device_id
                            ? state.devices.find((dev) => dev.device_id === a.primary_device_id) || null
                            : null;
                        return {
                            grant_id: g.id,
                            account_id: g.account_id,
                            perms: cloneVal(g.perms),
                            execution_mode: g.execution_mode,
                            execution_policy: g.execution_policy,
                            tenant_id: g.tenant_id,
                            product_id: g.product_id,
                            max_session_minutes: g.max_session_minutes,
                            grant_expires_at: g.expires_at,
                            grant_note: g.note,
                            allow_proxy_geo_mismatch: Boolean(g.allow_proxy_geo_mismatch),
                            proxy_override_meta_json: null,
                            proxy_override_updated_at: null,
                            proxy_override_updated_by: null,
                            email: a.email,
                            acct_id: a.acct_id,
                            stage: a.stage,
                            last_event: a.last_event,
                            gmail_ok: a.gmail_ok,
                            primary_device_id: a.primary_device_id,
                            eligibility: a.eligibility,
                            validation_required: a.validation_required,
                            project_id: a.project_id,
                            models_count: a.models_count,
                            risk: a.risk,
                            risk_flags: cloneVal(a.risk_flags),
                            cooldown_until: a.cooldown_until,
                            last_checked_at: a.last_checked_at,
                            created_at: a.created_at,
                            updated_at: a.updated_at,
                            exit_sn: a.exit_sn,
                            exit_ip: a.exit_ip,
                            exit_country: a.exit_country,
                            exit_city: a.exit_city,
                            exit_org: a.exit_org,
                            has_password: state.account_credentials.some((c) => c.account_id === a.id && c.cred_type === 'password' && c.is_current),
                            has_totp: false,
                            has_refresh_token: false,
                            has_recovery_phone: false,
                            device_id: d?.device_id ?? null,
                            os: d?.os ?? null,
                            device_model: d?.device_model ?? null,
                            resolved_locale: d?.resolved_locale ?? null,
                            resolved_timezone: d?.resolved_timezone ?? null,
                            lease_status: null,
                            lease_expires_at: null,
                            stream_session_id: null,
                            stream_user_id: null,
                            stream_display_num: null,
                            stream_status: null,
                            stream_started_at: null
                        };
                    })
                    .filter(Boolean);
                return { rows: matching };
            }

            // listAccountGrants
            let rows = state.account_grants.map((g) => {
                const a = state.accounts.find((x) => x.id === g.account_id);
                if (!a) return null;
                return {
                    ...cloneVal(g),
                    email: a.email,
                    acct_id: a.acct_id,
                    stage: a.stage,
                    primary_device_id: a.primary_device_id,
                    exit_sn: a.exit_sn,
                    exit_city: a.exit_city,
                    exit_country: a.exit_country
                };
            }).filter(Boolean);

            let pIdx = 0;
            if (norm.includes('g.revoked_at IS NULL')) {
                rows = rows.filter((r) => r.revoked_at === null);
            }
            if (norm.includes('g.user_id = $')) {
                const want = params[pIdx++];
                rows = rows.filter((r) => r.user_id === want);
            }
            if (norm.includes('g.account_id = $')) {
                const want = params[pIdx++];
                rows = rows.filter((r) => r.account_id === want);
            }
            if (norm.includes('g.tenant_id = $')) {
                const want = params[pIdx++];
                rows = rows.filter((r) => r.tenant_id === want);
            }
            if (norm.includes('g.product_id = $')) {
                const want = params[pIdx++];
                rows = rows.filter((r) => r.product_id === want);
            }
            if (norm.includes('g.execution_policy = $')) {
                const want = params[pIdx++];
                rows = rows.filter((r) => r.execution_policy === want);
            }
            const limit = Number(params[params.length - 1] || 500);
            return { rows: rows.slice(0, limit) };
        }

        // Cloud stream sessions
        if (norm.startsWith('INSERT INTO vault.cloud_stream_sessions (')) {
            const [
                sessionId, accountId, deviceId, userId, username, displayNum,
                leaseFencingToken, startedAt, snapshotRevisionIn, tenantId, productId
            ] = params;
            const row = {
                session_id: sessionId,
                account_id: accountId,
                device_id: deviceId,
                user_id: userId,
                username,
                display_num: Number(displayNum),
                lease_fencing_token: Number(leaseFencingToken),
                status: 'starting',
                started_at: startedAt,
                stopped_at: null,
                stop_reason: null,
                snapshot_revision_in: snapshotRevisionIn,
                snapshot_revision_out: null,
                tenant_id: tenantId || 'default',
                product_id: productId || 'platform-studio'
            };
            state.cloud_stream_sessions.push(row);
            return { rows: [cloneVal(row)] };
        }

        throw new Error(`Unhandled SQL in V5PolicyPgSimulator: ${norm}`);
    }

    return {
        state,
        query: (sql, params) => exec(sql, params),
        withTransaction: async (fn) => fn({ query: (sql, params) => exec(sql, params) })
    };
}

async function createPolicyHarness({
    executionPolicy = undefined,
    productId = undefined,
    tenantId = undefined,
    allowRawSecretReveal = undefined
} = {}) {
    const tmpDir = makeTempDir('cfx-p01-gw-');
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'initial-admin.json');
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmpDir, 'blobs') });
    const kekRing = generateKekRing();
    const pgSim = createV5PolicyPgSimulator();
    const vaultStore = createAccountVaultStore({ db: pgSim, kekRing, blobStore });

    const mockProfiles = [
        {
            id: 'prof-sync-1',
            serial_number: 1,
            name: 'Sync Profile 1',
            project_id: 'proj-1',
            project_name: 'Group A',
            proxy_id: 'px-1',
            proxy: {
                id: 'px-1',
                name: 'US-1',
                kind: 'socks5',
                host: '203.0.113.10',
                port: 1080,
                username: 'px_secret_user',
                password: 'SYNTH_PROXY_PASSWORD_HIDDEN'
            },
            account_email: 'sync@example.test',
            account_password: 'SYNTH_SYNC_PROFILE_PASS',
            account_totp: 'JBSWY3DPEHPK3PXP',
            allow_no_proxy: false
        }
    ];
    const mockProjects = [{ id: 'proj-1', name: 'Group A', profile_count: 1 }];
    const mockProxies = [{
        id: 'px-1',
        name: 'US-1',
        kind: 'socks5',
        host: '203.0.113.10',
        port: 1080,
        username: 'px_secret_user',
        password: 'SYNTH_PROXY_PASSWORD_HIDDEN'
    }];

    const mockStreamManager = {
        getSession: () => null,
        listSessions: () => [],
        registerWsClient: () => true,
        disconnectUserSockets: () => {},
        startStreamSession: async () => ({}),
        stopStreamSession: async () => ({ stopped: true }),
        terminateUserSessions: async () => [],
        shutdownAll: async () => {}
    };

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        streamManager: mockStreamManager,
        accountVaultStore: vaultStore,
        ...(executionPolicy !== undefined ? { executionPolicy } : {}),
        ...(productId !== undefined ? { productId } : {}),
        ...(tenantId !== undefined ? { tenantId } : {}),
        ...(allowRawSecretReveal !== undefined ? { allowRawSecretReveal } : {}),
        backendRpc: async (method) => {
            if (method === 'projects') return mockProjects;
            if (method === 'proxies') return mockProxies;
            if (method === 'profiles') return mockProfiles;
            if (method === 'export_profile_sync_bundle') {
                return {
                    bundle: {
                        profile: { ...mockProfiles[0] },
                        dataArchiveBase64: null,
                        dataArchiveSha256: '',
                        dataContentDigest: 'a'.repeat(64),
                        archiveUnchanged: true
                    }
                };
            }
            return { ok: true };
        }
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;

    const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
    const adminLogin = await fetch(`${base}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: base },
        body: JSON.stringify(ownerCreds)
    });
    assert.equal(adminLogin.status, 200);
    const adminCookie = adminLogin.headers.get('set-cookie').split(';')[0];

    async function api(method, pathname, { cookie = adminCookie, body = undefined, headers = {} } = {}) {
        const reqHeaders = {
            Origin: base,
            ...(cookie ? { Cookie: cookie } : {}),
            ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
            ...headers
        };
        const res = await fetch(`${base}${pathname}`, {
            method,
            headers: reqHeaders,
            ...(body !== undefined ? { body: JSON.stringify(body) } : {})
        });
        const text = await res.text();
        let json = null;
        try {
            json = JSON.parse(text);
        } catch {
            // non-json response
        }
        return { status: res.status, headers: res.headers, text, json };
    }

    async function createMember(displayName, projectGrants = []) {
        const created = await api('POST', '/api/admin/users', {
            body: {
                display_name: displayName,
                role: 'member',
                project_grants: projectGrants
            }
        });
        assert.equal(created.status, 201, `createMember failed: ${created.text}`);
        const login = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify(created.json.credentials)
        });
        assert.equal(login.status, 200);
        return {
            id: created.json.user.id,
            username: created.json.user.username,
            cookie: login.headers.get('set-cookie').split(';')[0]
        };
    }

    async function seedVaultAccount(email, deviceId, password = 'SYNTH_VAULT_SECRET_PASS_123!') {
        const ingested = await vaultStore.ingestAccount({
            email,
            credentials: { password },
            accountPatch: { stage: 'ready', exitSn: 'SN_POLICY', exitIp: '198.51.100.10', exitCountry: 'US' },
            actor: 'test-seed',
            ip: '127.0.0.1'
        });
        await vaultStore.pushDeviceBundle({
            accountIdOrEmail: ingested.accountId,
            deviceId,
            profileSpec: makeSampleProfileSpec(deviceId),
            storageState: makeSampleStorageState(),
            machineId: 'seed-host',
            actor: 'test-seed',
            ip: '127.0.0.1'
        });
        return { accountId: ingested.accountId, email, deviceId, password };
    }

    return {
        base,
        gateway,
        vaultStore,
        pgSim,
        adminCookie,
        api,
        createMember,
        seedVaultAccount,
        close: async () => {
            await gateway.close();
        }
    };
}

// ===========================================================================
// 1. Migration 005 SQL Static Contract & Store runMigrations() Verification
// ===========================================================================
test('005-execution-policy-and-tenants.sql is idempotent PG16+ DDL with zero contrib deps and preserves legacy active grants', async () => {
    assert.equal(fs.existsSync(MIGRATION_005_PATH), true, '005-execution-policy-and-tenants.sql must exist');
    const sql = fs.readFileSync(MIGRATION_005_PATH, 'utf8');

    // Zero contrib extension dependencies
    assert.equal(/\bCREATE\s+EXTENSION\b/i.test(sql), false, 'Migration 005 must not require contrib extensions');

    // Required columns, defaults, CHECK constraint, and tables
    assert.match(sql, /ALTER\s+TABLE\s+vault\.account_grants/i);
    assert.match(sql, /ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+tenant_id\s+TEXT\s+NOT\s+NULL\s+DEFAULT\s+'default'/i);
    assert.match(sql, /ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+product_id\s+TEXT\s+NOT\s+NULL\s+DEFAULT\s+'platform-studio'/i);
    assert.match(sql, /execution_policy\s+TEXT\s+NOT\s+NULL\s+DEFAULT\s+'cloud_only'/i);
    assert.match(sql, /CHECK\s*\(\s*execution_policy\s+IN\s*\(\s*'cloud_only'\s*,\s*'local_sync'\s*,\s*'hybrid'\s*\)\s*\)/i);

    // Existing active grants backfilled to 'hybrid' inside one-time column-existence guard; future default is 'cloud_only'
    assert.match(sql, /IF\s+NOT\s+EXISTS\s*\([\s\S]*column_name\s*=\s*'execution_policy'/i);
    assert.match(sql, /UPDATE\s+vault\.account_grants[\s\S]*SET\s+execution_policy\s*=\s*'hybrid'[\s\S]*WHERE\s+revoked_at\s+IS\s+NULL/i);
    assert.match(sql, /ALTER\s+COLUMN\s+execution_policy\s+SET\s+DEFAULT\s+'cloud_only'/i);

    // Least-privilege default perms restored without rewriting existing active grants' perms
    assert.match(sql, /ALTER\s+COLUMN\s+perms\s+SET\s+DEFAULT\s+ARRAY\['view',\s*'launch_cloud'\]::TEXT\[\]/i);
    assert.equal(/UPDATE\s+vault\.account_grants[\s\S]*SET\s+perms\s*=/i.test(sql), false, 'Must NOT clobber existing active grants perms');

    // vault.accounts & vault.cloud_stream_sessions tenant_id / product_id + idempotent indexes
    assert.match(sql, /ALTER\s+TABLE\s+vault\.accounts[\s\S]*ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+tenant_id\s+TEXT\s+NOT\s+NULL\s+DEFAULT\s+'default'/i);
    assert.match(sql, /ALTER\s+TABLE\s+vault\.cloud_stream_sessions[\s\S]*ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+tenant_id\s+TEXT\s+NOT\s+NULL\s+DEFAULT\s+'default'/i);
    assert.match(sql, /CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+vault_account_grants_tenant_product_idx/i);
    assert.match(sql, /CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+vault_account_grants_execution_policy_idx/i);
    assert.match(sql, /CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+vault_accounts_tenant_product_idx/i);
    assert.match(sql, /CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+vault_cloud_stream_tenant_product_idx/i);

    // Store migration registry includes 005 and runMigrations executes 001..005 cleanly & idempotently
    assert.ok(VAULT_MIGRATION_FILES.includes('005-execution-policy-and-tenants.sql'));
    assert.deepEqual([...VAULT_EXECUTION_POLICIES], ['cloud_only', 'local_sync', 'hybrid']);

    const tmpDir = makeTempDir('cfx-p01-mig-');
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmpDir, 'blobs') });
    const kekRing = generateKekRing();
    const freshDb = createV5PolicyPgSimulator({
        v1Ready: false,
        v2Ready: false,
        v3Ready: false,
        v4Ready: false,
        v5Ready: false
    });
    const store = createAccountVaultStore({ db: freshDb, kekRing, blobStore });
    const first = await store.runMigrations();
    assert.deepEqual(first, { ok: true });
    assert.deepEqual(freshDb.state.migrationsExecuted, ['001', '002', '003', '004', '005']);

    // Second run is a no-op with post-probe verification including v5 columns
    const second = await store.runMigrations();
    assert.deepEqual(second, { ok: true, skippedExisting: true });
    assert.deepEqual(freshDb.state.migrationsExecuted, ['001', '002', '003', '004', '005']);
    assert.ok(
        freshDb.state.postProbeSelects.some((q) => q.includes('execution_policy') && q.includes('tenant_id') && q.includes('product_id')),
        'Post-probe must verify execution_policy, tenant_id, product_id columns'
    );
});

// ===========================================================================
// 2. Store-Level Least-Privilege Defaults & ExecutionPolicy / Tenant Propagation
// ===========================================================================
test('account-vault-store defaults direct grants to cloud_only & least-privilege perms (no reveal_credentials) and propagates executionPolicy/tenantId/productId', async () => {
    const tmpDir = makeTempDir('cfx-p01-store-');
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmpDir, 'blobs') });
    const kekRing = generateKekRing();
    const pgSim = createV5PolicyPgSimulator();
    const store = createAccountVaultStore({ db: pgSim, kekRing, blobStore });

    assert.equal(typeof store.grantAccountAccess, 'function');
    assert.equal(store.grantAccountAccess, store.grantAccounts);

    const acc = await store.ingestAccount({
        email: 'policy.store@example.test',
        credentials: { password: 'SYNTH_DIRECT_PASS_001!' },
        actor: 'test',
        ip: '127.0.0.1'
    });

    // Default direct grant: cloud_only + least-privilege perms (NO reveal_credentials)
    const defaultGranted = await store.grantAccountAccess({
        userId: 'user-default',
        usernameSnapshot: 'u_default',
        accountIds: [acc.accountId],
        actor: 'admin'
    });
    assert.equal(defaultGranted.grants.length, 1);
    const g0 = defaultGranted.grants[0];
    assert.equal(g0.executionPolicy, 'cloud_only');
    assert.equal(g0.tenantId, 'default');
    assert.equal(g0.productId, 'platform-studio');
    assert.deepEqual(g0.perms, ['view', 'launch_cloud']);
    assert.equal(g0.perms.includes('reveal_credentials'), false);

    // Explicit tenant/product/policy propagation across checkUserAccountGrant, listAccountGrants, getAccountGrantById, listWorkspaceAccountsForUser
    const customGranted = await store.grantAccountAccess({
        userId: 'user-promo',
        usernameSnapshot: 'u_promo',
        accountIds: [acc.accountId],
        executionPolicy: 'local_sync',
        tenantId: 'tenant-acme',
        productId: 'promo-cloud',
        perms: ['view', 'launch_cloud'],
        actor: 'admin'
    });
    const g1 = customGranted.grants[0];
    assert.equal(g1.executionPolicy, 'local_sync');
    assert.equal(g1.tenantId, 'tenant-acme');
    assert.equal(g1.productId, 'promo-cloud');

    const check = await store.checkUserAccountGrant({
        userId: 'user-promo',
        accountId: acc.accountId,
        requiredPerm: 'launch_cloud'
    });
    assert.equal(check.allowed, true);
    assert.equal(check.executionPolicy, 'local_sync');
    assert.equal(check.tenantId, 'tenant-acme');
    assert.equal(check.productId, 'promo-cloud');
    assert.equal(check.grant.executionPolicy, 'local_sync');
    assert.equal(check.grant.tenantId, 'tenant-acme');
    assert.equal(check.grant.productId, 'promo-cloud');

    const byId = await store.getAccountGrantById(g1.id);
    assert.equal(byId.executionPolicy, 'local_sync');
    assert.equal(byId.tenantId, 'tenant-acme');
    assert.equal(byId.productId, 'promo-cloud');

    const listed = await store.listAccountGrants({
        tenantId: 'tenant-acme',
        productId: 'promo-cloud',
        executionPolicy: 'local_sync'
    });
    assert.equal(listed.grants.length, 1);
    assert.equal(listed.grants[0].id, g1.id);

    const ws = await store.listWorkspaceAccountsForUser({ userId: 'user-promo' });
    assert.equal(ws.items.length, 1);
    assert.equal(ws.items[0].executionPolicy, 'local_sync');
    assert.equal(ws.items[0].tenantId, 'tenant-acme');
    assert.equal(ws.items[0].productId, 'promo-cloud');

    // Invalid executionPolicy must be rejected with 400 vault_invalid_input
    await assert.rejects(
        () => store.grantAccountAccess({
            userId: 'user-bad',
            accountIds: [acc.accountId],
            executionPolicy: 'unrestricted_local'
        }),
        (err) => err?.statusCode === 400 && err?.code === VAULT_ERROR_CODES.INVALID_INPUT
    );
});

// ===========================================================================
// 3. Per-Grant cloud_only Interception vs hybrid / local_sync Pass-Through
// ===========================================================================
test('hybrid gateway blocks cloud_only grant on /local/{pull,push,heartbeat,release} with 403 while allowing hybrid/local_sync grants and admin', async () => {
    const h = await createPolicyHarness();
    try {
        // Default /api/health reports platform-studio + hybrid
        const health = await h.api('GET', '/api/health', { cookie: null });
        assert.equal(health.status, 200);
        assert.equal(health.json.product, 'platform-studio');
        assert.equal(health.json.executionPolicy, 'hybrid');
        assert.equal(health.json.allowRawSecretReveal, true);

        const acc = await h.seedVaultAccount('pergrant.policy@example.test', 'acct-pergrant01');
        const cloudOnlyMember = await h.createMember('CloudOnlyMember');
        const hybridMember = await h.createMember('HybridMember');
        const localSyncMember = await h.createMember('LocalSyncMember', [{ project_id: 'proj-1', perms: ['view', 'launch'] }]);

        // Assign cloud_only grant (default perms when cloud_only MUST omit reveal_credentials)
        const gCloudOnly = await h.api('POST', '/api/admin/account-grants', {
            body: {
                userId: cloudOnlyMember.id,
                accountIds: [acc.accountId],
                executionPolicy: 'cloud_only',
                tenantId: 'tenant-cloud',
                productId: 'cloud-baas'
            }
        });
        assert.equal(gCloudOnly.status, 200, gCloudOnly.text);
        assert.equal(gCloudOnly.json.grants[0].executionPolicy, 'cloud_only');
        assert.equal(gCloudOnly.json.grants[0].tenantId, 'tenant-cloud');
        assert.equal(gCloudOnly.json.grants[0].productId, 'cloud-baas');
        assert.equal(gCloudOnly.json.grants[0].perms.includes('reveal_credentials'), false);

        // cloud_only grant MUST be blocked with 403 cloud_only_policy on ALL /local/* endpoints
        for (const [action, body] of [
            ['pull', { acquireLease: false, machineId: 'mac-co' }],
            ['heartbeat', { leaseToken: 'tok-1', machineId: 'mac-co' }],
            ['push', { storageState: makeSampleStorageState('CO_'), machineId: 'mac-co' }],
            ['release', { leaseToken: 'tok-1', machineId: 'mac-co' }]
        ]) {
            const res = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/${action}`, {
                cookie: cloudOnlyMember.cookie,
                body
            });
            assert.equal(res.status, 403, `cloud_only grant /local/${action} must return 403, got ${res.status}: ${res.text}`);
            assert.equal(res.json?.code, 'cloud_only_policy');
        }

        // cloud_only grant created without explicit perms also cannot reveal credentials -> 403
        const coReveal = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/reveal`, {
            cookie: cloudOnlyMember.cookie,
            body: { fields: ['password'] }
        });
        assert.equal(coReveal.status, 403);

        // Assign hybrid & local_sync grants -> /local/pull (+ heartbeat/release) MUST pass (200)
        const gHybrid = await h.api('POST', '/api/admin/account-grants', {
            body: {
                userId: hybridMember.id,
                accountIds: [acc.accountId],
                executionPolicy: 'hybrid'
            }
        });
        assert.equal(gHybrid.status, 200);
        const hybridPull = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/pull`, {
            cookie: hybridMember.cookie,
            body: { acquireLease: true, machineId: 'mac-hyb', ttlSec: 180 }
        });
        assert.equal(hybridPull.status, 200, `hybrid grant /local/pull must pass, got ${hybridPull.status}: ${hybridPull.text}`);
        assert.equal(hybridPull.json.ok, true);
        assert.ok(hybridPull.json.lease?.leaseToken);

        const hybridHb = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/heartbeat`, {
            cookie: hybridMember.cookie,
            body: {
                leaseToken: hybridPull.json.lease.leaseToken,
                fencingToken: hybridPull.json.lease.fencingToken,
                resourceLeases: hybridPull.json.resourceLeases,
                machineId: 'mac-hyb'
            }
        });
        assert.equal(hybridHb.status, 200, `hybrid /local/heartbeat must pass, got ${hybridHb.status}: ${hybridHb.text}`);

        const hybridRelease = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/release`, {
            cookie: hybridMember.cookie,
            body: {
                leaseToken: hybridPull.json.lease.leaseToken,
                fencingToken: hybridPull.json.lease.fencingToken,
                resourceLeases: hybridPull.json.resourceLeases,
                machineId: 'mac-hyb'
            }
        });
        assert.equal(hybridRelease.status, 200, `hybrid /local/release must pass, got ${hybridRelease.status}: ${hybridRelease.text}`);

        // Workspace list exposes executionPolicy / tenantId / productId
        const wsCloudOnly = await h.api('GET', '/api/workspaces/accounts', { cookie: cloudOnlyMember.cookie });
        assert.equal(wsCloudOnly.status, 200);
        assert.equal(wsCloudOnly.json.items.length, 1);
        assert.equal(wsCloudOnly.json.items[0].executionPolicy, 'cloud_only');
        assert.equal(wsCloudOnly.json.items[0].tenantId, 'tenant-cloud');
        assert.equal(wsCloudOnly.json.items[0].productId, 'cloud-baas');

        const gLocalSync = await h.api('POST', '/api/admin/account-grants', {
            body: {
                userId: localSyncMember.id,
                accountIds: [acc.accountId],
                executionPolicy: 'local_sync'
            }
        });
        assert.equal(gLocalSync.status, 200);
        const localPull = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/pull`, {
            cookie: localSyncMember.cookie,
            body: { acquireLease: false, machineId: 'mac-ls' }
        });
        assert.equal(localPull.status, 200, `local_sync grant /local/pull must pass, got ${localPull.status}: ${localPull.text}`);

        // /api/sync/pull-profile also passes on hybrid gateway
        const syncPull = await h.api('POST', '/api/sync/pull-profile', {
            cookie: localSyncMember.cookie,
            body: { profileId: 'prof-sync-1', metadataOnly: true }
        });
        assert.equal(syncPull.status, 200, `hybrid /api/sync/pull-profile must pass, got ${syncPull.status}: ${syncPull.text}`);

        // Admin is exempt from per-grant cloud_only when the gateway itself is hybrid
        const adminPull = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/pull`, {
            cookie: h.adminCookie,
            body: { acquireLease: false, machineId: 'mac-admin' }
        });
        assert.equal(adminPull.status, 200);
    } finally {
        await h.close();
    }
});

// ===========================================================================
// 4. Gateway-Level cloud_only Hard Interception (Even Admin Blocked!) + Env Vars
// ===========================================================================
test('CLOUD_EXECUTION_POLICY=cloud_only + CLOUD_PRODUCT_ID=promo-cloud hard-blocks /local/*, /api/sync/pull-profile, and /reveal for both members and admins', async () => {
    const prevPolicy = process.env.CLOUD_EXECUTION_POLICY;
    const prevProduct = process.env.CLOUD_PRODUCT_ID;
    const prevReveal = process.env.CLOUD_ALLOW_RAW_SECRET_REVEAL;
    process.env.CLOUD_EXECUTION_POLICY = 'cloud_only';
    process.env.CLOUD_PRODUCT_ID = 'promo-cloud';
    delete process.env.CLOUD_ALLOW_RAW_SECRET_REVEAL;

    let h = null;
    try {
        h = await createPolicyHarness();

        // /api/health reflects env CLOUD_PRODUCT_ID & CLOUD_EXECUTION_POLICY
        const health = await h.api('GET', '/api/health', { cookie: null });
        assert.equal(health.status, 200);
        assert.equal(health.json.product, 'promo-cloud');
        assert.equal(health.json.executionPolicy, 'cloud_only');
        assert.equal(health.json.allowRawSecretReveal, false);

        const acc = await h.seedVaultAccount('gw.cloudonly@example.test', 'acct-gwco0001');
        const member = await h.createMember('PromoMember', [{ project_id: 'proj-1', perms: ['view', 'launch'] }]);

        // Even if an account grant is explicitly set to hybrid in shared PG, a cloud_only gateway MUST STILL block /local/*
        const gHyb = await h.api('POST', '/api/admin/account-grants', {
            body: {
                userId: member.id,
                accountIds: [acc.accountId],
                executionPolicy: 'hybrid',
                perms: ['view', 'launch_cloud', 'reveal_credentials']
            }
        });
        assert.equal(gHyb.status, 200);

        // Member AND Admin blocked with 403 cloud_only_policy on /local/*
        for (const actorCookie of [member.cookie, h.adminCookie]) {
            const pullRes = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/pull`, {
                cookie: actorCookie,
                body: { acquireLease: false, machineId: 'mac-blocked' }
            });
            assert.equal(pullRes.status, 403, `cloud_only gateway must block /local/pull with 403, got ${pullRes.status}`);
            assert.equal(pullRes.json?.code, 'cloud_only_policy');

            const syncRes = await h.api('POST', '/api/sync/pull-profile', {
                cookie: actorCookie,
                body: { profileId: 'prof-sync-1', metadataOnly: true }
            });
            assert.equal(syncRes.status, 403, `cloud_only gateway must block /api/sync/pull-profile with 403, got ${syncRes.status}`);
            assert.equal(syncRes.json?.code, 'cloud_only_policy');
        }

        // Admin sync pull is also blocked on cloud_only gateway
        const adminSyncPull = await h.api('POST', '/api/admin/sync/pull-profile', {
            cookie: h.adminCookie,
            body: { profileId: 'prof-sync-1', metadataOnly: true }
        });
        assert.equal(adminSyncPull.status, 403);
        assert.equal(adminSyncPull.json?.code, 'cloud_only_policy');

        // Reveal & credentials endpoints blocked with 403 under cloud_only (unless explicitly opted in)
        for (const revealPath of [
            `/api/workspaces/accounts/${acc.accountId}/reveal`,
            `/api/workspaces/accounts/${acc.accountId}/credentials`,
            `/api/v1/accounts/${acc.accountId}/reveal`
        ]) {
            const revMember = await h.api('POST', revealPath, {
                cookie: member.cookie,
                body: { fields: ['password'], field: 'password' }
            });
            assert.equal(revMember.status, 403, `${revealPath} must return 403 under cloud_only`);
            assert.equal(revMember.json?.code, 'raw_secret_reveal_disabled');

            const revAdmin = await h.api('POST', revealPath, {
                cookie: h.adminCookie,
                body: { fields: ['password'], field: 'password' }
            });
            assert.equal(revAdmin.status, 403, `${revealPath} must block admin too under cloud_only`);
            assert.equal(revAdmin.json?.code, 'raw_secret_reveal_disabled');
        }
    } finally {
        if (h) await h.close();
        if (prevPolicy === undefined) delete process.env.CLOUD_EXECUTION_POLICY;
        else process.env.CLOUD_EXECUTION_POLICY = prevPolicy;
        if (prevProduct === undefined) delete process.env.CLOUD_PRODUCT_ID;
        else process.env.CLOUD_PRODUCT_ID = prevProduct;
        if (prevReveal === undefined) delete process.env.CLOUD_ALLOW_RAW_SECRET_REVEAL;
        else process.env.CLOUD_ALLOW_RAW_SECRET_REVEAL = prevReveal;
    }
});

// ===========================================================================
// 5. CLOUD_ALLOW_RAW_SECRET_REVEAL=0 on hybrid/local_sync & Explicit Opt-In on cloud_only
// ===========================================================================
test('CLOUD_ALLOW_RAW_SECRET_REVEAL=0 blocks reveal on local_sync/hybrid gateways while keeping local sync working; explicit allowRawSecretReveal=true unlocks reveal only', async () => {
    const prevPolicy = process.env.CLOUD_EXECUTION_POLICY;
    const prevProduct = process.env.CLOUD_PRODUCT_ID;
    const prevReveal = process.env.CLOUD_ALLOW_RAW_SECRET_REVEAL;
    process.env.CLOUD_EXECUTION_POLICY = 'local_sync';
    process.env.CLOUD_PRODUCT_ID = 'cloud-baas';
    process.env.CLOUD_ALLOW_RAW_SECRET_REVEAL = '0';

    let h1 = null;
    let h2 = null;
    try {
        h1 = await createPolicyHarness();
        const health1 = await h1.api('GET', '/api/health', { cookie: null });
        assert.equal(health1.status, 200);
        assert.equal(health1.json.product, 'cloud-baas');
        assert.equal(health1.json.executionPolicy, 'local_sync');
        assert.equal(health1.json.allowRawSecretReveal, false);

        const acc1 = await h1.seedVaultAccount('noreveal.local@example.test', 'acct-norev001');
        const member1 = await h1.createMember('LocalNoReveal', [{ project_id: 'proj-1', perms: ['view', 'launch', 'reveal_secrets'] }]);
        const g1 = await h1.api('POST', '/api/admin/account-grants', {
            body: { userId: member1.id, accountIds: [acc1.accountId] }
        });
        assert.equal(g1.status, 200);
        assert.equal(g1.json.grants[0].perms.includes('reveal_credentials'), false, 'Default perms must omit reveal_credentials when CLOUD_ALLOW_RAW_SECRET_REVEAL=0');

        // Local pull & profile sync still pass under local_sync
        const pullOk = await h1.api('POST', `/api/workspaces/accounts/${acc1.accountId}/local/pull`, {
            cookie: member1.cookie,
            body: { acquireLease: false, machineId: 'mac-nr' }
        });
        assert.equal(pullOk.status, 200);

        const syncOk = await h1.api('POST', '/api/sync/pull-profile', {
            cookie: member1.cookie,
            body: { profileId: 'prof-sync-1', metadataOnly: true }
        });
        assert.equal(syncOk.status, 200);
        // Raw secrets stripped in sync bundle when CLOUD_ALLOW_RAW_SECRET_REVEAL=0
        assert.equal(syncOk.json.bundle.profile.account_password, '');
        assert.equal(syncOk.json.bundle.profile.account_totp, '');

        // Reveal blocked with 403
        const rev1 = await h1.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: h1.adminCookie,
            body: { fields: ['password'] }
        });
        assert.equal(rev1.status, 403);
        assert.equal(rev1.json?.code, 'raw_secret_reveal_disabled');

        // Explicit opt-in: cloud_only gateway with allowRawSecretReveal=true still blocks /local/pull (403) while allowing authorized reveal (200)
        h2 = await createPolicyHarness({
            executionPolicy: 'cloud_only',
            productId: 'cloud-baas',
            allowRawSecretReveal: true
        });
        const acc2 = await h2.seedVaultAccount('optin.reveal@example.test', 'acct-optin001');
        const pullBlocked = await h2.api('POST', `/api/workspaces/accounts/${acc2.accountId}/local/pull`, {
            cookie: h2.adminCookie,
            body: { acquireLease: false, machineId: 'mac-optin' }
        });
        assert.equal(pullBlocked.status, 403);
        assert.equal(pullBlocked.json?.code, 'cloud_only_policy');

        const revAllowed = await h2.api('POST', `/api/workspaces/accounts/${acc2.accountId}/reveal`, {
            cookie: h2.adminCookie,
            body: { fields: ['password'] }
        });
        assert.equal(revAllowed.status, 200, `Explicit allowRawSecretReveal=true should allow admin reveal, got ${revAllowed.status}: ${revAllowed.text}`);
        assert.equal(revAllowed.json.fields.password, acc2.password);
    } finally {
        if (h1) await h1.close();
        if (h2) await h2.close();
        if (prevPolicy === undefined) delete process.env.CLOUD_EXECUTION_POLICY;
        else process.env.CLOUD_EXECUTION_POLICY = prevPolicy;
        if (prevProduct === undefined) delete process.env.CLOUD_PRODUCT_ID;
        else process.env.CLOUD_PRODUCT_ID = prevProduct;
        if (prevReveal === undefined) delete process.env.CLOUD_ALLOW_RAW_SECRET_REVEAL;
        else process.env.CLOUD_ALLOW_RAW_SECRET_REVEAL = prevReveal;
    }
});

// ===========================================================================
// 6. P0-3 Audit Hardening: Close /api/v1/devices/:id/bundle, /leases/acquire,
//    /api/sync/lease/*, redactProfileForUser, and proxy-qr bypasses
// ===========================================================================
test('P0-3: cloud_only blocks device bundle & lease routes; allowRawSecretReveal=false scrubs GET /api/profiles secrets and blocks proxy-qr', async () => {
    const h = await createPolicyHarness({
        executionPolicy: 'cloud_only',
        productId: 'cloud-baas',
        allowRawSecretReveal: false
    });
    try {
        const acc = await h.seedVaultAccount('p03.audit@example.test', 'acct-p03audit');

        // 1) cloud_only hard-blocks /api/v1/devices/:id/bundle (GET/POST/PUT), /api/v1/leases/acquire, /api/sync/lease/*
        const blockedBundleAndLeaseCalls = [
            ['GET', '/api/v1/devices/dev-audit-1/bundle'],
            ['POST', '/api/v1/devices/dev-audit-1/bundle'],
            ['PUT', '/api/v1/devices/dev-audit-1/bundle'],
            ['POST', '/api/v1/leases/acquire'],
            ['POST', '/api/sync/lease/acquire'],
            ['POST', '/api/sync/lease/release']
        ];
        for (const [method, route] of blockedBundleAndLeaseCalls) {
            const res = await h.api(method, route, {
                cookie: h.adminCookie,
                body: method === 'GET' ? undefined : { deviceId: 'dev-audit-1', profileId: 'prof-sync-1' }
            });
            assert.equal(res.status, 403, `${method} ${route} must be blocked under cloud_only even for admin`);
            assert.equal(res.json?.code, 'cloud_only_policy');
        }

        // 2) GET /api/profiles MUST redact account_password, account_totp, and proxy credentials even for admin when allowRawSecretReveal=false
        const listRes = await h.api('GET', '/api/profiles', { cookie: h.adminCookie });
        assert.equal(listRes.status, 200);
        assert.equal(listRes.text.includes('SYNTH_SYNC_PROFILE_PASS'), false, 'GET /api/profiles must not leak account_password');
        assert.equal(listRes.text.includes('JBSWY3DPEHPK3PXP'), false, 'GET /api/profiles must not leak account_totp');
        assert.equal(listRes.text.includes('SYNTH_PROXY_PASSWORD_HIDDEN'), false, 'GET /api/profiles must not leak proxy password');
        assert.equal(listRes.text.includes('px_secret_user'), false, 'GET /api/profiles must not leak proxy username');
        assert.equal(listRes.json.profiles[0].account_password, '••••••••');
        assert.equal(listRes.json.profiles[0].account_totp, '••••••••');

        // 3) proxy-qr routes MUST return 403 raw_secret_reveal_disabled under allowRawSecretReveal=false
        const profQr = await h.api('GET', '/api/profiles/prof-sync-1/proxy-qr', { cookie: h.adminCookie });
        assert.equal(profQr.status, 403);
        assert.equal(profQr.json?.code, 'raw_secret_reveal_disabled');

        const wsQr = await h.api('GET', `/api/workspaces/accounts/${acc.accountId}/proxy-qr`, { cookie: h.adminCookie });
        assert.equal(wsQr.status, 403);
        assert.equal(wsQr.json?.code, 'raw_secret_reveal_disabled');
    } finally {
        await h.close();
    }
});
