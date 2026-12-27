// SPDX-License-Identifier: AGPL-3.0-or-later
// End-to-End Test Suite: Promo Channel Standalone Web Portal (Way 2) +
// Controlled One-Way Write-Only Backflow to Studio Account Vault (Option A) & Source Filtering.
//
// Coverage:
//   1. Promo Portal full operator lifecycle & security invariants:
//      - S2S operator management (/api/ext/promo/s2s/operators, /s2s/submissions) + cross-tenant 403
//      - Operator login (scryptSync + cfx_pm_* bearer), brute-force 429 sliding window + recovery,
//        logout revocation (401), operator disable revocation (401 / 403)
//      - Isolated persistent cloud browser launch/reopen for dt01
//      - Cross-operator 403 isolation: dt02 blocked on launch/stop/submit/retry of dt01's env & submission
//      - Account submission stops active browser gracefully BEFORE reading snapshot (AGENTS.md §5)
//      - Direct SQLite inspection of promo-portal.sqlite (0o600): ZERO plaintext password, totpSecret,
//        recoveryPhone, vaultToken, or raw session token on disk
//      - Controlled one-way write-only Machine Token backflow to REAL Studio Account Vault HTTP API:
//          * Write-only token rejected (403) on GET /api/v1/accounts & POST /api/v1/accounts/:id/reveal
//          * POST /api/v1/accounts/ingest writes productId='promo-cloud', tenantId='promo', payload.operatorId='dt01'
//          * POST /api/v1/devices/:acctId/bundle pushes mapped profileSpec (id=acctId, identitySha256 preserved,
//            0 host paths) + storageState (savedOnStop=true, storageMode='snapshot', baseRevision=0)
//   2. Vault unreachable graceful degradation ('failed' + redacted error) & POST /submissions/:id/retry recovery
//   3. cloud-baas-store.readEnvironmentProfileBundle security boundaries:
//      - Missing env, valid read with host-path stripping, path-traversal 400, symlink escape 400, oversize 413
//   4. End-to-end Studio Account Vault & Desktop AccountManagerStore source attribution & filtering:
//      - account-vault-store.mjs ingestAccount + listAccounts (byProduct, byTenant, productId/tenantId/operator/search)
//      - account-manager-store.mjs server mode & local mode preserving tenantId/productId/platformType/sourceOperator/sourcePayload
//      - dep-boundary-guard --strict 0 violations & promo-cloud.tsx L4 forbidden marker zero-leakage check
//
// SAFETY GUARANTEES (AGENTS.md):
//   - All HTTP servers bind strictly to 127.0.0.1 ephemeral ports (port 0) and close in finally blocks.
//   - All temporary files live under os.tmpdir() and are cleaned up in test.after().
//   - NEVER spawns real Camoufox/Xvnc/openbox or touches production PostgreSQL or /opt/camoufox-cloud.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { createCloudBaasStore, resolveProfileKey } from '../ops/cloud-server/core/cloud-baas-store.mjs';
import { createPublicBaasServer } from '../ops/cloud-server/core/cloud-baas-sessions.mjs';
import {
    createCamoufoxEphemeralLauncher,
    createLocalStreamNodeAdapter
} from '../ops/cloud-server/core/cloud-browser-runtime.mjs';
import {
    ALL_VAULT_SCOPES,
    VAULT_SCOPES
} from '../fingerprint/shared/contracts/account-vault-contract.mjs';
import { generateKekRing } from '../ops/cloud-server/account-vault-crypto.mjs';
import { createAccountVaultBlobStore } from '../ops/cloud-server/account-vault-blobs.mjs';
import { createAccountVaultStore } from '../ops/cloud-server/account-vault-store.mjs';
import { createAccountVaultRouteHandler } from '../ops/cloud-server/account-vault-routes.mjs';
import { createPromoChannelCloudPlugin } from '../extensions/promo-channel/cloud-plugin.mjs';
import { computeDeterministicAcctId } from '../extensions/promo-channel/promo-portal-store.mjs';
import { createAccountManagerStore } from '../fingerprint/desktop/account-manager-store.mjs';
import { loadProductManifest } from '../ops/scripts/product-manifest.mjs';
import { evaluateDepBoundaries } from '../ops/scripts/dep-boundary-guard.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const trackedTempDirs = new Set();

function makeTempDir(prefix = 'cfx-promo-vault-') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    trackedTempDirs.add(dir);
    return dir;
}

test.after(() => {
    for (const dir of [...trackedTempDirs]) {
        try {
            fs.rmSync(dir, { recursive: true, force: true });
        } catch {
            // best-effort cleanup
        }
        trackedTempDirs.delete(dir);
    }
});

function cloneVal(v) {
    if (Buffer.isBuffer(v)) return Buffer.from(v);
    if (v === null || v === undefined || typeof v !== 'object') return v;
    if (v instanceof Date) return new Date(v.getTime());
    if (Array.isArray(v)) return v.map(cloneVal);
    const out = {};
    for (const [k, val] of Object.entries(v)) out[k] = cloneVal(val);
    return out;
}

function makePgError(message, code) {
    const err = new Error(message);
    err.code = code;
    return err;
}

/**
 * Lightweight in-memory PostgreSQL simulator for createAccountVaultStore supporting
 * accounts (incl. tenant_id, product_id, platform_type, payload_jsonb), credentials,
 * events, devices, device_snapshots, leases, machine_tokens & audit_logs.
 */
function createVaultPgSimulator({ nowFn = () => new Date() } = {}) {
    const state = {
        tables: new Set([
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
            'vault.resource_leases',
            'vault.account_grants',
            'vault.cloud_stream_sessions'
        ]),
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
        seq: { audit: 1, events: 1, phone: 1 }
    };

    function buildAccountListRows() {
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
                const cands = state.devices
                    .filter((d) => d.account_id === a.id)
                    .sort((x, y) => String(y.updated_at).localeCompare(String(x.updated_at)));
                effDev = cands[0] || null;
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
                lease_unclean_exit_flag: lease?.unclean_exit_flag ?? false
            };
        });
    }

    async function exec(rawSql, params = []) {
        const norm = String(rawSql || '').replace(/\s+/g, ' ').trim();
        for (const p of params) {
            if (typeof p === 'string' && p.includes('\0')) {
                throw makePgError('invalid byte sequence for encoding "UTF8": 0x00', '22021');
            }
        }
        if (norm === 'SELECT NOW() AS db_now') {
            return { rows: [{ db_now: nowFn() }] };
        }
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
                created_at: createdAt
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

        // Account list & single account join query
        if (norm.includes('FROM vault.accounts a LEFT JOIN vault.account_oauth_tokens ot')) {
            let rows = buildAccountListRows();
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

        // INSERT & UPDATE vault.accounts (with tenant_id, product_id, platform_type, payload_jsonb)
        if (norm.startsWith('INSERT INTO vault.accounts (')) {
            const [
                id, email, acctId, stage, lastEvent, nowIso,
                tenantId, productId, platformType, payloadJson
            ] = params;
            if (state.accounts.some((a) => a.email.toLowerCase() === String(email).toLowerCase() || a.acct_id === acctId)) {
                throw makePgError('duplicate account', '23505');
            }
            const parsedPayload = typeof payloadJson === 'string'
                ? JSON.parse(payloadJson)
                : (payloadJson && typeof payloadJson === 'object' ? cloneVal(payloadJson) : {});
            const row = {
                id,
                email,
                acct_id: acctId,
                tenant_id: tenantId || 'default',
                product_id: productId || 'platform-studio',
                platform_type: platformType || 'google',
                payload_jsonb: parsedPayload,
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
                if (params.length >= 32) {
                    row.tenant_id = params[28];
                    row.product_id = params[29];
                    row.platform_type = params[30];
                    row.payload_jsonb = typeof params[31] === 'string' ? JSON.parse(params[31]) : cloneVal(params[31]);
                }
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
            return { rows: row ? [cloneVal(row)] : [] };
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

        // Events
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

        // Leases
        if (norm.startsWith('SELECT * FROM vault.account_leases WHERE account_id = $1::uuid')) {
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            return { rows: row ? [cloneVal(row)] : [] };
        }

        // Devices & snapshots
        if (norm.startsWith('SELECT account_id FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return { rows: row ? [{ account_id: row.account_id }] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return { rows: row ? [cloneVal(row)] : [] };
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
                updated_at: params[15]
            });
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
                row.identity_sha256 = params[16] ?? row.identity_sha256;
                row.spec_schema_version = Number(params[17] || row.spec_schema_version || 1);
            }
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

        throw new Error(`Unhandled SQL in VaultPgSimulator: ${norm}`);
    }

    return {
        state,
        query: (sql, params) => exec(sql, params),
        withTransaction: async (fn) => fn({ query: (sql, params) => exec(sql, params) })
    };
}

function createFakeChildProcess() {
    const proc = new EventEmitter();
    proc.exitCode = null;
    proc.signalCode = null;
    proc.stderr = new EventEmitter();
    proc.kill = () => {
        if (proc.exitCode === null) {
            proc.exitCode = 0;
            proc.emit('exit', 0, null);
            proc.emit('close', 0, null);
        }
    };
    return proc;
}

function createPromoDiskFakeEngine() {
    const launches = [];
    const stopCalls = [];

    const sessionEngine = {
        async launch(spec, opts) {
            const profileId = spec.profileId || spec.id;
            const profilesDir = opts?.profilesDir;
            assert.ok(profilesDir, 'fakeEngine requires opts.profilesDir');
            const profileDir = path.join(profilesDir, profileId);
            fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });

            const metaFile = path.join(profileDir, 'profile.json');
            const stateFile = path.join(profileDir, 'storage-state.json');

            const profileMeta = {
                id: profileId,
                profileId,
                profileDir,
                storageStatePath: stateFile,
                userDataDir: path.join(profileDir, 'ff-data'),
                os: 'windows',
                deviceModel: 'PromoCloud-Win11',
                resolvedLocale: 'en-US',
                resolvedTimezoneId: 'America/New_York',
                identitySha256: 'a'.repeat(64)
            };
            fs.writeFileSync(metaFile, JSON.stringify(profileMeta, null, 2), { mode: 0o600 });

            const initialState = {
                cookies: [
                    { name: 'SID', value: 'promo-sid-1', domain: '.google.com', path: '/' },
                    { name: 'HSID', value: 'promo-hsid-1', domain: '.google.com', path: '/' },
                    { name: 'SSID', value: 'promo-ssid-1', domain: '.google.com', path: '/' }
                ],
                savedOnStop: false,
                launchCount: launches.length + 1
            };
            fs.writeFileSync(stateFile, JSON.stringify(initialState, null, 2), { mode: 0o600 });

            const page = new EventEmitter();
            let currentUrl = 'about:blank';
            page.url = () => currentUrl;
            page.goto = async (url) => { currentUrl = url; };
            const pwCtx = new EventEmitter();
            pwCtx.pages = () => [page];

            const rec = { profileId, profilesDir, profileDir, metaFile, stateFile, spec };
            launches.push(rec);

            return {
                profileId,
                specHash: 'b'.repeat(64),
                getPlaywrightContext: () => pwCtx,
                async gracefulStop(reason) {
                    stopCalls.push({ profileId, profileDir, reason });
                    if (fs.existsSync(profileDir)) {
                        fs.writeFileSync(
                            stateFile,
                            JSON.stringify({
                                ...initialState,
                                savedOnStop: true,
                                lastStopReason: reason
                            }, null, 2),
                            { mode: 0o600 }
                        );
                    }
                    return { stateSaved: true, revision: 1 };
                }
            };
        }
    };

    return { sessionEngine, launches, stopCalls };
}

function createFakeLocalAdapter({ sessionEngine, tmpRoot, nowImpl = () => Date.now() }) {
    const launcher = createCamoufoxEphemeralLauncher({ sessionEngine, tmpRoot, nowImpl });
    return createLocalStreamNodeAdapter({
        nodeId: 'test-promo-node',
        usedDisplays: new Set(),
        useUnixSocket: false,
        openboxSettleMs: 0,
        waitTimeoutMs: 1000,
        terminateTimeoutMs: 500,
        spawnImpl: () => createFakeChildProcess(),
        waitForEndpointImpl: async () => true,
        checkPortFreeImpl: async () => true,
        pathExistsImpl: () => false,
        launchBrowserImpl: launcher,
        nowImpl
    });
}

async function startRealVaultHttpServer({ blobDir, nowFn = () => new Date() }) {
    const pgSim = createVaultPgSimulator({ nowFn });
    const kekRing = generateKekRing();
    const blobStore = createAccountVaultBlobStore({ blobDir });
    const vaultStore = createAccountVaultStore({ db: pgSim, kekRing, blobStore, nowFn });

    const observedRequests = [];
    let forceOutageError = null;

    const sendJson = (res, status, payload) => {
        const body = JSON.stringify(payload);
        res.writeHead(status, {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': String(Buffer.byteLength(body))
        });
        res.end(body);
    };
    const server = http.createServer(async (req, res) => {
        const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', async () => {
            const rawBody = Buffer.concat(chunks).toString('utf8');
            let parsedBody = null;
            try { parsedBody = rawBody ? JSON.parse(rawBody) : null; } catch {}
            observedRequests.push({
                method: req.method,
                pathname: reqUrl.pathname,
                search: reqUrl.search,
                headers: req.headers,
                body: parsedBody
            });

            if (forceOutageError && reqUrl.pathname.startsWith('/api/v1/')) {
                sendJson(res, 503, { error: forceOutageError, code: 'vault_temporarily_unavailable' });
                return;
            }

            const perReqHandler = createAccountVaultRouteHandler({
                vaultStore,
                sendJson,
                readJsonBody: async () => parsedBody || {},
                extractSessionToken: () => ''
            });
            try {
                const handled = await perReqHandler(req, res, reqUrl.pathname, '127.0.0.1');
                if (!handled) sendJson(res, 404, { error: 'Not Found' });
            } catch (err) {
                sendJson(res, Number(err?.statusCode || err?.status) || 500, { error: err?.message || 'Internal Error' });
            }
        });
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${server.address().port}`;

    // Create one-way write-only token for promo-cloud bridge + full admin read/write token for Studio
    const writeOnlyTokenRes = await vaultStore.createMachineToken({
        name: 'promo-portal-write-only',
        machineId: 'promo-portal-gw',
        scopes: [
            VAULT_SCOPES.ACCOUNTS_WRITE,
            VAULT_SCOPES.CREDENTIALS_WRITE,
            VAULT_SCOPES.DEVICES_PUSH
        ]
    });
    const studioAdminTokenRes = await vaultStore.createMachineToken({
        name: 'studio-admin-reader',
        machineId: 'studio-admin-mac',
        scopes: [...ALL_VAULT_SCOPES]
    });

    return {
        url,
        server,
        pgSim,
        vaultStore,
        observedRequests,
        writeOnlyToken: writeOnlyTokenRes.token,
        studioAdminToken: studioAdminTokenRes.token,
        setOutageError: (msg) => { forceOutageError = msg; },
        async close() {
            try { server.closeAllConnections?.(); } catch {}
            await new Promise((resolve) => server.close(() => resolve()));
        }
    };
}

async function apiJson(baseUrl, apiPath, { method = 'GET', token = '', body = undefined, headers = {} } = {}) {
    const reqHeaders = { Accept: 'application/json', ...headers };
    if (token) reqHeaders.Authorization = `Bearer ${token}`;
    const init = { method, headers: reqHeaders };
    if (body !== undefined) {
        reqHeaders['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
    }
    const res = await fetch(`${baseUrl}${apiPath}`, init);
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = { rawText: text }; }
    return { status: res.status, ok: res.ok, json, text, headers: res.headers };
}

// ============================================================================
// 1 & 2. Full Loopback E2E: Promo Portal <-> Real Studio Account Vault <-> AccountManagerStore
// ============================================================================
test('Promo portal auth, 429 rate-limit, operator 403 isolation, graceful-stop submission, zero-plaintext SQLite, real one-way Vault backflow, retry & Studio source filtering', async () => {
    const promoDataDir = makeTempDir('cfx-promo-portal-data-');
    const promoTmpRoot = makeTempDir('cfx-promo-portal-tmp-');
    const vaultBlobDir = makeTempDir('cfx-vault-blobs-');

    let clockMs = Date.parse('2026-12-28T04:00:00.000Z');
    const nowImpl = () => clockMs;

    const vaultSrv = await startRealVaultHttpServer({
        blobDir: vaultBlobDir,
        nowFn: () => new Date(clockMs)
    });

    const fakeEngine = createPromoDiskFakeEngine();
    const adapter = createFakeLocalAdapter({
        sessionEngine: fakeEngine.sessionEngine,
        tmpRoot: promoTmpRoot,
        nowImpl
    });

    const s2sPromoToken = 'cfx_s2s_promo_manager_001';
    const s2sOtherToken = 'cfx_s2s_other_tenant_002';

    const promoPlugin = createPromoChannelCloudPlugin({
        dataDir: promoDataDir,
        nowImpl,
        vaultBridge: {
            url: vaultSrv.url,
            token: vaultSrv.writeOnlyToken,
            machineId: 'promo-portal-gw'
        }
    });

    const promoGw = createPublicBaasServer({
        productId: 'promo-cloud',
        dataDir: promoDataDir,
        streamNodeAdapter: adapter,
        cloudPlugins: [promoPlugin],
        nowImpl,
        s2sTokens: {
            [s2sPromoToken]: { tenantId: 'promo' },
            [s2sOtherToken]: { tenantId: 'other-tenant' }
        }
    });

    await promoGw.ensurePluginsReady();
    await new Promise((resolve) => promoGw.server.listen(0, '127.0.0.1', resolve));
    const promoBase = `http://127.0.0.1:${promoGw.server.address().port}`;

    try {
        // 1a. Verify write-only machine token CANNOT read Studio accounts or reveal credentials (Option A redline)
        const writeOnlyReadAttempt = await apiJson(vaultSrv.url, '/api/v1/accounts', {
            token: vaultSrv.writeOnlyToken
        });
        assert.equal(writeOnlyReadAttempt.status, 403, 'Write-only promo Vault token MUST be blocked from reading accounts');

        const writeOnlyRevealAttempt = await apiJson(vaultSrv.url, '/api/v1/accounts/anyone@gmail.com/reveal', {
            method: 'POST',
            token: vaultSrv.writeOnlyToken,
            body: { field: 'password' }
        });
        assert.equal(writeOnlyRevealAttempt.status, 403, 'Write-only promo Vault token MUST be blocked from revealing secrets');

        // 1b. Health endpoint reports portal & Vault bridge ready
        const health = await apiJson(promoBase, '/api/ext/promo/health');
        assert.equal(health.status, 200);
        assert.equal(health.json.portalEnabled, true);
        assert.equal(health.json.vaultBridgeConfigured, true);

        // 1c. S2S creates promo operators dt01 & dt02 (+ cross-tenant 403 check)
        const createDt01 = await apiJson(promoBase, '/api/ext/promo/s2s/operators', {
            method: 'POST',
            token: s2sPromoToken,
            body: { username: 'dt01', password: 'Dt01StrongPassword!', displayName: '地推员一号', tenantId: 'promo' }
        });
        assert.equal(createDt01.status, 201);
        assert.equal(createDt01.json.operator.username, 'dt01');
        assert.equal(createDt01.json.operator.tenantId, 'promo');

        const createDt02 = await apiJson(promoBase, '/api/ext/promo/s2s/operators', {
            method: 'POST',
            token: s2sPromoToken,
            body: { username: 'dt02', password: 'Dt02StrongPassword!', displayName: '地推员二号', tenantId: 'promo' }
        });
        assert.equal(createDt02.status, 201);

        const crossTenantCreate = await apiJson(promoBase, '/api/ext/promo/s2s/operators', {
            method: 'POST',
            token: s2sOtherToken,
            body: { username: 'intruder', password: 'IntruderPassword!', tenantId: 'promo' }
        });
        assert.equal(crossTenantCreate.status, 403);
        assert.equal(crossTenantCreate.json.code, 'tenant_mismatch');

        const s2sList = await apiJson(promoBase, '/api/ext/promo/s2s/operators', { token: s2sPromoToken });
        assert.equal(s2sList.status, 200);
        assert.equal(s2sList.json.total, 2);

        // 1d. Login for dt01 & dt02, logout revocation, disable revocation & brute-force 429
        const loginDt01 = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt01', password: 'Dt01StrongPassword!' }
        });
        assert.equal(loginDt01.status, 200);
        assert.ok(loginDt01.json.token.startsWith('cfx_pm_'));
        const dt01Token = loginDt01.json.token;

        const loginDt02 = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt02', password: 'Dt02StrongPassword!' }
        });
        assert.equal(loginDt02.status, 200);
        const dt02Token = loginDt02.json.token;

        // Logout immediately revokes token
        const loginTemp = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt01', password: 'Dt01StrongPassword!' }
        });
        assert.equal(loginTemp.status, 200);
        const logoutRes = await apiJson(promoBase, '/api/ext/promo/auth/logout', {
            method: 'POST',
            token: loginTemp.json.token
        });
        assert.equal(logoutRes.status, 200);
        const afterLogoutMe = await apiJson(promoBase, '/api/ext/promo/auth/me', {
            token: loginTemp.json.token
        });
        assert.equal(afterLogoutMe.status, 401);
        assert.equal(afterLogoutMe.json.code, 'promo_session_invalid');

        // Disabling operator via S2S PATCH revokes active session & blocks login (403)
        const createTempOp = await apiJson(promoBase, '/api/ext/promo/s2s/operators', {
            method: 'POST',
            token: s2sPromoToken,
            body: { username: 'dt_temp', password: 'TempPassword123!', displayName: '临时地推员' }
        });
        assert.equal(createTempOp.status, 201);
        const tempLogin = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt_temp', password: 'TempPassword123!' }
        });
        assert.equal(tempLogin.status, 200);
        const disableOp = await apiJson(
            promoBase,
            `/api/ext/promo/s2s/operators/${encodeURIComponent(createTempOp.json.operator.id)}`,
            { method: 'PATCH', token: s2sPromoToken, body: { status: 'disabled' } }
        );
        assert.equal(disableOp.status, 200);
        const disabledTokenMe = await apiJson(promoBase, '/api/ext/promo/auth/me', { token: tempLogin.json.token });
        assert.equal(disabledTokenMe.status, 401);
        const disabledReLogin = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt_temp', password: 'TempPassword123!' }
        });
        assert.equal(disabledReLogin.status, 403);
        assert.equal(disabledReLogin.json.code, 'operator_disabled');

        // Start a fresh 60s IP rate-limit window after the disabled-operator login failure above
        clockMs += 65_000;

        // Brute-force protection: 8 failed login attempts within 60s -> 9th returns 429 too_many_login_attempts
        for (let i = 0; i < 8; i += 1) {
            const failTry = await apiJson(promoBase, '/api/ext/promo/auth/login', {
                method: 'POST',
                body: { username: 'dt02', password: `wrong-pass-${i}` }
            });
            assert.equal(failTry.status, 401);
        }
        const rateLimited = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt02', password: 'Dt02StrongPassword!' }
        });
        assert.equal(rateLimited.status, 429);
        assert.equal(rateLimited.json.code, 'too_many_login_attempts');
        assert.ok(Number(rateLimited.json.retryAfterSec) >= 1);

        // Advance virtual clock beyond 60s rate-limit window -> login succeeds again cleanly
        clockMs += 65_000;
        const recoveredLogin = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt02', password: 'Dt02StrongPassword!' }
        });
        assert.equal(recoveredLogin.status, 200);

        // 1e. dt01 launches persistent cloud browser; dt02 is strictly blocked (403) on launch/stop/submit
        const launchDt01 = await apiJson(promoBase, '/api/ext/promo/browsers/launch', {
            method: 'POST',
            token: dt01Token,
            body: {
                subjectLabel: '地推谷歌上号环境-01',
                startUrl: 'https://accounts.google.com/signup'
            }
        });
        assert.equal(launchDt01.status, 200);
        assert.equal(launchDt01.json.reused, false);
        assert.ok(launchDt01.json.sessionId);
        assert.ok(launchDt01.json.subjectId.startsWith('promo-dt01-'));
        assert.ok(launchDt01.json.viewerUrl.includes('/viewer.html?ticket='));

        const dt01EnvId = launchDt01.json.subjectId;
        const dt01SessId = launchDt01.json.sessionId;

        const dt01Envs = await apiJson(promoBase, '/api/ext/promo/my/environments', { token: dt01Token });
        assert.equal(dt01Envs.status, 200);
        assert.equal(dt01Envs.json.total, 1);
        assert.equal(dt01Envs.json.items[0].subjectId, dt01EnvId);
        assert.equal(dt01Envs.json.items[0].isRunning, true);

        const dt02Envs = await apiJson(promoBase, '/api/ext/promo/my/environments', { token: dt02Token });
        assert.equal(dt02Envs.status, 200);
        assert.equal(dt02Envs.json.total, 0, 'dt02 MUST NOT see dt01 environments');

        const dt02HijackLaunch = await apiJson(promoBase, '/api/ext/promo/browsers/launch', {
            method: 'POST',
            token: dt02Token,
            body: { subjectId: dt01EnvId }
        });
        assert.equal(dt02HijackLaunch.status, 403);
        assert.equal(dt02HijackLaunch.json.code, 'operator_environment_forbidden');

        const dt02HijackStop = await apiJson(
            promoBase,
            `/api/ext/promo/browsers/${encodeURIComponent(dt01SessId)}/stop`,
            { method: 'POST', token: dt02Token }
        );
        assert.equal(dt02HijackStop.status, 403);
        assert.equal(dt02HijackStop.json.code, 'operator_environment_forbidden');

        const dt02HijackSubmit = await apiJson(promoBase, '/api/ext/promo/accounts/submit', {
            method: 'POST',
            token: dt02Token,
            body: { subjectId: dt01EnvId, email: 'hijack@gmail.com' }
        });
        assert.equal(dt02HijackSubmit.status, 403);
        assert.equal(dt02HijackSubmit.json.code, 'operator_environment_forbidden');

        // 1f. dt01 submits account while browser is STILL running -> graceful stop first -> real Vault ingest + bundle push
        const secretPassword = 'PROMO_SUPER_SECRET_PASSWORD_999!';
        const secretTotp = 'JBSWY3DPEHPK3PXP';
        const secretPhone = '+15550198888';
        const submitEmail = 'PromoAlice01@Gmail.com';
        const expectedAcctId = computeDeterministicAcctId(submitEmail);

        const submitRes = await apiJson(promoBase, '/api/ext/promo/accounts/submit', {
            method: 'POST',
            token: dt01Token,
            body: {
                subjectId: dt01EnvId,
                sessionId: dt01SessId,
                email: submitEmail,
                password: secretPassword,
                totpSecret: secretTotp,
                recoveryEmail: 'alice.recov@example.com',
                recoveryPhone: secretPhone,
                platformType: 'google',
                note: '深圳地推批次A'
            }
        });
        assert.equal(submitRes.status, 200);
        const sub = submitRes.json.submission;
        assert.equal(sub.email, 'promoalice01@gmail.com');
        assert.equal(sub.acctId, expectedAcctId);
        assert.equal(sub.productId, 'promo-cloud');
        assert.equal(sub.tenantId, 'promo');
        assert.equal(sub.vaultSyncStatus, 'synced');
        assert.equal(sub.vaultBundleSynced, true);
        assert.equal(sub.vaultSyncError, null);
        assert.equal(sub.vaultDeviceId, expectedAcctId);

        // Response MUST NEVER echo secrets or vaultToken
        for (const forbidden of [secretPassword, secretTotp, secretPhone, vaultSrv.writeOnlyToken, promoDataDir]) {
            assert.equal(submitRes.text.includes(forbidden), false, `Submit response leaked forbidden text: ${forbidden}`);
        }

        // Verify browser was gracefully stopped BEFORE bundle snapshot was read (AGENTS.md §5)
        assert.ok(
            fakeEngine.stopCalls.some((c) => c.reason === 'promo_account_submitted'),
            'Running browser MUST be gracefully stopped with reason=promo_account_submitted before snapshot read'
        );

        // Verify REAL Vault HTTP server received exact ingest & bundle calls
        const ingestCall = vaultSrv.observedRequests.find(
            (r) => r.method === 'POST' && r.pathname === '/api/v1/accounts/ingest' && r.body?.email === 'promoalice01@gmail.com'
        );
        assert.ok(ingestCall, 'Studio Vault MUST receive POST /api/v1/accounts/ingest');
        assert.equal(ingestCall.body.productId, 'promo-cloud');
        assert.equal(ingestCall.body.tenantId, 'promo');
        assert.equal(ingestCall.body.platformType, 'google');
        assert.equal(ingestCall.body.payload.operatorId, 'dt01');
        assert.equal(ingestCall.body.payload.environmentSubjectId, dt01EnvId);
        assert.equal(ingestCall.body.payload.note, '深圳地推批次A');
        assert.equal(ingestCall.body.credentials.password, secretPassword);
        assert.equal(ingestCall.body.credentials.totpSecret, secretTotp);

        const bundleCall = vaultSrv.observedRequests.find(
            (r) => r.method === 'POST' && r.pathname === `/api/v1/devices/${encodeURIComponent(expectedAcctId)}/bundle`
        );
        assert.ok(bundleCall, 'Studio Vault MUST receive POST /api/v1/devices/:acctId/bundle');
        assert.equal(bundleCall.body.storageMode, 'snapshot');
        assert.equal(bundleCall.body.baseRevision, 0);
        assert.equal(bundleCall.body.accountIdOrEmail, 'promoalice01@gmail.com');
        assert.equal(bundleCall.body.profileSpec.id, expectedAcctId);
        assert.equal(bundleCall.body.profileSpec.profileId, expectedAcctId);
        assert.equal(bundleCall.body.profileSpec.identitySha256, 'a'.repeat(64));
        assert.equal(bundleCall.body.profileSpec.profileDir, undefined);
        assert.equal(bundleCall.body.profileSpec.storageStatePath, undefined);
        assert.equal(bundleCall.body.profileSpec.userDataDir, undefined);
        assert.equal(bundleCall.body.storageState.savedOnStop, true, 'Bundle storageState MUST reflect post-gracefulStop flush');

        // Direct SQLite inspection of promo-portal.sqlite (0o600): ZERO plaintext secrets on disk!
        const portalDbPath = path.join(promoDataDir, 'promo-portal.sqlite');
        assert.equal(fs.existsSync(portalDbPath), true);
        assert.equal(fs.statSync(portalDbPath).mode & 0o777, 0o600);
        const inspectPortalDb = new DatabaseSync(portalDbPath, { readOnly: true });
        try {
            const opsRows = inspectPortalDb.prepare('SELECT * FROM promo_operators').all();
            const sessRows = inspectPortalDb.prepare('SELECT * FROM promo_web_sessions').all();
            const subRows = inspectPortalDb.prepare('SELECT * FROM promo_submissions').all();
            const dump = JSON.stringify({ opsRows, sessRows, subRows });
            for (const secret of [
                secretPassword,
                secretTotp,
                secretPhone,
                'Dt01StrongPassword!',
                dt01Token,
                vaultSrv.writeOnlyToken
            ]) {
                assert.equal(dump.includes(secret), false, `promo-portal.sqlite MUST NEVER persist plaintext secret: ${secret}`);
            }
            assert.equal(subRows.length, 1);
            assert.equal(subRows[0].vault_sync_status, 'synced');
            assert.equal(subRows[0].vault_bundle_synced, 1);
        } finally {
            inspectPortalDb.close();
        }

        // dt02 cannot retry dt01's submission
        const dt02RetryAttempt = await apiJson(
            promoBase,
            `/api/ext/promo/submissions/${encodeURIComponent(sub.id)}/retry`,
            { method: 'POST', token: dt02Token }
        );
        assert.equal(dt02RetryAttempt.status, 403);
        assert.equal(dt02RetryAttempt.json.code, 'operator_submission_forbidden');

        // ------------------------------------------------------------------
        // 2. Vault Outage Degradation ('failed' + error redaction) & Retry Recovery
        // ------------------------------------------------------------------
        const launchRetryEnv = await apiJson(promoBase, '/api/ext/promo/browsers/launch', {
            method: 'POST',
            token: dt01Token,
            body: { subjectLabel: '地推重试环境-02' }
        });
        assert.equal(launchRetryEnv.status, 200);

        vaultSrv.setOutageError('upstream down at /opt/camoufox-cloud/secret.db with Bearer cfx_m_LEAKED_TOKEN');
        const failedSubmit = await apiJson(promoBase, '/api/ext/promo/accounts/submit', {
            method: 'POST',
            token: dt01Token,
            body: {
                subjectId: launchRetryEnv.json.subjectId,
                email: 'promoretry02@gmail.com',
                note: '网络抖动重试批次'
            }
        });
        assert.equal(failedSubmit.status, 200);
        const failedSub = failedSubmit.json.submission;
        assert.equal(failedSub.vaultSyncStatus, 'failed');
        assert.equal(failedSub.vaultBundleSynced, false);
        assert.ok(failedSub.vaultSyncError);
        assert.equal(failedSub.vaultSyncError.includes('/opt/camoufox-cloud'), false, 'error must redact host paths');
        assert.equal(failedSub.vaultSyncError.includes('cfx_m_LEAKED_TOKEN'), false, 'error must redact bearer tokens');

        // Restore Vault connectivity -> dt01 retries submission -> succeeds cleanly!
        vaultSrv.setOutageError(null);
        const retryRes = await apiJson(
            promoBase,
            `/api/ext/promo/submissions/${encodeURIComponent(failedSub.id)}/retry`,
            { method: 'POST', token: dt01Token }
        );
        assert.equal(retryRes.status, 200);
        assert.equal(retryRes.json.submission.vaultSyncStatus, 'synced');
        assert.equal(retryRes.json.submission.vaultBundleSynced, true);
        assert.equal(retryRes.json.submission.vaultSyncError, null);

        // S2S submissions view & operator /auth/me stats
        const s2sSubs = await apiJson(promoBase, '/api/ext/promo/s2s/submissions?operatorUsername=dt01', {
            token: s2sPromoToken
        });
        assert.equal(s2sSubs.status, 200);
        assert.equal(s2sSubs.json.total, 2);

        const meStats = await apiJson(promoBase, '/api/ext/promo/auth/me', { token: dt01Token });
        assert.equal(meStats.status, 200);
        assert.equal(meStats.json.stats.environmentsTotal, 2);
        assert.equal(meStats.json.stats.submissionsTotal, 2);
        assert.equal(meStats.json.stats.submissionsSynced, 2);

        // ------------------------------------------------------------------
        // 4. Studio Account Vault & Desktop AccountManagerStore End-to-End Source Filtering
        // ------------------------------------------------------------------
        // Also ingest an internal platform-studio account and a cloud-baas pool account into the SAME Vault
        await vaultSrv.vaultStore.ingestAccount({
            email: 'internal.studio01@gmail.com',
            accountPatch: { stage: 'final' }
        });
        await vaultSrv.vaultStore.ingestAccount({
            email: 'pool.baas01@gmail.com',
            tenantId: 'pool-taizi',
            productId: 'cloud-baas',
            platformType: 'google',
            payload: { operatorId: 'pool-op-7', note: '号池自动上号' },
            accountPatch: { stage: 'final' }
        });

        // Verify Vault HTTP GET /api/v1/accounts with source filters & summary.byProduct/byTenant
        const allVaultRes = await apiJson(vaultSrv.url, '/api/v1/accounts', {
            token: vaultSrv.studioAdminToken
        });
        assert.equal(allVaultRes.status, 200);
        assert.equal(allVaultRes.json.items.length, 4);
        assert.deepEqual(allVaultRes.json.summary.byProduct, {
            'promo-cloud': 2,
            'platform-studio': 1,
            'cloud-baas': 1
        });
        assert.deepEqual(allVaultRes.json.summary.byTenant, {
            promo: 2,
            default: 1,
            'pool-taizi': 1
        });

        const promoOnlyVault = await apiJson(vaultSrv.url, '/api/v1/accounts?productId=promo-cloud&operator=dt01', {
            token: vaultSrv.studioAdminToken
        });
        assert.equal(promoOnlyVault.status, 200);
        assert.equal(promoOnlyVault.json.items.length, 2);
        const aliceItem = promoOnlyVault.json.items.find((x) => x.email === 'promoalice01@gmail.com');
        assert.ok(aliceItem);
        assert.equal(aliceItem.productId, 'promo-cloud');
        assert.equal(aliceItem.tenantId, 'promo');
        assert.equal(aliceItem.sourceOperator, 'dt01');
        assert.equal(aliceItem.sourcePayload.note, '深圳地推批次A');
        assert.equal(aliceItem.hasPassword, true);
        assert.equal(aliceItem.has2fa, true);
        assert.equal(aliceItem.device.primaryNativeProfileId, expectedAcctId);
        assert.equal(aliceItem.device.hasStorageState, true);
        assert.equal(aliceItem.device.loginCookieCount, 3);

        // Verify Studio Desktop AccountManagerStore (server mode) preserves source fields & filters cleanly
        const studioProfilesDir = makeTempDir('cfx-studio-profiles-');
        const mgrStore = createAccountManagerStore({
            mode: 'server',
            getProfilesDir: () => studioProfilesDir,
            getVaultClient: () => ({
                isConfigured: () => true,
                listPendingUploads: () => [],
                listAccounts: async () => {
                    const r = await apiJson(vaultSrv.url, '/api/v1/accounts', { token: vaultSrv.studioAdminToken });
                    return r.json;
                }
            })
        });

        const mgrAll = await mgrStore.listAccounts();
        assert.equal(mgrAll.items.length, 4);
        assert.deepEqual(mgrAll.summary.byProduct, {
            'promo-cloud': 2,
            'platform-studio': 1,
            'cloud-baas': 1
        });
        assert.deepEqual(mgrAll.summary.byTenant, {
            promo: 2,
            default: 1,
            'pool-taizi': 1
        });

        const mgrPromo = await mgrStore.listAccounts({ productId: 'promo-cloud' });
        assert.equal(mgrPromo.items.length, 2);
        assert.ok(mgrPromo.items.every((x) => x.productId === 'promo-cloud' && x.sourceOperator === 'dt01'));

        const mgrByOperator = await mgrStore.listAccounts({ operator: 'pool-op-7' });
        assert.equal(mgrByOperator.items.length, 1);
        assert.equal(mgrByOperator.items[0].email, 'pool.baas01@gmail.com');

        const mgrByNoteSearch = await mgrStore.listAccounts({ query: '深圳地推批次A' });
        assert.equal(mgrByNoteSearch.items.length, 1);
        assert.equal(mgrByNoteSearch.items[0].email, 'promoalice01@gmail.com');

        const mgrByOpSearch = await mgrStore.listAccounts({ query: 'dt01' });
        assert.equal(mgrByOpSearch.items.length, 2);
    } finally {
        await promoGw.close();
        await vaultSrv.close();
    }
});

// ============================================================================
// 3. readEnvironmentProfileBundle Security & Local AccountManagerStore Defaults
// ============================================================================
test('cloud-baas-store.readEnvironmentProfileBundle enforces path/symlink/size guards and strips host paths', () => {
    const dataDir = makeTempDir('cfx-read-bundle-data-');
    const outsideDir = makeTempDir('cfx-read-bundle-outside-');
    const outsideSecret = path.join(outsideDir, 'etc-secret.txt');
    fs.writeFileSync(outsideSecret, 'DO_NOT_READ');

    const store = createCloudBaasStore({ dataDir });
    try {
        // Missing environment returns exists: false
        const missing = store.readEnvironmentProfileBundle('promo', 'missing-env');
        assert.equal(missing.exists, false);
        assert.equal(missing.profileSpec, null);
        assert.equal(missing.storageState, null);

        // Path traversal rejected (400 invalid_identifier)
        assert.throws(
            () => store.readEnvironmentProfileBundle('promo', '../escape'),
            (err) => err?.status === 400 && err?.code === 'invalid_identifier'
        );

        // Valid persistent environment: strips profileDir / storageStatePath / userDataDir / nativeDir / trafficDir recursively (P1-3)
        const { tenantProfilesDir, profileId } = store.ensureTenantProfilesDir('promo', 'env-valid-01');
        const targetDir = path.join(tenantProfilesDir, profileId);
        fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
        fs.writeFileSync(
            path.join(targetDir, 'profile.json'),
            JSON.stringify({
                id: profileId,
                profileId,
                profileDir: targetDir,
                storageStatePath: path.join(targetDir, 'storage-state.json'),
                userDataDir: path.join(targetDir, 'userdata'),
                nativeDir: '/opt/leak/native',
                trafficDir: '/opt/leak/traffic',
                options: {
                    trafficDir: '/var/leak/options-traffic',
                    locale: 'en-US'
                },
                launchOptions: {
                    profileDir: '/tmp/leak/launch-profile',
                    nativeDir: '/tmp/leak/launch-native'
                },
                os: 'linux',
                identitySha256: 'c'.repeat(64)
            })
        );
        fs.writeFileSync(
            path.join(targetDir, 'storage-state.json'),
            JSON.stringify({ cookies: [{ name: 'SID', value: 'v1' }] })
        );

        const bundle = store.readEnvironmentProfileBundle('promo', 'env-valid-01');
        assert.equal(bundle.exists, true);
        assert.equal(bundle.profileId, profileId);
        assert.equal(bundle.profileSpec.os, 'linux');
        assert.equal(bundle.profileSpec.identitySha256, 'c'.repeat(64));
        assert.equal(bundle.profileSpec.profileDir, undefined);
        assert.equal(bundle.profileSpec.storageStatePath, undefined);
        assert.equal(bundle.profileSpec.userDataDir, undefined);
        assert.equal(bundle.profileSpec.nativeDir, undefined);
        assert.equal(bundle.profileSpec.trafficDir, undefined);
        assert.equal(bundle.profileSpec.options.trafficDir, undefined);
        assert.equal(bundle.profileSpec.options.locale, 'en-US');
        assert.equal(bundle.profileSpec.launchOptions.profileDir, undefined);
        assert.equal(bundle.profileSpec.launchOptions.nativeDir, undefined);
        const serializedBundle = JSON.stringify(bundle);
        for (const leaked of [dataDir, '/opt/leak', '/var/leak', '/tmp/leak']) {
            assert.equal(serializedBundle.includes(leaked), false, `Bundle MUST NOT leak host path: ${leaked}`);
        }
        assert.equal(bundle.storageState.cookies[0].name, 'SID');

        // Oversize file rejected (413 profile_bundle_too_large)
        assert.throws(
            () => store.readEnvironmentProfileBundle('promo', 'env-valid-01', { maxBytes: 16 }),
            (err) => err?.status === 413 && err?.code === 'profile_bundle_too_large'
        );

        // P1-3: Symlink pointing to a sibling profile directory in the SAME tenant MUST be rejected
        const siblingInfo = store.ensureTenantProfilesDir('promo', 'env-sibling-02');
        const siblingDir = path.join(siblingInfo.tenantProfilesDir, siblingInfo.profileId);
        fs.mkdirSync(siblingDir, { recursive: true, mode: 0o700 });
        const siblingSecretFile = path.join(siblingDir, 'storage-state.json');
        fs.writeFileSync(siblingSecretFile, JSON.stringify({ cookies: [{ name: 'SID', value: 'sibling-secret' }] }));
        const siblingLinkPath = path.join(targetDir, 'sibling-escape.json');
        fs.symlinkSync(siblingSecretFile, siblingLinkPath);
        assert.throws(
            () => store.readEnvironmentProfileBundle('promo', 'env-valid-01'),
            (err) => err?.status === 400 && err?.code === 'symlink_escape_rejected',
            'Symlink to sibling profile directory within same tenant MUST be blocked'
        );
        fs.unlinkSync(siblingLinkPath);

        // Escaping symlink outside tenant root rejected (400 symlink_escape_rejected)
        fs.symlinkSync(outsideSecret, path.join(targetDir, 'escape-link.json'));
        assert.throws(
            () => store.readEnvironmentProfileBundle('promo', 'env-valid-01'),
            (err) => err?.status === 400 && err?.code === 'symlink_escape_rejected'
        );
    } finally {
        store.close();
    }
});

// ============================================================================
// 4. Local AccountManagerStore Source Defaults + L4 Security Gate & Dep Boundary Check
// ============================================================================
test('AccountManagerStore local mode source defaults, promo-cloud frontend zero forbidden markers, and dep-boundary-guard --strict', async () => {
    const farmStateDir = makeTempDir('cfx-local-farm-state-');
    const profilesDir = makeTempDir('cfx-local-profiles-');

    fs.writeFileSync(
        path.join(farmStateDir, 'accounts-qr.jsonl'),
        [
            JSON.stringify({ email: 'local1@gmail.com', stage: 'final', ts: '2026-12-28T01:00:00Z' }),
            JSON.stringify({
                email: 'localpromo@gmail.com',
                stage: 'promo_submitted',
                productId: 'promo-cloud',
                tenantId: 'promo',
                sourcePayload: { operatorId: 'dt99', note: '本地台账测试' },
                ts: '2026-12-28T02:00:00Z'
            })
        ].join('\n') + '\n'
    );

    const localStore = createAccountManagerStore({
        mode: 'local',
        env: { CAMOUFOX_FARM_STATE_DIR: farmStateDir },
        getProfilesDir: () => profilesDir,
        disableDevFallback: true
    });

    const localRes = await localStore.listAccounts({ forceRefresh: true });
    assert.equal(localRes.configured, true);
    assert.equal(localRes.items.length, 2);
    assert.deepEqual(localRes.summary.byProduct, {
        'platform-studio': 1,
        'promo-cloud': 1
    });
    assert.deepEqual(localRes.summary.byTenant, {
        default: 1,
        promo: 1
    });

    const promoLocal = await localStore.listAccounts({ productId: 'promo-cloud' });
    assert.equal(promoLocal.items.length, 1);
    assert.equal(promoLocal.items[0].sourceOperator, 'dt99');
    assert.equal(promoLocal.items[0].sourcePayload.note, '本地台账测试');

    // Verify promo-cloud entry & cloud-plugin contain ZERO forbidden frontend/admin markers
    const promoManifest = loadProductManifest('promo-cloud', { repoRoot: REPO_ROOT });
    const promoEntrySrc = fs.readFileSync(
        path.join(REPO_ROOT, 'fingerprint', 'desktop', 'src', 'entries', 'promo-cloud.tsx'),
        'utf8'
    );
    const promoPluginSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'extensions', 'promo-channel', 'cloud-plugin.mjs'),
        'utf8'
    );
    for (const marker of promoManifest.securityGate.forbiddenFrontendMarkers) {
        assert.equal(promoEntrySrc.includes(marker), false, `promo-cloud.tsx leaked forbidden marker "${marker}"`);
    }
    assert.equal(promoPluginSrc.includes('/api/admin/'), false, 'promo cloud-plugin MUST NOT define /api/admin/* routes');

    // Strict architectural dependency boundaries must remain at 0 violations
    const depReport = evaluateDepBoundaries({ repoRoot: REPO_ROOT, strict: true });
    assert.equal(
        depReport.ok,
        true,
        `dep-boundary-guard --strict failed: ${JSON.stringify(depReport.violations)}`
    );
});

// ============================================================================
// 5. Security Audit Regressions (#172 / #176 / #177): P0-1 TLS Pin, P0-2 Origin
//    Conflict, P1-1 SSRF, P1-2 IP Brute-Force Bypass, P1-4 Retry/Kick/Tenant Revoke
// ============================================================================
function generateSelfSignedCert(dir, cn = '127.0.0.1') {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const keyPath = path.join(dir, 'key.pem');
    const certPath = path.join(dir, 'cert.pem');
    execFileSync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyPath,
        '-out', certPath,
        '-days', '1',
        '-subj', `/CN=${cn}`,
        '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'
    ], { stdio: 'pipe' });
    const certPem = fs.readFileSync(certPath, 'utf8');
    const keyPem = fs.readFileSync(keyPath, 'utf8');
    const x509 = new crypto.X509Certificate(certPem);
    return { keyPem, certPem, fingerprint256: x509.fingerprint256 };
}

test('Audit regression P0-1: Vault HTTPS SHA-256 certificate pin enforces pre-HTTP verification and fail-closes on invalid hex', async () => {
    const certDir = makeTempDir('cfx-p01-tls-cert-');
    const { keyPem, certPem, fingerprint256 } = generateSelfSignedCert(certDir);
    const validHex = fingerprint256.replace(/[^0-9a-f]/gi, '').toLowerCase();
    const wrongHex = (validHex[0] === '0' ? '1' : '0') + validHex.slice(1);

    let receivedRequests = 0;
    const httpsVaultSrv = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
        receivedRequests += 1;
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            const body = JSON.stringify({ ok: true, accountId: 'acct-tls-ok', deviceId: 'acct-tls-ok' });
            res.writeHead(200, {
                'Content-Type': 'application/json',
                'Content-Length': String(Buffer.byteLength(body))
            });
            res.end(body);
        });
    });
    await new Promise((resolve) => httpsVaultSrv.listen(0, '127.0.0.1', resolve));
    const httpsVaultUrl = `https://127.0.0.1:${httpsVaultSrv.address().port}`;

    async function runTlsPinCase({ tlsSha256, email }) {
        const dataDir = makeTempDir('cfx-p01-case-data-');
        const tmpRoot = makeTempDir('cfx-p01-case-tmp-');
        const fakeEngine = createPromoDiskFakeEngine();
        const adapter = createFakeLocalAdapter({ sessionEngine: fakeEngine.sessionEngine, tmpRoot });
        const s2sToken = 'cfx_s2s_p01_tls_mgr';
        const plugin = createPromoChannelCloudPlugin({
            dataDir,
            vaultBridge: {
                url: httpsVaultUrl,
                token: 'cfx_m_tls_pin_test_token',
                tlsSha256
            }
        });
        const gw = createPublicBaasServer({
            productId: 'promo-cloud',
            dataDir,
            streamNodeAdapter: adapter,
            cloudPlugins: [plugin],
            s2sTokens: { [s2sToken]: { tenantId: 'promo' } }
        });
        await gw.ensurePluginsReady();
        await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
        const base = `http://127.0.0.1:${gw.server.address().port}`;

        try {
            await apiJson(base, '/api/ext/promo/s2s/operators', {
                method: 'POST',
                token: s2sToken,
                body: { username: 'tlsop', password: 'TlsOpPassword123!' }
            });
            const login = await apiJson(base, '/api/ext/promo/auth/login', {
                method: 'POST',
                body: { username: 'tlsop', password: 'TlsOpPassword123!' }
            });
            const opToken = login.json.token;
            const launch = await apiJson(base, '/api/ext/promo/browsers/launch', {
                method: 'POST',
                token: opToken,
                body: { subjectLabel: 'TLS Pin Test' }
            });
            const submit = await apiJson(base, '/api/ext/promo/accounts/submit', {
                method: 'POST',
                token: opToken,
                body: { subjectId: launch.json.subjectId, email }
            });
            return submit;
        } finally {
            await gw.close();
        }
    }

    try {
        // Case 1: Wrong 64-hex fingerprint MUST abort TLS BEFORE sending any HTTP bytes (0 requests received)
        receivedRequests = 0;
        const wrongPinRes = await runTlsPinCase({ tlsSha256: wrongHex, email: 'wrongpin@gmail.com' });
        assert.equal(wrongPinRes.status, 200);
        assert.equal(wrongPinRes.json.submission.vaultSyncStatus, 'failed');
        assert.match(String(wrongPinRes.json.submission.vaultSyncError || ''), /fingerprint mismatch/i);
        assert.equal(receivedRequests, 0, 'Wrong TLS pin MUST abort before any HTTP request bytes reach the server');

        // Case 2: Malformed non-64-hex pin MUST fail closed immediately with 0 network requests
        receivedRequests = 0;
        const invalidPinRes = await runTlsPinCase({ tlsSha256: 'not-valid-hex-pin!', email: 'badpin@gmail.com' });
        assert.equal(invalidPinRes.status, 200);
        assert.equal(invalidPinRes.json.submission.vaultSyncStatus, 'failed');
        assert.match(String(invalidPinRes.json.submission.vaultSyncError || ''), /CAMOUFOX_PROMO_VAULT_TLS_SHA256|64 hex/i);
        assert.equal(receivedRequests, 0, 'Invalid TLS pin format MUST fail closed with 0 HTTP requests');

        // Case 3: Matching SHA-256 fingerprint succeeds against self-signed HTTPS Vault server
        receivedRequests = 0;
        const goodPinRes = await runTlsPinCase({ tlsSha256: fingerprint256, email: 'goodpin@gmail.com' });
        assert.equal(goodPinRes.status, 200);
        assert.equal(goodPinRes.json.submission.vaultSyncStatus, 'synced');
        assert.ok(receivedRequests >= 1, 'Matching SHA-256 TLS pin MUST allow HTTPS requests through');
    } finally {
        try { httpsVaultSrv.closeAllConnections?.(); } catch {}
        await new Promise((resolve) => httpsVaultSrv.close(() => resolve()));
    }
});

test('Audit regressions P0-2, P1-1, P1-2 & P1-4: origin conflict protection, SSRF block, IP rate-limit persistence, repeat bundle sync & operator disable/tenant revocation', async () => {
    const promoDataDir = makeTempDir('cfx-audit172-promo-data-');
    const promoTmpRoot = makeTempDir('cfx-audit172-promo-tmp-');
    const vaultBlobDir = makeTempDir('cfx-audit172-vault-blobs-');

    let clockMs = Date.parse('2026-12-28T06:00:00.000Z');
    const nowImpl = () => clockMs;

    const vaultSrv = await startRealVaultHttpServer({
        blobDir: vaultBlobDir,
        nowFn: () => new Date(clockMs)
    });

    const fakeEngine = createPromoDiskFakeEngine();
    const adapter = createFakeLocalAdapter({
        sessionEngine: fakeEngine.sessionEngine,
        tmpRoot: promoTmpRoot,
        nowImpl
    });

    const s2sWildcardToken = 'cfx_s2s_audit172_wildcard';
    const promoPlugin = createPromoChannelCloudPlugin({
        dataDir: promoDataDir,
        nowImpl,
        vaultBridge: {
            url: vaultSrv.url,
            token: vaultSrv.writeOnlyToken,
            machineId: 'promo-portal-audit172'
        }
    });
    const promoGw = createPublicBaasServer({
        productId: 'promo-cloud',
        dataDir: promoDataDir,
        streamNodeAdapter: adapter,
        cloudPlugins: [promoPlugin],
        nowImpl,
        s2sTokens: { [s2sWildcardToken]: { tenantId: '*' } }
    });

    await promoGw.ensurePluginsReady();
    await new Promise((resolve) => promoGw.server.listen(0, '127.0.0.1', resolve));
    const promoBase = `http://127.0.0.1:${promoGw.server.address().port}`;

    try {
        // Seed an internal Studio account in Vault before any promo activity
        await vaultSrv.vaultStore.ingestAccount({
            email: 'studio.internal@gmail.com',
            accountPatch: {
                stage: 'final',
                recoveryEmail: 'orig.studio@example.com'
            }
        });

        // Create dt01 & dt02
        const op1Res = await apiJson(promoBase, '/api/ext/promo/s2s/operators', {
            method: 'POST',
            token: s2sWildcardToken,
            body: { username: 'dt01', password: 'Dt01Password123!', displayName: '地推1', tenantId: 'promo' }
        });
        assert.equal(op1Res.status, 201);
        const op2Res = await apiJson(promoBase, '/api/ext/promo/s2s/operators', {
            method: 'POST',
            token: s2sWildcardToken,
            body: { username: 'dt02', password: 'Dt02Password123!', displayName: '地推2', tenantId: 'promo' }
        });
        assert.equal(op2Res.status, 201);

        // ------------------------------------------------------------------
        // P1-2: 7 failed logins on dt02 + 1 successful login on dt01 MUST NOT reset ipFailures;
        //       8th failure + next attempt triggers 429 too_many_login_attempts
        // ------------------------------------------------------------------
        for (let i = 0; i < 7; i += 1) {
            const f = await apiJson(promoBase, '/api/ext/promo/auth/login', {
                method: 'POST',
                body: { username: 'dt02', password: `bad-pw-${i}` }
            });
            assert.equal(f.status, 401);
        }
        const okDt01DuringSpray = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt01', password: 'Dt01Password123!' }
        });
        assert.equal(okDt01DuringSpray.status, 200);
        const dt01Token = okDt01DuringSpray.json.token;

        // 8th failure from the same IP reaches threshold; next attempt MUST return 429
        const eighthFail = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt02', password: 'bad-pw-7' }
        });
        assert.equal(eighthFail.status, 401);

        const blockedAfterSpray = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt02', password: 'Dt02Password123!' }
        });
        assert.equal(blockedAfterSpray.status, 429, 'Successful login on dt01 MUST NOT clear shared IP failure bucket');
        assert.equal(blockedAfterSpray.json.code, 'too_many_login_attempts');

        // Advance past 60s sliding window so dt02 can log in for remaining checks
        clockMs += 65_000;
        const dt02Login = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt02', password: 'Dt02Password123!' }
        });
        assert.equal(dt02Login.status, 200);
        const dt02Token = dt02Login.json.token;

        // ------------------------------------------------------------------
        // P1-1: Private/loopback proxy & startUrl SSRF rejection (400)
        // ------------------------------------------------------------------
        for (const badLaunchBody of [
            { proxy: 'http://127.0.0.1:5274' },
            { proxy: 'socks5://169.254.169.254:80' },
            { startUrl: 'http://127.0.0.1:8443/' },
            { startUrl: 'http://[::1]:5274/' }
        ]) {
            const ssrfRes = await apiJson(promoBase, '/api/ext/promo/browsers/launch', {
                method: 'POST',
                token: dt01Token,
                body: badLaunchBody
            });
            assert.equal(ssrfRes.status, 400, `Expected 400 SSRF block for ${JSON.stringify(badLaunchBody)}`);
            assert.match(String(ssrfRes.json.code || ''), /^blocked_private_/);
        }

        // ------------------------------------------------------------------
        // P0-2 & P1-4: Cross-product / cross-operator origin conflict (409) & same-operator repeat sync
        // ------------------------------------------------------------------
        const dt01Launch = await apiJson(promoBase, '/api/ext/promo/browsers/launch', {
            method: 'POST',
            token: dt01Token,
            body: { subjectLabel: 'dt01-env', startUrl: 'https://accounts.google.com/signup' }
        });
        assert.equal(dt01Launch.status, 200);
        const dt01EnvId = dt01Launch.json.subjectId;

        // 1) Submitting existing internal platform-studio email -> 409 account_origin_conflict, original row intact
        const studioHijack = await apiJson(promoBase, '/api/ext/promo/accounts/submit', {
            method: 'POST',
            token: dt01Token,
            body: {
                subjectId: dt01EnvId,
                email: 'studio.internal@gmail.com',
                recoveryEmail: 'hijacked@evil.example',
                password: 'HijackPassword123!'
            }
        });
        assert.equal(studioHijack.status, 409);
        assert.equal(studioHijack.json.code, 'account_origin_conflict');
        assert.equal(studioHijack.json.submission.vaultSyncStatus, 'failed');
        assert.equal(studioHijack.json.submission.vaultSyncError, 'account_origin_conflict');

        const vaultAccounts = await vaultSrv.vaultStore.listAccounts();
        const protectedRow = vaultAccounts.items.find((a) => a.email === 'studio.internal@gmail.com');
        assert.ok(protectedRow);
        assert.equal(protectedRow.productId, 'platform-studio');
        assert.equal(protectedRow.tenantId, 'default');
        assert.equal(protectedRow.stage, 'final');
        assert.equal(protectedRow.recoveryEmail, 'orig.studio@example.com');
        assert.equal(protectedRow.hasPassword, false, 'Hijack attempt MUST NOT inject password into Studio account');

        // 2) dt01 submits own new email -> 200 synced
        const dt01First = await apiJson(promoBase, '/api/ext/promo/accounts/submit', {
            method: 'POST',
            token: dt01Token,
            body: {
                subjectId: dt01EnvId,
                email: 'promo.owned.dt01@gmail.com',
                note: 'first-submit'
            }
        });
        assert.equal(dt01First.status, 200);
        assert.equal(dt01First.json.submission.vaultSyncStatus, 'synced');
        assert.equal(dt01First.json.submission.vaultBundleSynced, true);

        // 3) dt02 tries to submit dt01's email -> 409 account_origin_conflict
        const dt02Launch = await apiJson(promoBase, '/api/ext/promo/browsers/launch', {
            method: 'POST',
            token: dt02Token,
            body: { subjectLabel: 'dt02-env' }
        });
        assert.equal(dt02Launch.status, 200);

        const dt02Conflict = await apiJson(promoBase, '/api/ext/promo/accounts/submit', {
            method: 'POST',
            token: dt02Token,
            body: {
                subjectId: dt02Launch.json.subjectId,
                email: 'promo.owned.dt01@gmail.com',
                note: 'dt02-overwrite-attempt'
            }
        });
        assert.equal(dt02Conflict.status, 409);
        assert.equal(dt02Conflict.json.code, 'account_origin_conflict');

        // 4) P0-2 & P1-4: dt01 re-submits & retries OWN email after bundle synced -> 200 idempotent (NO 409 version_conflict)
        const dt01Repeat = await apiJson(promoBase, '/api/ext/promo/accounts/submit', {
            method: 'POST',
            token: dt01Token,
            body: {
                subjectId: dt01EnvId,
                email: 'promo.owned.dt01@gmail.com',
                note: 'idempotent-update'
            }
        });
        assert.equal(dt01Repeat.status, 200);
        assert.equal(dt01Repeat.json.submission.vaultSyncStatus, 'synced');
        assert.equal(dt01Repeat.json.submission.vaultBundleSynced, true);
        assert.equal(dt01Repeat.json.submission.vaultSyncError, null);

        const dt01RetryAgain = await apiJson(
            promoBase,
            `/api/ext/promo/submissions/${encodeURIComponent(dt01Repeat.json.submission.id)}/retry`,
            { method: 'POST', token: dt01Token }
        );
        assert.equal(dt01RetryAgain.status, 200);
        assert.equal(dt01RetryAgain.json.submission.vaultSyncStatus, 'synced');
        assert.equal(dt01RetryAgain.json.submission.vaultBundleSynced, true);
        assert.equal(dt01RetryAgain.json.submission.vaultSyncError, null);

        // ------------------------------------------------------------------
        // P1-4: PATCH /s2s/operators/:id disabling operator stops active browser session immediately;
        //       changing tenantId revokes old web session token immediately
        // ------------------------------------------------------------------
        const kickOpCreate = await apiJson(promoBase, '/api/ext/promo/s2s/operators', {
            method: 'POST',
            token: s2sWildcardToken,
            body: { username: 'dt_kick', password: 'KickPassword123!', tenantId: 'promo' }
        });
        assert.equal(kickOpCreate.status, 201);
        const kickLogin = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt_kick', password: 'KickPassword123!' }
        });
        const kickToken = kickLogin.json.token;
        const kickLaunch = await apiJson(promoBase, '/api/ext/promo/browsers/launch', {
            method: 'POST',
            token: kickToken,
            body: { subjectLabel: 'running-before-disable' }
        });
        assert.equal(kickLaunch.status, 200);
        const kickSessId = kickLaunch.json.sessionId;
        assert.equal(promoGw.sessionManager.getSessionSummary(kickSessId)?.status, 'running');

        const disableKick = await apiJson(
            promoBase,
            `/api/ext/promo/s2s/operators/${encodeURIComponent(kickOpCreate.json.operator.id)}`,
            { method: 'PATCH', token: s2sWildcardToken, body: { status: 'disabled' } }
        );
        assert.equal(disableKick.status, 200);
        assert.equal(
            promoGw.sessionManager.getSessionSummary(kickSessId)?.status,
            'stopped',
            'Disabling operator MUST immediately stop their running cloud browser session'
        );
        const kickMeAfter = await apiJson(promoBase, '/api/ext/promo/auth/me', { token: kickToken });
        assert.equal(kickMeAfter.status, 401);

        // Changing tenantId revokes old web token AND stops running session under old tenant
        const moveOpCreate = await apiJson(promoBase, '/api/ext/promo/s2s/operators', {
            method: 'POST',
            token: s2sWildcardToken,
            body: { username: 'dt_move', password: 'MovePassword123!', tenantId: 'promo' }
        });
        assert.equal(moveOpCreate.status, 201);
        const moveLogin = await apiJson(promoBase, '/api/ext/promo/auth/login', {
            method: 'POST',
            body: { username: 'dt_move', password: 'MovePassword123!' }
        });
        const moveToken = moveLogin.json.token;
        const moveLaunch = await apiJson(promoBase, '/api/ext/promo/browsers/launch', {
            method: 'POST',
            token: moveToken,
            body: { subjectLabel: 'running-before-tenant-move' }
        });
        assert.equal(moveLaunch.status, 200);
        const moveSessId = moveLaunch.json.sessionId;

        const moveTenantRes = await apiJson(
            promoBase,
            `/api/ext/promo/s2s/operators/${encodeURIComponent(moveOpCreate.json.operator.id)}`,
            { method: 'PATCH', token: s2sWildcardToken, body: { tenantId: 'promo-v2' } }
        );
        assert.equal(moveTenantRes.status, 200);
        assert.equal(moveTenantRes.json.operator.tenantId, 'promo-v2');
        assert.equal(
            promoGw.sessionManager.getSessionSummary(moveSessId)?.status,
            'stopped',
            'Changing operator tenantId MUST stop active sessions under previous tenant'
        );
        const moveMeAfter = await apiJson(promoBase, '/api/ext/promo/auth/me', { token: moveToken });
        assert.equal(moveMeAfter.status, 401, 'Changing operator tenantId MUST immediately revoke old web token');
        assert.equal(moveMeAfter.json.code, 'promo_session_invalid');
    } finally {
        await promoGw.close();
        await vaultSrv.close();
    }
});
