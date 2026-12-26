// SPDX-License-Identifier: AGPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

import {
    AntigravityEligibilityError,
    ensureAntigravityProject,
    extractTierId,
    extractValidationChallenge,
    formatValidationUrlForAccount,
    normalizeProxyForCurl,
    probeAndEnsureAntigravityEligibility,
    proxiedCurlRequest,
    selectManagedOnboardTier
} from '../extensions/google-antigravity/antigravity-eligibility.mjs';
import * as farmOauth from '../farm/core/antigravity-oauth.mjs';
import { startLocalProxyRelay } from '../fingerprint/desktop/proxy-relay.mjs';
import { generateKekRing } from '../ops/cloud-server/account-vault-crypto.mjs';
import { createAccountVaultBlobStore } from '../ops/cloud-server/account-vault-blobs.mjs';
import { createAccountVaultStore } from '../ops/cloud-server/account-vault-store.mjs';
import { createVaultStreamRunner } from '../ops/cloud-server/vault-stream-runner.mjs';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';

function makeTempDir(prefix) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    try { fs.chmodSync(dir, 0o700); } catch {}
    return dir;
}

function cloneVal(val) {
    if (val === null || val === undefined) return val;
    if (Buffer.isBuffer(val)) return Buffer.from(val);
    if (val instanceof Date) return new Date(val.getTime());
    if (Array.isArray(val)) return val.map((item) => cloneVal(item));
    if (typeof val === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(val)) out[k] = cloneVal(v);
        return out;
    }
    return val;
}

function createMiniVaultPgSimulator() {
    const ALL_TABLES = [
        'vault.accounts',
        'vault.account_credentials',
        'vault.account_oauth_tokens',
        'vault.devices',
        'vault.device_snapshots',
        'vault.account_events',
        'vault.phone_usage_events',
        'vault.account_leases',
        'vault.resource_leases',
        'vault.machine_tokens',
        'vault.audit_logs',
        'vault.account_grants',
        'vault.cloud_stream_sessions'
    ];
    let committed = {
        tables: new Set(ALL_TABLES),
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
        account_grants: [],
        cloud_stream_sessions: [],
        seq: { audit: 1, events: 1, phone: 1 }
    };
    let txQueue = Promise.resolve();

    function buildAccountListRows(state) {
        return state.accounts.map((a) => {
            const hasPassword = state.account_credentials.some(
                (c) => c.account_id === a.id && c.cred_type === 'password' && c.is_current === true
            );
            const has2fa = state.account_credentials.some(
                (c) => c.account_id === a.id && ['totp_secret', 'otpauth_uri'].includes(c.cred_type) && c.is_current === true
            );
            const ot = state.account_oauth_tokens.find(
                (t) => t.account_id === a.id && t.provider === 'antigravity' && t.is_current === true
            ) || null;
            const effDev = state.devices.find((d) => d.device_id === a.primary_device_id)
                || state.devices.find((d) => d.account_id === a.id)
                || null;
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

    async function exec(state, rawSql, params = []) {
        const norm = String(rawSql || '').replace(/\s+/g, ' ').trim();
        if (norm === 'SELECT NOW() AS db_now') return { rows: [{ db_now: new Date() }] };
        if (norm.includes('to_regclass(') && norm.includes('AS v1_ready')) {
            return { rows: [{ v1_ready: true, v2_ready: true, v3_ready: true, v4_ready: true }] };
        }
        if (norm.endsWith('LIMIT 0')) return { rows: [] };
        if (
            norm.includes('CREATE SCHEMA IF NOT EXISTS vault')
            || norm.includes('CREATE TABLE IF NOT EXISTS vault.')
            || norm.includes('ALTER TABLE vault.')
        ) {
            return { rows: [] };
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
                created_at: new Date().toISOString()
            };
            state.audit_logs.push(row);
            return { rows: [cloneVal(row)] };
        }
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
        if (norm.includes('FROM vault.account_oauth_tokens WHERE account_id = $1::uuid AND provider = $2 AND is_current = TRUE')) {
            const row = state.account_oauth_tokens.find(
                (t) => t.account_id === params[0] && t.provider === params[1] && t.is_current === true
            );
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.includes("FROM vault.account_oauth_tokens WHERE account_id = $1::uuid AND provider = 'antigravity' AND is_current = TRUE")) {
            const row = state.account_oauth_tokens.find(
                (t) => t.account_id === params[0] && t.provider === 'antigravity' && t.is_current === true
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
            const maxV = state.account_oauth_tokens
                .filter((t) => t.account_id === params[0] && t.provider === params[1])
                .reduce((m, t) => Math.max(m, Number(t.version || 0)), 0);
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
                updated_at: params[17]
            });
            return { rows: [] };
        }
        if (norm.startsWith('INSERT INTO vault.resource_leases (')) {
            const [key, tokenHash, machineId, hostname, pid, actor, metaJson, nowOrTtl, maybeExpires] = params;
            const usingDbClock = norm.includes('make_interval');
            const nowMs = usingDbClock ? Date.now() : Date.parse(nowOrTtl);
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
                existing.holder_hostname = hostname;
                existing.holder_pid = pid;
                existing.holder_actor = actor;
                existing.meta_json = typeof metaJson === 'string' ? JSON.parse(metaJson) : (metaJson || {});
                existing.acquired_at = nowIso;
                existing.last_heartbeat_at = nowIso;
                existing.expires_at = expiresIso;
                return {
                    rows: [{
                        resource_key: existing.resource_key,
                        fencing_token: existing.fencing_token,
                        expires_at: existing.expires_at,
                        holder_machine_id: existing.holder_machine_id
                    }]
                };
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
            return {
                rows: [{
                    resource_key: created.resource_key,
                    fencing_token: created.fencing_token,
                    expires_at: created.expires_at,
                    holder_machine_id: created.holder_machine_id
                }]
            };
        }
        if (norm.startsWith('SELECT * FROM vault.resource_leases WHERE resource_key = $1')) {
            const found = state.resource_leases.find((r) => r.resource_key === params[0]);
            return { rows: found ? [cloneVal(found)] : [] };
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
        if (norm.startsWith('SELECT device_id FROM vault.devices WHERE account_id = $1::uuid')) {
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
        if (norm.startsWith('UPDATE vault.devices SET account_id = $2::uuid, updated_at = $3::timestamptz WHERE device_id = $1')) {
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
        if (norm.startsWith('SELECT * FROM vault.account_leases WHERE account_id = $1::uuid')) {
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('INSERT INTO vault.account_leases (')) {
            const [accountId, deviceId, tokenHash, fencingToken, machineId, hostname, pid, actor, nowIso, expiresIso, uncleanFlag] = params;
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
            const idx = state.account_leases.findIndex((l) => l.account_id === accountId);
            if (idx >= 0) state.account_leases[idx] = nextRow;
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
        if (norm.startsWith('SELECT * FROM vault.account_grants WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL')) {
            const row = state.account_grants.find(
                (g) => g.user_id === params[0] && g.account_id === params[1] && !g.revoked_at
            );
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.account_grants WHERE id = $1::uuid AND revoked_at IS NULL')) {
            const row = state.account_grants.find((g) => g.id === params[0] && !g.revoked_at);
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('SELECT id, revoked_at FROM vault.account_grants WHERE user_id = $1 AND account_id = $2::uuid')) {
            const row = state.account_grants.find((g) => g.user_id === params[0] && g.account_id === params[1]);
            return { rows: row ? [{ id: row.id, revoked_at: row.revoked_at }] : [] };
        }
        if (norm.startsWith('SELECT proxy_override_meta_json FROM vault.account_grants WHERE account_id = $1::uuid')) {
            const rows = state.account_grants
                .filter((g) => g.account_id === params[0] && !g.revoked_at && g.proxy_override_meta_json !== null)
                .sort((a, b) => String(b.proxy_override_updated_at || b.updated_at || '').localeCompare(String(a.proxy_override_updated_at || a.updated_at || '')));
            return { rows: rows[0] ? [{ proxy_override_meta_json: cloneVal(rows[0].proxy_override_meta_json) }] : [] };
        }
        if (norm.startsWith('INSERT INTO vault.account_grants (')) {
            const [
                id, userId, usernameSnapshot, accountId, perms, executionMode,
                maxSessionMinutes, expiresAt, grantedBy, note, nowIso, allowProxyGeoMismatch
            ] = params;
            const row = {
                id,
                user_id: userId,
                username_snapshot: usernameSnapshot,
                account_id: accountId,
                perms: cloneVal(perms),
                execution_mode: executionMode,
                max_session_minutes: Number(maxSessionMinutes),
                allow_proxy_geo_mismatch: Boolean(allowProxyGeoMismatch),
                proxy_override_enc: null,
                proxy_override_kek_version: null,
                proxy_override_meta_json: null,
                proxy_override_updated_at: null,
                proxy_override_updated_by: null,
                expires_at: expiresAt,
                revoked_at: null,
                revoked_by: null,
                granted_by: grantedBy,
                note,
                created_at: nowIso,
                updated_at: nowIso
            };
            const idx = state.account_grants.findIndex((g) => g.user_id === userId && g.account_id === accountId);
            if (idx >= 0) state.account_grants[idx] = row;
            else state.account_grants.push(row);
            return { rows: [cloneVal(row)] };
        }
        if (norm.startsWith('UPDATE vault.account_grants SET proxy_override_enc = $2')) {
            const row = state.account_grants.find((g) => g.id === params[0]);
            if (row) {
                row.proxy_override_enc = cloneVal(params[1]);
                row.proxy_override_meta_json = typeof params[2] === 'string' ? JSON.parse(params[2]) : cloneVal(params[2]);
                row.proxy_override_kek_version = params[3] !== null && params[3] !== undefined ? Number(params[3]) : null;
                row.proxy_override_updated_at = params[4];
                row.proxy_override_updated_by = params[5];
                row.updated_at = params[4];
            }
            return { rows: [cloneVal(row)] };
        }
        if (norm.includes('FROM vault.account_grants g JOIN vault.accounts a ON a.id = g.account_id LEFT JOIN vault.devices d')) {
            const [userId, nowIso] = params;
            const nowMs = Date.parse(nowIso);
            const rows = state.account_grants
                .filter((g) => g.user_id === userId && !g.revoked_at && (!g.expires_at || Date.parse(g.expires_at) > nowMs))
                .map((g) => {
                    const a = state.accounts.find((x) => x.id === g.account_id);
                    const d = state.devices.find((x) => x.device_id === a.primary_device_id)
                        || state.devices.find((x) => x.account_id === a.id)
                        || null;
                    const lease = state.account_leases.find((l) => l.account_id === a.id) || null;
                    const hasRt = state.account_oauth_tokens.some(
                        (t) => t.account_id === a.id && t.provider === 'antigravity' && t.is_current
                    );
                    return {
                        grant_id: g.id,
                        account_id: a.id,
                        perms: cloneVal(g.perms),
                        execution_mode: g.execution_mode,
                        max_session_minutes: g.max_session_minutes,
                        grant_expires_at: g.expires_at,
                        grant_note: g.note,
                        allow_proxy_geo_mismatch: g.allow_proxy_geo_mismatch,
                        proxy_override_meta_json: cloneVal(g.proxy_override_meta_json),
                        proxy_override_updated_at: g.proxy_override_updated_at,
                        proxy_override_updated_by: g.proxy_override_updated_by,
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
                        has_recovery_phone: Boolean(a.recovery_phone_enc),
                        has_password: false,
                        has_totp: false,
                        has_refresh_token: hasRt,
                        device_id: d?.device_id ?? null,
                        os: d?.os ?? null,
                        device_model: d?.device_model ?? null,
                        resolved_locale: d?.resolved_locale ?? null,
                        resolved_timezone: d?.resolved_timezone ?? null,
                        lease_status: lease?.status ?? null,
                        lease_expires_at: lease?.expires_at ?? null,
                        stream_session_id: null,
                        stream_user_id: null,
                        stream_display_num: null,
                        stream_status: null,
                        stream_started_at: null
                    };
                });
            return { rows };
        }
        if (norm.includes('FROM vault.account_grants g JOIN vault.accounts a ON a.id = g.account_id')) {
            let rows = state.account_grants.filter((g) => !norm.includes('g.revoked_at IS NULL') || !g.revoked_at);
            let idx = 0;
            if (norm.includes('g.user_id = $')) {
                const wantUser = params[idx++];
                rows = rows.filter((g) => g.user_id === wantUser);
            }
            if (norm.includes('g.account_id = $')) {
                const wantAcct = params[idx++];
                rows = rows.filter((g) => g.account_id === wantAcct);
            }
            return {
                rows: rows.map((g) => {
                    const a = state.accounts.find((x) => x.id === g.account_id) || {};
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
                })
            };
        }
        if (norm.startsWith('SELECT * FROM vault.cloud_stream_sessions')) {
            return { rows: [] };
        }
        throw new Error(`Unhandled SQL in mini simulator: ${norm}`);
    }

    return {
        getState: () => committed,
        async query(sql, params) {
            return exec(committed, sql, params);
        },
        async withTransaction(fn) {
            const run = async () => {
                const draft = cloneVal(committed);
                draft.tables = new Set(committed.tables);
                const res = await fn({ query: (sql, params) => exec(draft, sql, params) });
                committed = draft;
                return res;
            };
            const p = txQueue.then(run, run);
            txQueue = p.catch(() => {});
            return p;
        },
        async close() {}
    };
}

test('1. Fail-closed proxy normalization & curl disconnect protection (zero physical egress)', async (t) => {
    // Missing proxy rejected when requireProxy=true or CAMOUFOX_DISABLE_DIRECT_EGRESS=1
    assert.throws(
        () => normalizeProxyForCurl('', { requireProxy: true, targetUrl: 'https://oauth2.googleapis.com/token' }),
        (err) => err instanceof AntigravityEligibilityError && err.code === 'vault_proxy_required' && err.httpStatus === 409
    );
    assert.throws(
        () => normalizeProxyForCurl('', {
            requireProxy: false,
            targetUrl: 'https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist',
            env: { CAMOUFOX_DISABLE_DIRECT_EGRESS: '1' }
        }),
        (err) => err.code === 'vault_proxy_required'
    );
    assert.throws(
        () => normalizeProxyForCurl({ type: 'wireguard', host: '1.2.3.4', port: 51820 }, { requireProxy: true }),
        (err) => err.code === 'vault_wireguard_unsupported' && err.httpStatus === 422
    );
    assert.throws(
        () => normalizeProxyForCurl('socks5://127.0.0.1:1080\nnoproxy = "*"', { requireProxy: true }),
        (err) => err.code === 'vault_proxy_invalid' && err.httpStatus === 400
    );

    // Upgrades socks5 -> socks5h and socks4 -> socks4a so DNS never leaks on host
    assert.equal(
        normalizeProxyForCurl('socks5://user:p%40ss@gw.dataimpulse.com:12474', { requireProxy: true }),
        'socks5h://user:p%40ss@gw.dataimpulse.com:12474'
    );
    assert.equal(
        normalizeProxyForCurl({
            type: 'socks5',
            host: 'gw.dataimpulse.com',
            port: 12474,
            username: 'u__cr.vn;sessttl.30',
            password: 's@cret'
        }, { requireProxy: true }),
        'socks5h://u__cr.vn%3Bsessttl.30:s%40cret@gw.dataimpulse.com:12474'
    );

    // Spin up a real local HTTP target and allocate a closed proxy port.
    // Even with NO_PROXY=* in env, proxiedCurlRequest MUST fail-closed and NEVER hit the target server directly!
    let directTargetHits = 0;
    const targetSrv = http.createServer((_req, res) => {
        directTargetHits += 1;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ leakedDirect: true }));
    });
    await new Promise((resolve) => targetSrv.listen(0, '127.0.0.1', resolve));
    t.after(() => targetSrv.close());
    const targetPort = targetSrv.address().port;

    const deadProxyHolder = net.createServer();
    await new Promise((resolve) => deadProxyHolder.listen(0, '127.0.0.1', resolve));
    const deadProxyPort = deadProxyHolder.address().port;
    await new Promise((resolve) => deadProxyHolder.close(resolve));

    const res = await proxiedCurlRequest({
        method: 'POST',
        url: `http://127.0.0.1:${targetPort}/v1internal:loadCodeAssist`,
        json: { metadata: { ideType: 'ANTIGRAVITY' } },
        proxy: `socks5://127.0.0.1:${deadProxyPort}`,
        requireProxy: true,
        timeoutMs: 3,
        retries: 1,
        env: {
            ...process.env,
            NO_PROXY: '*',
            no_proxy: '*',
            HTTP_PROXY: '',
            ALL_PROXY: ''
        }
    });

    assert.equal(res.ok, false);
    assert.equal(res.proxyDisconnected, true, 'Closed proxy must trigger proxyDisconnected=true');
    assert.equal(directTargetHits, 0, 'NO_PROXY=* MUST NOT bypass configured proxy to hit target directly');
});

test('2. Real Google loadCodeAssist schema tier parsing & auto-onboarding (free-tier vs BYO-GCP standard-tier)', async (t) => {
    // Exact real Google loadCodeAssist payload structure observed on haynammelo839@gmail.com
    const unverifiedAssist = {
        allowedTiers: [
            {
                id: 'standard-tier',
                name: 'Gemini Code Assist in Google One AI Pro',
                isDefault: true,
                userDefinedCloudaicompanionProject: true,
                usesGcpTos: true
            }
        ],
        ineligibleTiers: [
            {
                reasonCode: 'VALIDATION_REQUIRED',
                reasonMessage: 'Verify your account to continue.',
                tierId: 'free-tier',
                tierName: 'Gemini Code Assist for individuals',
                validationUrl: 'https://accounts.google.com/signin/continue?sarp=1&scc=1&plt=AKgnsbs123'
            },
            {
                reasonCode: 'INELIGIBLE_ACCOUNT',
                tierId: 'g1-pro-tier'
            }
        ]
    };

    assert.equal(extractTierId(unverifiedAssist.allowedTiers[0]), 'standard-tier');
    assert.equal(extractTierId(unverifiedAssist.ineligibleTiers[0]), 'free-tier');
    assert.equal(selectManagedOnboardTier(unverifiedAssist), 'free-tier');
    assert.equal(
        extractValidationChallenge(unverifiedAssist),
        'https://accounts.google.com/signin/continue?sarp=1&scc=1&plt=AKgnsbs123'
    );
    const formattedUrl = formatValidationUrlForAccount(
        extractValidationChallenge(unverifiedAssist),
        'HaynamMelo839@gmail.com'
    );
    assert.match(formattedUrl, /login_hint=haynammelo839%40gmail\.com/);
    assert.match(formattedUrl, /authuser=haynammelo839%40gmail\.com/);

    // Mock Google Cloud Code + OAuth server accessed strictly via local HTTP proxy
    let verifiedOnGoogle = false;
    let onboardBodies = [];
    let proxyRequests = 0;

    const googleMock = http.createServer((req, res) => {
        let raw = '';
        req.on('data', (c) => { raw += c; });
        req.on('end', () => {
            res.setHeader('Content-Type', 'application/json');
            if (req.url === '/token') {
                res.end(JSON.stringify({
                    access_token: 'ya29.RefreshedToken123',
                    expires_in: 3599,
                    scope: 'https://www.googleapis.com/auth/cloud-platform',
                    token_type: 'Bearer'
                }));
                return;
            }
            if (req.url === '/v1internal:loadCodeAssist') {
                if (!verifiedOnGoogle) {
                    res.end(JSON.stringify(unverifiedAssist));
                } else {
                    res.end(JSON.stringify({
                        allowedTiers: [
                            { id: 'free-tier', isDefault: true },
                            ...unverifiedAssist.allowedTiers
                        ],
                        ineligibleTiers: [{ reasonCode: 'INELIGIBLE_ACCOUNT', tierId: 'g1-pro-tier' }]
                    }));
                }
                return;
            }
            if (req.url === '/v1internal:onboardUser') {
                const parsed = JSON.parse(raw || '{}');
                onboardBodies.push(parsed);
                res.end(JSON.stringify({
                    done: true,
                    response: {
                        cloudaicompanionProject: { id: 'aicode-consumers-vn01' }
                    }
                }));
                return;
            }
            if (req.url === '/v1internal:fetchAvailableModels') {
                const models = {};
                for (let i = 1; i <= 28; i += 1) models[`gemini-model-${i}`] = {};
                res.end(JSON.stringify({ models, webSearchModelIds: ['gemini-model-1'] }));
                return;
            }
            res.statusCode = 404;
            res.end('{}');
        });
    });
    await new Promise((resolve) => googleMock.listen(0, '127.0.0.1', resolve));
    t.after(() => googleMock.close());
    const googlePort = googleMock.address().port;

    // Simple HTTP forward proxy rewriting requests to googleMock
    const forwardProxy = http.createServer((req, res) => {
        proxyRequests += 1;
        const parsed = new URL(req.url);
        const upstreamReq = http.request({
            host: '127.0.0.1',
            port: googlePort,
            method: req.method,
            path: parsed.pathname + parsed.search,
            headers: req.headers
        }, (upRes) => {
            res.writeHead(upRes.statusCode || 502, upRes.headers);
            upRes.pipe(res);
        });
        req.pipe(upstreamReq);
    });
    await new Promise((resolve) => forwardProxy.listen(0, '127.0.0.1', resolve));
    t.after(() => forwardProxy.close());
    const proxyUrl = `http://127.0.0.1:${forwardProxy.address().port}`;

    // Phase A: Before browser verification finishes -> returns verification + formatted validationUrl, zero onboardUser calls
    const beforeVerify = await ensureAntigravityProject({
        accessToken: 'ya29.Initial',
        proxy: proxyUrl,
        requireProxy: true,
        baseUrl: `http://cloudcode.mock.invalid:${googlePort}`
    });
    assert.equal(beforeVerify.eligibility, 'verification');
    assert.deepEqual(beforeVerify.reasons, ['VALIDATION_REQUIRED']);
    assert.equal(onboardBodies.length, 0, 'Must NOT call onboardUser on BYO-GCP standard-tier while free-tier requires validation');
    assert.ok(proxyRequests > 0, 'Traffic must traverse configured proxy');

    // Also verify farm/core/antigravity-oauth.mjs ensureProject has identical fixed behavior
    assert.equal(farmOauth.onboardTier(unverifiedAssist), 'free-tier');
    assert.equal(
        farmOauth.projectChallenge(unverifiedAssist),
        'https://accounts.google.com/signin/continue?sarp=1&scc=1&plt=AKgnsbs123'
    );

    // Phase B: After browser verification clears VALIDATION_REQUIRED -> auto-onboards free-tier & fetches 28 models
    verifiedOnGoogle = true;
    const afterVerify = await ensureAntigravityProject({
        accessToken: 'ya29.RefreshedToken123',
        proxy: proxyUrl,
        requireProxy: true,
        baseUrl: `http://cloudcode.mock.invalid:${googlePort}`
    });
    assert.equal(afterVerify.eligibility, 'ready');
    assert.equal(afterVerify.projectId, 'aicode-consumers-vn01');
    assert.equal(onboardBodies.length, 1);
    assert.equal(onboardBodies[0].tier_id, 'free-tier');
});

test('3. SOCKS5 relay transient REP=0x01 retry without direct leak, Camoufox kill-switch prefs, and http2socks private block', async (t) => {
    // 3a) Verify Camoufox client enforces kill-switch prefs whenever proxy is configured
    const clientSrc = fs.readFileSync(new URL('../fingerprint/src/camoufox/client.js', import.meta.url), 'utf8');
    assert.match(clientSrc, /'network\.proxy\.failover_direct':\s*false/);
    assert.match(clientSrc, /'network\.proxy\.socks_remote_dns':\s*true/);
    assert.match(clientSrc, /'network\.trr\.mode':\s*5/);
    assert.match(clientSrc, /'media\.peerconnection\.ice\.proxy_only_if_behind_proxy':\s*true/);
    assert.match(clientSrc, /'network\.http\.http3\.enable':\s*false/);
    const netdSrc = fs.readFileSync(new URL('../fingerprint/desktop/netd-bridge.mjs', import.meta.url), 'utf8');
    assert.match(netdSrc, /armFailClosedLoopbackCircuitBreaker/);

    // 3b) Spin up a real TCP echo target and a mock SOCKS5 upstream that returns REP=0x01 on attempt #1, then succeeds on attempt #2
    const echoTarget = net.createServer((sock) => {
        sock.on('data', (d) => sock.write(Buffer.concat([Buffer.from('PONG:'), d])));
    });
    await new Promise((resolve) => echoTarget.listen(0, '127.0.0.1', resolve));
    t.after(() => echoTarget.close());
    const echoPort = echoTarget.address().port;

    let upstreamConnectCount = 0;
    let forceAlwaysFail = false;
    const mockSocksUpstream = net.createServer((sock) => {
        let step = 0;
        sock.on('data', (buf) => {
            if (step === 0) {
                step = 1;
                sock.write(Buffer.from([0x05, 0x00])); // no-auth accepted
                return;
            }
            if (step === 1) {
                step = 2;
                upstreamConnectCount += 1;
                if (forceAlwaysFail || upstreamConnectCount === 1) {
                    // Simulate DataImpulse sticky-peer transient drop (REP=0x01)
                    sock.end(Buffer.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                    return;
                }
                const targetSock = net.connect(echoPort, '127.0.0.1', () => {
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, (echoPort >> 8) & 0xff, echoPort & 0xff]));
                    sock.pipe(targetSock);
                    targetSock.pipe(sock);
                });
            }
        });
    });
    await new Promise((resolve) => mockSocksUpstream.listen(0, '127.0.0.1', resolve));
    t.after(() => mockSocksUpstream.close());
    const upstreamPort = mockSocksUpstream.address().port;

    const anomalies = [];
    const relay = await startLocalProxyRelay({
        host: '127.0.0.1',
        port: upstreamPort,
        kind: 'socks5'
    }, {
        onAnomaly: (ev) => anomalies.push(ev)
    });
    t.after(() => relay.close());
    const relayPort = relay.port;

    // Connect through relay: 1st upstream attempt gets 0x01, 2nd succeeds transparently!
    const replyText = await new Promise((resolve, reject) => {
        const client = net.connect(relayPort, '127.0.0.1', () => {
            client.write(Buffer.from([0x05, 0x01, 0x00]));
        });
        let phase = 0;
        client.on('data', (chunk) => {
            if (phase === 0) {
                assert.equal(chunk[0], 0x05);
                assert.equal(chunk[1], 0x00);
                phase = 1;
                const hostBuf = Buffer.from('echo.test', 'utf8');
                client.write(Buffer.concat([
                    Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
                    hostBuf,
                    Buffer.from([(echoPort >> 8) & 0xff, echoPort & 0xff])
                ]));
            } else if (phase === 1) {
                assert.equal(chunk[1], 0x00, 'Expected retry over upstream SOCKS5 to succeed with REP=0x00');
                phase = 2;
                client.write('hello');
            } else {
                client.end();
                resolve(chunk.toString('utf8'));
            }
        });
        client.on('error', reject);
    });
    assert.equal(replyText, 'PONG:hello');
    assert.equal(upstreamConnectCount, 2, 'Relay must retry transient REP=0x01 on same upstream');
    assert.equal(anomalies.length, 0, 'Recovered transient retry must not fire false-positive anomaly alert');

    // Now force persistent upstream failure -> must fail-closed with REP=0x01 and emit anomaly once
    forceAlwaysFail = true;
    const failRep = await new Promise((resolve, reject) => {
        const client = net.connect(relayPort, '127.0.0.1', () => {
            client.write(Buffer.from([0x05, 0x01, 0x00]));
        });
        let phase = 0;
        client.on('data', (chunk) => {
            if (phase === 0) {
                phase = 1;
                const hostBuf = Buffer.from('accounts.google.com', 'utf8');
                client.write(Buffer.concat([
                    Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
                    hostBuf,
                    Buffer.from([0x01, 0xbb])
                ]));
            } else {
                client.end();
                resolve(chunk[1]);
            }
        });
        client.on('error', reject);
    });
    assert.equal(failRep, 0x01, 'Persistent upstream failure must fail-closed with SOCKS REP=0x01');
    assert.equal(anomalies.length, 1);
    assert.equal(anomalies[0].targetHost, 'accounts.google.com');

    // 3c) http2socks --block-private rejects private/loopback CONNECT fail-closed
    const h2sPort = await new Promise((resolve) => {
        const probeSrv = net.createServer();
        probeSrv.listen(0, '127.0.0.1', () => {
            const p = probeSrv.address().port;
            probeSrv.close(() => resolve(p));
        });
    });
    const h2sChild = spawn(process.execPath, [
        path.resolve('ops/scripts/http2socks.mjs'),
        '--upstream', `socks5h://u%401:p%3A2@127.0.0.1:${upstreamPort}`,
        '--port', String(h2sPort),
        '--bind', '127.0.0.1',
        '--block-private'
    ], { stdio: ['ignore', 'pipe', 'pipe'] });
    t.after(() => { try { h2sChild.kill('SIGTERM'); } catch {} });

    await new Promise((resolve, reject) => {
        const start = Date.now();
        const poll = () => {
            const s = net.connect(h2sPort, '127.0.0.1', () => {
                s.destroy();
                resolve();
            });
            s.on('error', () => {
                if (Date.now() - start > 5000) reject(new Error('http2socks startup timeout'));
                else setTimeout(poll, 40);
            });
        };
        poll();
    });

    const connectStatus = await new Promise((resolve, reject) => {
        const s = net.connect(h2sPort, '127.0.0.1', () => {
            s.write('CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n');
        });
        s.once('data', (d) => {
            s.destroy();
            resolve(d.toString('utf8').split('\r\n')[0]);
        });
        s.on('error', reject);
    });
    assert.match(connectStatus, /403 Forbidden/);
});

test('4. Vault store split-brain sync + Cloud Gateway fail-closed manual & auto Antigravity eligibility refresh', async (t) => {
    const tmpDir = makeTempDir('cfx-ag-vault-refresh-');
    t.after(() => {
        try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
    });

    const kekRing = generateKekRing(1);
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmpDir, 'blobs') });
    const fakeDb = createMiniVaultPgSimulator();
    const vaultStore = createAccountVaultStore({ db: fakeDb, kekRing, blobStore });
    await vaultStore.runMigrations();

    // Seed haynammelo839-like account in verification state with RT (exitCountry='VN', no exit_sn/proxy yet)
    const seeded = await vaultStore.ingestAccount({
        email: 'haynammelo839@gmail.com',
        acctId: 'acct-119fa35610e0',
        accountPatch: {
            stage: 'created',
            gmailOk: true,
            exitCountry: 'VN',
            eligibility: 'verification',
            validationRequired: true,
            modelsCount: 0
        },
        oauthToken: {
            provider: 'antigravity',
            refreshToken: '1//0eSyntheticRefreshTokenForTestOnly',
            accessToken: 'ya29.InitialUnverifiedToken',
            eligibility: 'verification',
            validationRequired: true,
            modelsCount: 0
        },
        actor: 'seed'
    });

    // 4a) Test accountPatch-only ingest syncs BOTH vault.accounts AND vault.account_oauth_tokens (no split-brain!)
    await vaultStore.ingestAccount({
        email: 'haynammelo839@gmail.com',
        accountPatch: {
            eligibility: 'ready',
            projectId: 'aicode-consumers-sync1',
            modelsCount: 28
        },
        actor: 'followup-sync'
    });
    const afterPatchOnly = await vaultStore.getAccount(seeded.accountId);
    assert.equal(afterPatchOnly.eligibility, 'ready');
    assert.equal(afterPatchOnly.validationRequired, false, 'ACCOUNT_LIST_SQL OR-clause must clear to false because ot.validation_required synced too');
    assert.equal(afterPatchOnly.projectId, 'aicode-consumers-sync1');
    assert.equal(afterPatchOnly.modelsCount, 28);

    // Reset back to verification state for Gateway end-to-end tests
    await vaultStore.ingestAccount({
        email: 'haynammelo839@gmail.com',
        accountPatch: {
            eligibility: 'verification',
            validationRequired: true,
            modelsCount: 0
        },
        oauthToken: {
            provider: 'antigravity',
            refreshToken: '1//0eSyntheticRefreshTokenForTestOnly',
            accessToken: 'ya29.ChangedAccessTokenWithoutRotate',
            eligibility: 'verification',
            validationRequired: true,
            modelsCount: 0
        },
        rotate: false,
        actor: 'reset-to-verify'
    });
    const resetCheck = await vaultStore.getAccount(seeded.accountId);
    assert.equal(resetCheck.eligibility, 'verification');
    assert.equal(resetCheck.validationRequired, true);

    // Stand up Cloud Gateway with controllable proxy probe & Antigravity probe
    let proxyHealthy = false;
    let googleVerified = false;
    const probeCalls = [];

    const vaultStreamRunner = createVaultStreamRunner({
        vaultStore,
        probeProxyImpl: async (px) => {
            if (!proxyHealthy) {
                return { ok: false, ip: null, error: 'SOCKS5 upstream general failure (rep=1)' };
            }
            return {
                ok: true,
                ip: '14.191.166.166',
                country: 'VN',
                city: 'Ho Chi Minh City',
                timezone: 'Asia/Ho_Chi_Minh',
                org: 'VNPT',
                latencyMs: 42,
                checkedAt: new Date().toISOString()
            };
        },
        disableDirectEgress: true
    });

    const dbPath = path.join(tmpDir, 'cloud-gw.sqlite');
    const credsPath = path.join(tmpDir, 'initial-admin.json');
    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        enableHostNicMeter: false,
        accountVaultStore: vaultStore,
        vaultStreamRunner,
        allowPrivateProxyHosts: true,
        probeAntigravityImpl: async (args) => {
            probeCalls.push(args);
            assert.equal(args.requireProxy, true);
            assert.match(args.proxy, /^socks5h:\/\/.*@gw\.dataimpulse\.com:12474$/);
            if (!googleVerified) {
                return {
                    ok: false,
                    eligibility: 'verification',
                    validationRequired: true,
                    validationUrl: formatValidationUrlForAccount(
                        'https://accounts.google.com/signin/continue?plt=AKgnsbtXYZ',
                        args.email
                    ),
                    projectId: '',
                    tierId: 'free-tier',
                    modelsCount: 0,
                    reasons: ['VALIDATION_REQUIRED'],
                    checkedAt: new Date().toISOString(),
                    refreshedTokens: {
                        access_token: 'ya29.FreshStillNeedsVerify',
                        expires_in: 3600
                    }
                };
            }
            return {
                ok: true,
                eligibility: 'ready',
                validationRequired: false,
                validationUrl: null,
                projectId: 'aicode-consumers-vn839',
                tierId: 'free-tier',
                modelsCount: 28,
                reasons: [],
                checkedAt: new Date().toISOString(),
                refreshedTokens: {
                    access_token: 'ya29.FreshVerifiedReady',
                    expires_in: 3600
                }
            };
        }
    });
    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    t.after(async () => { await gateway.close(); });
    const base = `http://127.0.0.1:${gateway.server.address().port}`;

    const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
    async function login(creds) {
        const r = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify(creds)
        });
        assert.equal(r.status, 200);
        return { cookie: r.headers.get('set-cookie').split(';')[0] };
    }
    const adminAuth = await login(ownerCreds);

    async function gwApi(method, urlPath, { cookie = adminAuth.cookie, body = undefined } = {}) {
        const headers = { Origin: base, Cookie: cookie };
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        const r = await fetch(`${base}${urlPath}`, {
            method,
            headers,
            body: body !== undefined ? JSON.stringify(body) : undefined
        });
        return { status: r.status, json: await r.json() };
    }

    // Create subaccount member and grant account
    const createUserRes = await gwApi('POST', '/api/admin/users', {
        body: { display_name: 'VN Subaccount', role: 'member', project_grants: [] }
    });
    assert.equal(createUserRes.status, 201);
    const memberId = createUserRes.json.user.id;
    const memberAuth = await login(createUserRes.json.credentials);

    const grantRes = await gwApi('POST', '/api/admin/account-grants', {
        body: {
            userId: memberId,
            accountIds: [seeded.accountId],
            perms: ['view', 'launch_cloud', 'reveal_credentials']
        }
    });
    assert.equal(grantRes.status, 200);

    // 4b) Without proxyOverride and without exit_sn -> MUST fail-closed (409 vault_proxy_required) with 0 Google calls
    const noProxyRefresh = await gwApi('POST', `/api/workspaces/accounts/${seeded.accountId}/antigravity/refresh`, {
        cookie: memberAuth.cookie,
        body: {}
    });
    assert.equal(noProxyRefresh.status, 409);
    assert.equal(noProxyRefresh.json.code, 'vault_proxy_required');
    assert.equal(probeCalls.length, 0, 'Must NEVER probe Google without a bound proxy');

    // Configure DataImpulse VN proxyOverride while proxy is healthy
    proxyHealthy = true;
    const saveProxyRes = await gwApi('PUT', `/api/workspaces/accounts/${seeded.accountId}/proxy`, {
        cookie: memberAuth.cookie,
        body: {
            type: 'socks5',
            host: 'gw.dataimpulse.com',
            port: 12474,
            username: 'f6c3498707b2a373b6ba__cr.vn;sessttl.30',
            password: 'synthetic-proxy-pass'
        }
    });
    assert.equal(saveProxyRes.status, 200);

    // 4c) Simulate proxy disconnect (rep=1) -> MUST fail-closed (422 vault_proxy_unreachable) with 0 Google calls
    proxyHealthy = false;
    const deadProxyRefresh = await gwApi('POST', `/api/workspaces/accounts/${seeded.accountId}/antigravity/refresh`, {
        cookie: memberAuth.cookie,
        body: {}
    });
    assert.equal(deadProxyRefresh.status, 422);
    assert.equal(deadProxyRefresh.json.code, 'vault_proxy_unreachable');
    assert.equal(probeCalls.length, 0, 'Must abort fail-closed when proxy disconnects');

    // 4d) Proxy recovers, Google still returns VALIDATION_REQUIRED -> returns validationUrl prefilled with account email
    proxyHealthy = true;
    googleVerified = false;
    const stillUnverifiedRes = await gwApi('POST', `/api/workspaces/accounts/${seeded.accountId}/antigravity/refresh`, {
        cookie: memberAuth.cookie,
        body: {}
    });
    assert.equal(stillUnverifiedRes.status, 200);
    assert.equal(stillUnverifiedRes.json.eligibility, 'verification');
    assert.equal(stillUnverifiedRes.json.validationRequired, true);
    assert.match(stillUnverifiedRes.json.validationUrl, /login_hint=haynammelo839%40gmail\.com/);
    assert.equal(probeCalls.length, 1);

    // 4e) User finishes verification in local browser and pushes storageState -> auto-refresh runs over proxy & clears 需验证!
    googleVerified = true;
    const pullRes = await gwApi('POST', `/api/workspaces/accounts/${seeded.accountId}/local/pull`, {
        cookie: memberAuth.cookie,
        body: { acquireLease: true, machineId: 'mac-vn-sub' }
    });
    assert.equal(pullRes.status, 200);

    const pushRes = await gwApi('POST', `/api/workspaces/accounts/${seeded.accountId}/local/push`, {
        cookie: memberAuth.cookie,
        body: {
            deviceId: pullRes.json.deviceId,
            leaseToken: pullRes.json.lease.leaseToken,
            fencingToken: pullRes.json.lease.fencingToken,
            machineId: 'mac-vn-sub',
            releaseLease: true,
            storageState: {
                cookies: [
                    { name: 'SID', value: 'v1', domain: '.google.com', path: '/', expires: Math.floor(Date.now() / 1000) + 86400 },
                    { name: 'HSID', value: 'v2', domain: '.google.com', path: '/', expires: Math.floor(Date.now() / 1000) + 86400 },
                    { name: 'SSID', value: 'v3', domain: '.google.com', path: '/', expires: Math.floor(Date.now() / 1000) + 86400 },
                    { name: '__Secure-1PSID', value: 'v4', domain: '.google.com', path: '/', expires: Math.floor(Date.now() / 1000) + 86400 }
                ],
                origins: []
            }
        }
    });
    assert.equal(pushRes.status, 200);

    // Wait briefly for background auto-refresh to settle
    for (let i = 0; i < 30; i += 1) {
        const ws = await gwApi('GET', '/api/workspaces/accounts', { cookie: memberAuth.cookie });
        const row = ws.json?.items?.[0];
        if (row && row.eligibility === 'ready' && row.validationRequired === false) break;
        await new Promise((r) => setTimeout(r, 40));
    }

    const wsAfter = await gwApi('GET', '/api/workspaces/accounts', { cookie: memberAuth.cookie });
    assert.equal(wsAfter.status, 200);
    const item = wsAfter.json.items[0];
    assert.equal(item.eligibility, 'ready');
    assert.equal(item.validationRequired, false);
    assert.equal(item.projectId, 'aicode-consumers-vn839');
    assert.equal(item.modelsCount, 28);

    const vaultAcctAfter = await vaultStore.getAccount(seeded.accountId);
    assert.equal(vaultAcctAfter.eligibility, 'ready');
    assert.equal(vaultAcctAfter.validationRequired, false);
    assert.equal(vaultAcctAfter.modelsCount, 28);

    // 4f) Verify Cloud Workbench UI HTML renders 'ready' as green .pill.ok and wires refresh button
    const htmlSrc = fs.readFileSync(new URL('../ops/cloud-server/public/index.html', import.meta.url), 'utf8');
    assert.match(htmlSrc, /\^\(\?:ready\|eligible\|pro\|ultra\|ok\|active\)\$/);
    assert.match(htmlSrc, /data-action="refresh-vault-antigravity"/);
    assert.match(htmlSrc, /openAntigravityValidationModal/);
});
