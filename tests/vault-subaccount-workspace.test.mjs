// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 1 Subaccount Account Vault Workspace End-to-End Test Suite
//
// Exercises the REAL createCloudGateway + real HTTP & WebSocket (/ws/vault-vnc/:sessionId)
// + real createAccountVaultStore + real createAccountVaultBlobStore + real createVaultStreamRunner
// against a deterministic ACID in-memory PostgreSQL simulator and DI fake Xvnc/openbox/Camoufox.
//
// SAFETY GUARANTEES (AGENTS.md):
//   - NEVER connects to or touches production PostgreSQL, /opt/camoufox-cloud, or ~/.local/state.
//   - All HTTP/WS/RFB servers bind strictly to 127.0.0.1 / temp Unix sockets with PING0_GATE=off.
//   - All temp directories, sockets, and gateway servers are 100% cleaned up in finally/after.

process.env.PING0_GATE = 'off';

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import WebSocket from 'ws';

import {
    VAULT_ERROR_CODES,
    VAULT_GRANT_PERMS,
    computeProfileIdentitySha256
} from '../ops/cloud-server/account-vault-contract.mjs';
import {
    generateKekRing
} from '../ops/cloud-server/account-vault-crypto.mjs';
import { createAccountVaultBlobStore } from '../ops/cloud-server/account-vault-blobs.mjs';
import { createAccountVaultStore } from '../ops/cloud-server/account-vault-store.mjs';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';
import {
    createVaultStreamRunner,
    resolveLockedViewportFromSpec
} from '../ops/cloud-server/vault-stream-runner.mjs';
import {
    REQUIRED_PROXY_HARDENING_PREFS,
    REQUIRED_SESSION_KEEP_PREFS,
    buildProfileSpecV2
} from '../farm/core/profile-spec-v2.mjs';

const trackedTempDirs = new Set();

function makeTempDir(prefix = 'cfx-ws-') {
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

function makeGoogleStorageState(count = 10, prefix = 'SYNTH_WS_', nowMs = Date.now()) {
    const exp = Math.floor(nowMs / 1000) + 86400 * 30;
    const cookies = GOOGLE_LOGIN_COOKIE_NAMES.slice(0, count).map((name, idx) => ({
        name,
        value: `${prefix}${String(idx + 1).padStart(2, '0')}_${name}`,
        domain: '.google.com',
        path: '/',
        secure: true,
        httpOnly: true,
        expires: exp
    }));
    return {
        cookies,
        origins: [{ origin: 'https://accounts.google.com', localStorage: [] }]
    };
}

function makeSampleProfileSpecV2({
    deviceId,
    osName = 'windows',
    screen = { width: 1366, height: 768, devicePixelRatio: 1 },
    windowDim = [1366, 768],
    proxy = { server: 'socks5://198.51.100.10:1080', username: 'scanner+SN_ALPHA', password: 'SUPER_SECRET_PROXY_PASS_99' },
    timezoneId = 'America/New_York',
    locale = 'en-US',
    country = 'US',
    canvasSeed = 112233
}) {
    return buildProfileSpecV2({
        id: deviceId,
        title: deviceId,
        os: osName,
        presetId: osName === 'macos' ? 'mac-m3-pro-16-36g' : 'win-dell-xps16-9640-rtx4070-32g',
        camoufoxRelease: '146.0.1-beta.24',
        firefoxMajor: 146,
        userAgent: osName === 'macos'
            ? 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:146.0) Gecko/20100101 Firefox/146.0'
            : 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0',
        hardwareProfile: { model: osName === 'macos' ? 'MacBook Pro 16' : 'Dell XPS 16 9640', cores: 16, ramGb: 32 },
        screen,
        window: windowDim,
        seeds: { canvas: canvasSeed, audio: canvasSeed + 111, webgl: canvasSeed + 222 },
        renderingPolicy: { canvasNoise: true, blockWebgpu: true },
        resolvedLocale: locale,
        resolvedTimezoneId: timezoneId,
        country,
        resolvedGeolocation: { latitude: 40.7128, longitude: -74.006 },
        firefox_user_prefs: {
            ...REQUIRED_SESSION_KEEP_PREFS,
            ...REQUIRED_PROXY_HARDENING_PREFS,
            'gfx.blacklist.webgpu': 4
        },
        proxy
    });
}

function makePgError(message, code, detail = '') {
    const err = new Error(message);
    err.code = code;
    if (detail) err.detail = detail;
    return err;
}

function cloneValue(val) {
    if (val === null || val === undefined) return val;
    if (Buffer.isBuffer(val)) return Buffer.from(val);
    if (val instanceof Date) return new Date(val.getTime());
    if (Array.isArray(val)) return val.map((item) => cloneValue(item));
    if (typeof val === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(val)) {
            out[k] = cloneValue(v);
        }
        return out;
    }
    return val;
}

// ---------------------------------------------------------------------------
// Deterministic ACID In-Memory PostgreSQL Simulator (v1 + v2 + v3 tables)
// ---------------------------------------------------------------------------

function createWorkspacePgSimulator({ nowFn = () => new Date() } = {}) {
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

    let committedState = {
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

    let txLockQueue = Promise.resolve();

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
                ...cloneValue(a),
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

    async function executeAgainstState(state, rawSql, params = []) {
        const norm = String(rawSql || '').replace(/\s+/g, ' ').trim();
        await Promise.resolve();

        if (norm === 'SELECT NOW() AS db_now') {
            return { rows: [{ db_now: nowFn() }] };
        }

        // Migration readiness probes (v1 / v2 / v3 / v4)
        if (norm.includes('to_regclass(') && norm.includes('AS v1_ready')) {
            const v1Ready = ['vault.accounts', 'vault.account_leases', 'vault.audit_logs', 'vault.machine_tokens']
                .every((t) => state.tables.has(t));
            const v2Ready = state.tables.has('vault.resource_leases');
            const v3Ready = state.tables.has('vault.account_grants') && state.tables.has('vault.cloud_stream_sessions');
            return { rows: [{ v1_ready: v1Ready, v2_ready: v2Ready, v3_ready: v3Ready, v4_ready: v3Ready }] };
        }
        if (
            (norm.startsWith('SELECT 1 FROM vault.') || norm.startsWith('SELECT proxy_override_meta_json FROM vault.account_grants')) &&
            norm.endsWith('LIMIT 0')
        ) {
            return { rows: [] };
        }
        if (
            norm.includes('CREATE SCHEMA IF NOT EXISTS vault')
            || norm.includes('CREATE TABLE IF NOT EXISTS vault.resource_leases')
            || norm.includes('CREATE TABLE IF NOT EXISTS vault.account_grants')
            || norm.includes('ALTER TABLE vault.account_grants')
        ) {
            for (const tbl of ALL_TABLES) state.tables.add(tbl);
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
            return { rows: [cloneValue(row)] };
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
            return { rows: cloneValue(rows.slice(0, limit)) };
        }

        // Machine tokens
        if (norm.startsWith('INSERT INTO vault.machine_tokens')) {
            const [id, name, machineId, tokenPrefix, tokenHash, scopes, ownerUserId, allowedCidrs, expiresAt, createdAt] = params;
            if (state.machine_tokens.some((t) => t.name === name || t.token_hash === tokenHash)) {
                throw makePgError('duplicate machine token', '23505');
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
            return { rows: [cloneValue(row)] };
        }
        if (norm.includes('FROM vault.machine_tokens WHERE token_hash = $1')) {
            const found = state.machine_tokens.find((t) => t.token_hash === params[0]);
            return { rows: found ? [cloneValue(found)] : [] };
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
            return { rows: cloneValue([...state.machine_tokens].reverse()) };
        }

        // Accounts list & lookup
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
            return { rows: row ? [cloneValue(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.accounts WHERE lower(email) = $1')) {
            const row = state.accounts.find((a) => a.email.toLowerCase() === params[0]);
            return { rows: row ? [cloneValue(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.accounts WHERE acct_id = $1 OR lower(email) = $2')) {
            const row = state.accounts.find((a) => a.acct_id === params[0] || a.email.toLowerCase() === params[1]);
            return { rows: row ? [cloneValue(row)] : [] };
        }
        if (norm.startsWith('INSERT INTO vault.accounts (')) {
            const [id, email, acctId, stage, lastEvent, nowIso] = params;
            if (state.accounts.some((a) => a.email.toLowerCase() === String(email).toLowerCase() || a.acct_id === acctId)) {
                throw makePgError('duplicate account', '23505');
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
            return { rows: [cloneValue(row)] };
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
                row.recovery_phone_enc = cloneValue(params[12]);
                row.recovery_phone_iv = cloneValue(params[13]);
                row.recovery_phone_auth_tag = cloneValue(params[14]);
                row.recovery_phone_wrapped_dek = cloneValue(params[15]);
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
        if (norm.includes('FROM vault.account_credentials WHERE account_id = $1::uuid AND cred_type = $2 AND is_current = TRUE')) {
            const row = state.account_credentials.find(
                (c) => c.account_id === params[0] && c.cred_type === params[1] && c.is_current === true
            );
            return { rows: row ? [cloneValue(row)] : [] };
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
                ciphertext: cloneValue(params[4]),
                iv: cloneValue(params[5]),
                auth_tag: cloneValue(params[6]),
                wrapped_dek: cloneValue(params[7]),
                kek_version: Number(params[8]),
                fingerprint_sha256: params[9],
                source_via: params[10],
                created_at: params[11]
            });
            return { rows: [] };
        }

        // OAuth tokens
        if (norm.includes('FROM vault.account_oauth_tokens WHERE account_id = $1::uuid AND provider = $2 AND is_current = TRUE')) {
            const row = state.account_oauth_tokens.find(
                (t) => t.account_id === params[0] && t.provider === params[1] && t.is_current === true
            );
            return { rows: row ? [cloneValue(row)] : [] };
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
                payload_enc: cloneValue(params[4]),
                iv: cloneValue(params[5]),
                auth_tag: cloneValue(params[6]),
                wrapped_dek: cloneValue(params[7]),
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

        // Account Leases
        if (norm.startsWith('SELECT * FROM vault.account_leases WHERE account_id = $1::uuid')) {
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            return { rows: row ? [cloneValue(row)] : [] };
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
                        unclean_exit_flag: false
                    });
                }
                return { rows: [] };
            }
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

        // Resource Leases (v2)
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
                if (Date.parse(existing.expires_at) > nowMs) {
                    return { rows: [] }; // Conflict -> WHERE expires_at <= now not met
                }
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
            return { rows: found ? [cloneValue(found)] : [] };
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
                r.resource_key === key &&
                r.lease_token_hash === tokenHash &&
                Date.parse(r.expires_at) > nowMs &&
                (fencing === null || fencing === undefined || Number(r.fencing_token) === Number(fencing)) &&
                (machineId === null || machineId === undefined || r.holder_machine_id === machineId)
            );
            if (!row) return { rows: [] };
            row.last_heartbeat_at = nowIso;
            row.expires_at = expiresIso;
            return {
                rows: [{
                    resource_key: row.resource_key,
                    fencing_token: row.fencing_token,
                    expires_at: row.expires_at,
                    holder_machine_id: row.holder_machine_id
                }]
            };
        }
        if (norm.startsWith('UPDATE vault.resource_leases SET lease_token_hash = $5')) {
            const [key, tokenHash, fencing, machineId, scrubbedHash, pastIso] = params;
            const row = state.resource_leases.find((r) =>
                r.resource_key === key &&
                r.lease_token_hash === tokenHash &&
                (fencing === null || fencing === undefined || Number(r.fencing_token) === Number(fencing)) &&
                (machineId === null || machineId === undefined || r.holder_machine_id === machineId)
            );
            if (!row) return { rows: [] };
            row.lease_token_hash = scrubbedHash;
            row.expires_at = pastIso || new Date(0).toISOString();
            return { rows: [{ resource_key: row.resource_key }] };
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
            return { rows: row ? [cloneValue(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return { rows: row ? [cloneValue(row)] : [] };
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
            return { rows: rows[0] ? [cloneValue(rows[0])] : [] };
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
                row.profile_spec_enc = cloneValue(params[9]);
                row.iv = cloneValue(params[10]);
                row.auth_tag = cloneValue(params[11]);
                row.wrapped_dek = cloneValue(params[12]);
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
            if (!['snapshot', 'persistent_bundle'].includes(params[2])) {
                throw makePgError('violates check constraint "devices_storage_mode_check"', '23514');
            }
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
                profile_spec_enc: cloneValue(params[9]),
                iv: cloneValue(params[10]),
                auth_tag: cloneValue(params[11]),
                wrapped_dek: cloneValue(params[12]),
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
            return { rows: row ? [cloneValue(row)] : [] };
        }
        if (norm.startsWith('INSERT INTO vault.device_snapshots (')) {
            if (state.device_snapshots.some((s) => s.device_id === params[1] && s.revision === Number(params[2]))) {
                throw makePgError('duplicate snapshot revision', '23505');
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
                wrapped_dek: cloneValue(params[8]),
                iv: cloneValue(params[9]),
                auth_tag: cloneValue(params[10]),
                kek_version: Number(params[11]),
                total_cookie_count: Number(params[12]),
                login_cookie_count: Number(params[13]),
                uploaded_by_machine_id: params[14],
                lease_fencing_token: params[15],
                created_at: params[16]
            });
            return { rows: [] };
        }

        // Account Grants (v3 + v4 proxy override columns)
        if (norm.startsWith('SELECT * FROM vault.account_grants WHERE id = $1::uuid')) {
            const mustBeActive = norm.includes('revoked_at IS NULL');
            const row = state.account_grants.find(
                (g) => g.id === params[0] && (!mustBeActive || g.revoked_at === null)
            );
            return { rows: row ? [cloneValue(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.account_grants WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL')) {
            const row = state.account_grants.find(
                (g) => g.user_id === params[0] && g.account_id === params[1] && g.revoked_at === null
            );
            return { rows: row ? [cloneValue(row)] : [] };
        }
        if (norm.startsWith('UPDATE vault.account_grants SET proxy_override_enc = NULL')) {
            const row = state.account_grants.find((g) => g.id === params[0]);
            if (!row) return { rows: [] };
            row.proxy_override_enc = null;
            row.proxy_override_meta_json = null;
            row.proxy_override_kek_version = null;
            row.proxy_override_updated_at = null;
            row.proxy_override_updated_by = null;
            if (params[1]) row.updated_at = params[1];
            return { rows: [cloneValue(row)] };
        }
        if (norm.startsWith('SELECT proxy_override_meta_json FROM vault.account_grants WHERE account_id = $1::uuid')) {
            const rows = state.account_grants
                .filter((g) => g.account_id === params[0] && g.revoked_at === null && g.proxy_override_meta_json !== null)
                .sort((a, b) => String(b.proxy_override_updated_at || b.updated_at || '').localeCompare(String(a.proxy_override_updated_at || a.updated_at || '')));
            return { rows: rows[0] ? [{ proxy_override_meta_json: cloneValue(rows[0].proxy_override_meta_json) }] : [] };
        }
        if (norm.startsWith('UPDATE vault.account_grants SET proxy_override_enc = $2')) {
            const row = state.account_grants.find((g) => g.id === params[0]);
            if (!row) return { rows: [] };
            row.proxy_override_enc = cloneValue(params[1]);
            row.proxy_override_meta_json = typeof params[2] === 'string' ? JSON.parse(params[2]) : cloneValue(params[2]);
            row.proxy_override_kek_version = params[3] !== null && params[3] !== undefined ? Number(params[3]) : null;
            row.proxy_override_updated_at = params[4];
            row.proxy_override_updated_by = params[5];
            row.updated_at = params[4];
            return { rows: [cloneValue(row)] };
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
            if (params.length >= 10) row.allow_proxy_geo_mismatch = Boolean(params[9]);
            return { rows: [cloneValue(row)] };
        }
        if (norm.startsWith('INSERT INTO vault.account_grants (')) {
            const [
                id, userId, usernameSnapshot, accountId, perms, executionMode,
                maxSessionMinutes, expiresAt, grantedBy, note, nowIso, allowProxyGeoMismatch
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
            return { rows: [cloneValue(row)] };
        }
        if (norm.includes('FROM vault.account_grants g JOIN vault.accounts a ON a.id = g.account_id')) {
            // Distinguish listWorkspaceAccountsForUser vs listAccountGrants
            if (norm.includes('LEFT JOIN LATERAL (')) {
                const [userId, nowIso] = params;
                const nowMs = Date.parse(nowIso);
                const matching = state.account_grants
                    .filter((g) =>
                        g.user_id === userId &&
                        g.revoked_at === null &&
                        (g.expires_at === null || g.expires_at === undefined || Date.parse(g.expires_at) > nowMs)
                    )
                    .map((g) => {
                        const a = state.accounts.find((x) => x.id === g.account_id);
                        if (!a) return null;
                        const d = (() => {
                            const effId = a.primary_device_id
                                || state.devices
                                    .filter((dev) => dev.account_id === a.id)
                                    .sort((x, y) => String(y.updated_at).localeCompare(String(x.updated_at)))[0]?.device_id
                                || null;
                            if (!effId) return null;
                            return state.devices.find(
                                (dev) => dev.device_id === effId && (!dev.account_id || dev.account_id === a.id)
                            ) || null;
                        })();
                        const l = state.account_leases.find((lease) => lease.account_id === a.id) || null;
                        const activeStreams = state.cloud_stream_sessions
                            .filter((s) => s.account_id === a.id && ['starting', 'running', 'stopping'].includes(s.status))
                            .sort((x, y) => String(y.started_at).localeCompare(String(x.started_at)));
                        const cs = activeStreams[0] || null;
                        return {
                            grant_id: g.id,
                            account_id: g.account_id,
                            perms: cloneValue(g.perms),
                            execution_mode: g.execution_mode,
                            max_session_minutes: g.max_session_minutes,
                            grant_expires_at: g.expires_at,
                            grant_note: g.note,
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
                            risk_flags: cloneValue(a.risk_flags),
                            cooldown_until: a.cooldown_until,
                            last_checked_at: a.last_checked_at,
                            created_at: a.created_at,
                            updated_at: a.updated_at,
                            exit_sn: a.exit_sn,
                            exit_country: a.exit_country,
                            exit_city: a.exit_city,
                            exit_org: a.exit_org,
                            device_id: d?.device_id ?? null,
                            os: d?.os ?? null,
                            device_model: d?.device_model ?? null,
                            resolved_locale: d?.resolved_locale ?? null,
                            resolved_timezone: d?.resolved_timezone ?? null,
                            lease_status: l?.status ?? null,
                            lease_expires_at: l?.expires_at ?? null,
                            stream_session_id: cs?.session_id ?? null,
                            stream_user_id: cs?.user_id ?? null,
                            stream_display_num: cs?.display_num ?? null,
                            stream_status: cs?.status ?? null,
                            stream_started_at: cs?.started_at ?? null,
                            _grant_created_at: g.created_at
                        };
                    })
                    .filter(Boolean)
                    .sort((x, y) =>
                        String(x._grant_created_at).localeCompare(String(y._grant_created_at)) ||
                        String(x.email).localeCompare(String(y.email))
                    );
                return { rows: matching };
            }

            // listAccountGrants
            let rows = state.account_grants.map((g) => {
                const a = state.accounts.find((x) => x.id === g.account_id);
                if (!a) return null;
                return {
                    ...cloneValue(g),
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
                const wantUser = params[pIdx++];
                rows = rows.filter((r) => r.user_id === wantUser);
            }
            if (norm.includes('g.account_id = $')) {
                const wantAcct = params[pIdx++];
                rows = rows.filter((r) => r.account_id === wantAcct);
            }
            const limit = Number(params[params.length - 1] || 500);
            rows.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)) || String(b.id).localeCompare(String(a.id)));
            return { rows: rows.slice(0, limit) };
        }
        if (norm.startsWith('UPDATE vault.account_grants SET revoked_at = $1::timestamptz')) {
            const [nowIso, actor] = params;
            let pIdx = 2;
            let wantId = null;
            let wantUser = null;
            let wantAcct = null;
            if (/\bid = \$/.test(norm)) wantId = params[pIdx++];
            if (/\buser_id = \$/.test(norm)) wantUser = params[pIdx++];
            if (/\baccount_id = \$/.test(norm)) wantAcct = params[pIdx++];

            const matched = [];
            for (const g of state.account_grants) {
                if (g.revoked_at !== null) continue;
                if (wantId !== null && g.id !== wantId) continue;
                if (wantUser !== null && g.user_id !== wantUser) continue;
                if (wantAcct !== null && g.account_id !== wantAcct) continue;
                g.revoked_at = nowIso;
                g.revoked_by = actor;
                g.updated_at = nowIso;
                matched.push(cloneValue(g));
            }
            return { rows: matched };
        }

        // Cloud Stream Sessions (v3)
        if (norm.startsWith('INSERT INTO vault.cloud_stream_sessions (')) {
            const [
                sessionId, accountId, deviceId, userId, username, displayNum,
                leaseFencingToken, startedAt, snapshotRevisionIn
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
                snapshot_revision_out: null
            };
            state.cloud_stream_sessions.push(row);
            return { rows: [cloneValue(row)] };
        }
        if (norm.startsWith('UPDATE vault.cloud_stream_sessions SET status = $2,')) {
            const [sessionId, status, stopReason, revOut, stoppedAt] = params;
            const row = state.cloud_stream_sessions.find((s) => s.session_id === sessionId);
            if (!row) return { rows: [] };
            row.status = status;
            if (stopReason !== null && stopReason !== undefined) row.stop_reason = stopReason;
            if (revOut !== null && revOut !== undefined) row.snapshot_revision_out = Number(revOut);
            if (stoppedAt !== null && stoppedAt !== undefined) row.stopped_at = stoppedAt;
            return { rows: [cloneValue(row)] };
        }
        if (norm.includes('FROM vault.cloud_stream_sessions WHERE')) {
            let rows = state.cloud_stream_sessions.filter((s) => ['starting', 'running', 'stopping'].includes(s.status));
            let pIdx = 0;
            if (norm.includes('user_id = $')) {
                const wantUser = params[pIdx++];
                rows = rows.filter((s) => s.user_id === wantUser);
            }
            if (norm.includes('account_id = $')) {
                const wantAcct = params[pIdx++];
                rows = rows.filter((s) => s.account_id === wantAcct);
            }
            rows.sort((a, b) => String(b.started_at).localeCompare(String(a.started_at)));
            return { rows: cloneValue(rows) };
        }

        throw new Error(`Unhandled SQL in WorkspacePgSimulator: ${norm}`);
    }

    function cloneState(src) {
        return {
            tables: new Set(src.tables),
            accounts: cloneValue(src.accounts),
            account_credentials: cloneValue(src.account_credentials),
            account_oauth_tokens: cloneValue(src.account_oauth_tokens),
            devices: cloneValue(src.devices),
            device_snapshots: cloneValue(src.device_snapshots),
            account_events: cloneValue(src.account_events),
            phone_usage_events: cloneValue(src.phone_usage_events),
            account_leases: cloneValue(src.account_leases),
            resource_leases: cloneValue(src.resource_leases),
            machine_tokens: cloneValue(src.machine_tokens),
            audit_logs: cloneValue(src.audit_logs),
            account_grants: cloneValue(src.account_grants),
            cloud_stream_sessions: cloneValue(src.cloud_stream_sessions),
            seq: { ...src.seq }
        };
    }

    async function query(sql, params = []) {
        return executeAgainstState(committedState, sql, params);
    }

    async function withTransaction(fn) {
        let releaseMutex;
        const waitPrev = txLockQueue;
        txLockQueue = new Promise((resolve) => {
            releaseMutex = resolve;
        });
        await waitPrev;
        try {
            const workingCopy = cloneState(committedState);
            const txClient = {
                query: (sql, params = []) => executeAgainstState(workingCopy, sql, params)
            };
            const res = await fn(txClient);
            committedState = workingCopy;
            return res;
        } finally {
            releaseMutex();
        }
    }

    return {
        query,
        withTransaction,
        close: async () => {},
        getState: () => committedState
    };
}

// ---------------------------------------------------------------------------
// Test Harness: Real Gateway + Real VaultStore + Real VaultStreamRunner + DI Xvnc/Camoufox
// ---------------------------------------------------------------------------

function createNoopLineAStreamManager() {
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

function createFakeChildProcess(onKill = null) {
    const proc = new EventEmitter();
    proc.pid = Math.floor(20000 + Math.random() * 30000);
    proc.exitCode = null;
    proc.signalCode = null;
    proc.stderr = new EventEmitter();
    proc.signalsReceived = [];
    proc.kill = (sig = 'SIGTERM') => {
        proc.signalsReceived.push(sig);
        if (proc.exitCode !== null || proc.signalCode !== null) return true;
        proc.signalCode = sig;
        proc.exitCode = 0;
        if (typeof onKill === 'function') onKill(sig);
        setImmediate(() => {
            proc.emit('exit', 0, sig);
            proc.emit('close', 0, sig);
        });
        return true;
    };
    return proc;
}

async function createWorkspaceTestHarness({ disableDirectEgress = false } = {}) {
    const tmpDir = makeTempDir('cfx-ws-');
    const blobDir = path.join(tmpDir, 'blobs');
    const sessionWorkRoot = path.join(tmpDir, 's');
    const dbPath = path.join(tmpDir, 'gw.sqlite');
    const credsPath = path.join(tmpDir, 'owner.json');
    fs.mkdirSync(blobDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(sessionWorkRoot, { recursive: true, mode: 0o700 });

    const clock = {
        nowMs: Date.now(),
        now() {
            return new Date(this.nowMs);
        },
        advanceMs(deltaMs) {
            this.nowMs += deltaMs;
        }
    };

    const pgSim = createWorkspacePgSimulator({ nowFn: () => clock.now() });
    const kekRing = generateKekRing(1);
    const blobStore = createAccountVaultBlobStore({ blobDir });
    const vaultStore = createAccountVaultStore({
        db: pgSim,
        kekRing,
        blobStore,
        nowFn: () => clock.now()
    });
    await vaultStore.runMigrations();

    const usedDisplays = new Set();
    const spawnedProcesses = [];
    const rfbServers = [];
    const browserLaunches = [];
    const timeline = [];
    // accountId or email -> (ctx) => storageStateObj (written on graceful saveLoginState / stop)
    const nextCookiesOnStop = new Map();

    const spawnImpl = (cmd, args = [], opts = {}) => {
        const record = { cmd, args: [...args], opts, proc: null, rfbServer: null };
        if (cmd === 'Xvnc') {
            const unixIdx = args.indexOf('-rfbunixpath');
            const portIdx = args.indexOf('-rfbport');
            const rfbUnixPath = unixIdx >= 0 ? args[unixIdx + 1] : null;
            const rfbPort = portIdx >= 0 ? Number(args[portIdx + 1]) : -1;

            const activeSockets = new Set();
            const rfbServer = net.createServer((sock) => {
                activeSockets.add(sock);
                sock.on('error', () => {});
                sock.once('close', () => activeSockets.delete(sock));
                if (!sock.destroyed && sock.writable) {
                    sock.write(Buffer.from('RFB 003.008\n'));
                }
                sock.on('data', (chunk) => {
                    if (!sock.destroyed && sock.writable) sock.write(chunk);
                });
            });
            rfbServer.on('error', () => {});
            rfbServer.unref?.();
            if (rfbUnixPath) {
                try { fs.unlinkSync(rfbUnixPath); } catch {}
                rfbServer.listen(rfbUnixPath, () => {
                    try { fs.chmodSync(rfbUnixPath, 0o600); } catch {}
                });
            } else if (rfbPort > 0) {
                rfbServer.listen(rfbPort, '127.0.0.1');
            }
            rfbServers.push({ server: rfbServer, sockets: activeSockets });
            record.rfbServer = rfbServer;

            record.proc = createFakeChildProcess((sig) => {
                timeline.push(`xvnc:kill:${sig}:${args[0]}`);
                for (const s of [...activeSockets]) {
                    try { s.destroy(); } catch {}
                }
                try { rfbServer.close(); } catch {}
                if (rfbUnixPath) {
                    try { fs.unlinkSync(rfbUnixPath); } catch {}
                }
            });
        } else {
            record.proc = createFakeChildProcess((sig) => {
                timeline.push(`${cmd}:kill:${sig}`);
            });
        }
        spawnedProcesses.push(record);
        return record.proc;
    };

    const launchBrowserImpl = async (ctx) => {
        const launchRecord = {
            ctx,
            savedLoginStateCount: 0,
            gracefulStopCount: 0,
            sigkilled: false,
            alive: true,
            workDirExistsAtLaunch: fs.existsSync(ctx.workDir),
            profileJsonAtLaunch: JSON.parse(fs.readFileSync(ctx.profileJsonPath, 'utf8'))
        };
        browserLaunches.push(launchRecord);
        timeline.push(`browser:launch:${ctx.email}`);

        const flushCookiesToDisk = () => {
            const writer = nextCookiesOnStop.get(ctx.accountId) || nextCookiesOnStop.get(ctx.email) || null;
            if (typeof writer === 'function') {
                const nextState = writer(ctx);
                if (nextState !== undefined && nextState !== null) {
                    fs.writeFileSync(ctx.storageStatePath, JSON.stringify(nextState, null, 2), { mode: 0o600 });
                }
            }
        };

        return {
            sessionId: ctx.sessionId,
            async saveLoginState() {
                launchRecord.savedLoginStateCount += 1;
                timeline.push(`browser:saveLoginState:${ctx.email}`);
                flushCookiesToDisk();
            },
            async stop() {
                launchRecord.gracefulStopCount += 1;
                launchRecord.alive = false;
                timeline.push(`browser:stop:${ctx.email}`);
                flushCookiesToDisk();
            },
            kill(sig) {
                if (sig === 'SIGKILL') launchRecord.sigkilled = true;
                timeline.push(`browser:kill:${sig}:${ctx.email}`);
            },
            isAlive() {
                return launchRecord.alive;
            }
        };
    };

    // Spy on pushDeviceBundle to verify exact shutdown order in timeline
    const origPushDeviceBundle = vaultStore.pushDeviceBundle.bind(vaultStore);
    const pushCalls = [];
    vaultStore.pushDeviceBundle = async (args) => {
        timeline.push(`vault:pushDeviceBundle:${args.deviceId}`);
        pushCalls.push(args);
        return origPushDeviceBundle(args);
    };

    const vaultStreamRunner = createVaultStreamRunner({
        vaultStore,
        usedDisplays,
        useUnixSocket: true,
        displayStart: 40,
        displayEnd: 90,
        sessionWorkRoot,
        idleTimeoutMs: 10 * 60 * 1000,
        neverConnectedTimeoutMs: 10 * 60 * 1000,
        heartbeatIntervalMs: 0, // deterministic tests call _runSessionHeartbeat when needed
        reaperIntervalMs: 0,
        leaseTtlSec: 180,
        openboxSettleMs: 5,
        waitTimeoutMs: 4000,
        terminateTimeoutMs: 500,
        installedCamoufoxVersion: '146.0.1-beta.24',
        enforceCrossHostParity: true,
        spawnImpl,
        launchBrowserImpl,
        pathExistsImpl: () => false, // never collide with host /tmp/.X*-lock
        nowImpl: () => clock.nowMs,
        disableDirectEgress
    });

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: false,
        streamManager: createNoopLineAStreamManager(),
        accountVaultStore: vaultStore,
        vaultStreamRunner,
        backendRpc: async () => ({ ok: true })
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const wsBase = `ws://127.0.0.1:${port}`;

    const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));

    async function login(creds) {
        const res = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify(creds)
        });
        assert.equal(res.status, 200, `Login failed for ${creds.username}: status=${res.status}`);
        const cookie = res.headers.get('set-cookie').split(';')[0];
        const body = await res.json();
        return { cookie, user: body.user };
    }

    const adminAuth = await login(ownerCreds);

    async function api(method, urlPath, { cookie = adminAuth.cookie, bearer = null, body = undefined } = {}) {
        const headers = { Origin: base };
        if (cookie) headers.Cookie = cookie;
        if (bearer) headers.Authorization = `Bearer ${bearer}`;
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        const res = await fetch(`${base}${urlPath}`, {
            method,
            headers,
            body: body !== undefined ? JSON.stringify(body) : undefined
        });
        const text = await res.text();
        let json = null;
        try { json = JSON.parse(text); } catch {}
        return { status: res.status, json, text, headers: res.headers };
    }

    async function createMember(displayName) {
        const res = await api('POST', '/api/admin/users', {
            body: { display_name: displayName, role: 'member', project_grants: [] }
        });
        assert.equal(res.status, 201, `createMember failed: ${res.text}`);
        const auth = await login(res.json.credentials);
        return {
            id: res.json.user.id,
            username: res.json.credentials.username,
            credentials: res.json.credentials,
            cookie: auth.cookie,
            user: auth.user
        };
    }

    async function createMachineToken(machineId) {
        const res = await api('POST', '/api/v1/admin/machine-tokens', {
            body: {
                name: `${machineId}-${crypto.randomBytes(3).toString('hex')}`,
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
            }
        });
        assert.equal(res.status, 201, `createMachineToken failed: ${res.text}`);
        return res.json.token;
    }

    async function seedVaultAccount({
        email,
        deviceId,
        password,
        totpSecret,
        refreshToken,
        recoveryPhone,
        stage = 'ready',
        gmailOk = true,
        eligibility = 'ready',
        modelsCount = 12,
        exitSn = 'SN_ALPHA',
        exitIp = '198.51.100.11',
        exitCountry = 'US',
        exitCity = 'New York',
        exitOrg = 'Verizon Fios',
        osName = 'windows',
        screen = { width: 1366, height: 768, devicePixelRatio: 1 },
        windowDim = [1366, 768],
        proxyPassword = 'PROXY_SECRET_PASSWORD_777',
        canvasSeed = 112233,
        loginCookieCount = 10
    }) {
        const ing = await vaultStore.ingestAccount({
            email,
            acctId: deviceId,
            credentials: {
                password,
                totpSecret,
                otpauthUri: `otpauth://totp/Google:${email}?secret=${totpSecret}&issuer=Google`,
                via: 'test-seed'
            },
            oauthToken: {
                refreshToken,
                accessToken: `ya29.SYNTH_AT_${deviceId}`,
                eligibility,
                projectId: `proj-${deviceId}`,
                modelsCount
            },
            accountPatch: {
                stage,
                gmailOk,
                eligibility,
                modelsCount,
                primaryDeviceId: deviceId,
                recoveryPhone,
                exitSn,
                exitIp,
                exitCountry,
                exitCity,
                exitOrg
            },
            machineId: 'seed-machine',
            actor: 'test-seed'
        });

        const profileSpec = makeSampleProfileSpecV2({
            deviceId,
            osName,
            screen,
            windowDim,
            proxy: {
                server: `socks5://${exitIp}:1080`,
                username: `scanner+${exitSn}`,
                password: proxyPassword
            },
            canvasSeed
        });
        const initialCookies = makeGoogleStorageState(loginCookieCount, `INIT_${deviceId}_`, clock.nowMs);
        await vaultStore.pushDeviceBundle({
            accountIdOrEmail: ing.accountId,
            deviceId,
            profileSpec,
            identitySha256: profileSpec.hashes.identitySha256,
            camoufoxVersion: '146.0.1-beta.24',
            storageState: initialCookies,
            goodStorageState: initialCookies,
            storageMode: 'snapshot',
            machineId: 'seed-machine',
            actor: 'test-seed'
        });

        return {
            accountId: ing.accountId,
            email,
            deviceId,
            profileSpec,
            secrets: { password, totpSecret, refreshToken, recoveryPhone, proxyPassword }
        };
    }

    function openVncWs(sessionId, cookie) {
        return new Promise((resolve, reject) => {
            const ws = new WebSocket(`${wsBase}/ws/vault-vnc/${encodeURIComponent(sessionId)}`, {
                headers: {
                    Cookie: cookie,
                    Origin: base
                }
            });
            const messageQueue = [];
            const waiters = [];
            ws.on('message', (data) => {
                const str = data.toString('utf8');
                if (waiters.length > 0) {
                    const next = waiters.shift();
                    next(str);
                } else {
                    messageQueue.push(str);
                }
            });
            const nextMessage = (timeoutMs = 5000) => new Promise((resMsg, rejMsg) => {
                if (messageQueue.length > 0) {
                    resMsg(messageQueue.shift());
                    return;
                }
                const timer = setTimeout(() => {
                    rejMsg(new Error(`Timed out waiting for WS message on ${sessionId}`));
                }, timeoutMs);
                timer.unref?.();
                waiters.push((msg) => {
                    clearTimeout(timer);
                    resMsg(msg);
                });
            });
            const waitClosed = (timeoutMs = 5000) => new Promise((resClose, rejClose) => {
                if (ws.readyState === WebSocket.CLOSED) {
                    resClose(1000);
                    return;
                }
                const timer = setTimeout(() => {
                    rejClose(new Error(`Timed out waiting for WS close on ${sessionId}`));
                }, timeoutMs);
                timer.unref?.();
                ws.once('close', (code) => {
                    clearTimeout(timer);
                    resClose(code);
                });
            });

            let settled = false;
            ws.once('open', () => {
                if (!settled) {
                    settled = true;
                    resolve({ ok: true, ws, nextMessage, waitClosed });
                }
            });
            ws.once('unexpected-response', (_req, res) => {
                if (!settled) {
                    settled = true;
                    resolve({ ok: false, statusCode: res.statusCode, ws });
                }
            });
            ws.once('error', (err) => {
                if (!settled) {
                    settled = true;
                    reject(err);
                }
            });
        });
    }

    async function close() {
        await gateway.close();
        for (const entry of rfbServers) {
            for (const s of [...(entry.sockets || [])]) {
                try { s.destroy(); } catch {}
            }
            try { entry.server.close(); } catch {}
        }
        cleanupTempDir(tmpDir);
    }

    return {
        tmpDir,
        sessionWorkRoot,
        clock,
        pgSim,
        vaultStore,
        vaultStreamRunner,
        usedDisplays,
        gateway,
        base,
        wsBase,
        adminAuth,
        spawnedProcesses,
        browserLaunches,
        timeline,
        pushCalls,
        nextCookiesOnStop,
        api,
        login,
        createMember,
        createMachineToken,
        seedVaultAccount,
        openVncWs,
        close
    };
}

function assertNoSecretFieldsOrValues(payload, forbiddenValues = []) {
    const SAFE_AVAILABILITY_FLAGS = new Set([
        'hasPassword',
        'hasTotp',
        'hasRefreshToken',
        'hasRecoveryPhone'
    ]);
    const FORBIDDEN_KEY_RE = /(password|totp|otpauth|refresh_token|refreshtoken|recovery_phone|recoveryphone|profile_spec|profilespec|proxy_pass|proxypass|wrapped_dek|ciphertext|auth_tag)/i;

    function walk(node, keyPath) {
        if (node === null || node === undefined) return;
        if (Array.isArray(node)) {
            node.forEach((item, i) => walk(item, `${keyPath}[${i}]`));
            return;
        }
        if (typeof node === 'object') {
            for (const [k, v] of Object.entries(node)) {
                if (SAFE_AVAILABILITY_FLAGS.has(k)) {
                    assert.equal(typeof v, 'boolean', `Safe availability flag "${k}" must be boolean at ${keyPath}.${k}`);
                    continue;
                }
                assert.equal(
                    FORBIDDEN_KEY_RE.test(k),
                    false,
                    `Secret key "${k}" leaked at ${keyPath}.${k}`
                );
                assert.notEqual(k, 'proxy', `Raw proxy object leaked at ${keyPath}.proxy`);
                walk(v, `${keyPath}.${k}`);
            }
        }
    }
    walk(payload, '$');

    const serialized = JSON.stringify(payload);
    for (const secret of forbiddenValues) {
        if (!secret) continue;
        assert.equal(
            serialized.includes(secret),
            false,
            `Secret value leaked in workspace API response!`
        );
    }
}

// ===========================================================================
// 1. Grant Isolation, Full Unmasked Email & Non-Credential Metadata, RBAC
// ===========================================================================
test('1. Grant isolation, full unmasked email & non-credential metadata, zero secret leakage, and /api/v1 RBAC', async () => {
    const h = await createWorkspaceTestHarness();
    try {
        const memberA = await h.createMember('Member A');
        const memberB = await h.createMember('Member B');

        const acc1 = await h.seedVaultAccount({
            email: 'alpha.workspace@example.test',
            deviceId: 'acct-alpha00001',
            password: 'SynthPassAlpha!9876',
            totpSecret: 'JBSWY3DPEHPK3PXP',
            refreshToken: '1//0gSynthRtAlpha0001',
            recoveryPhone: '+14155550101',
            proxyPassword: 'PROXY_PASS_ALPHA_SECRET',
            stage: 'ready',
            gmailOk: true,
            eligibility: 'ready',
            modelsCount: 14,
            exitSn: 'SN_ALPHA',
            exitIp: '198.51.100.11',
            exitCountry: 'US',
            exitCity: 'New York',
            exitOrg: 'Verizon Fios'
        });
        const acc2 = await h.seedVaultAccount({
            email: 'beta.workspace@example.test',
            deviceId: 'acct-beta000002',
            password: 'SynthPassBeta!5432',
            totpSecret: 'KRSXG5CTMVRXEZLU',
            refreshToken: '1//0gSynthRtBeta0002',
            recoveryPhone: '+14155550102',
            proxyPassword: 'PROXY_PASS_BETA_SECRET',
            stage: 'antigravity_ready',
            gmailOk: true,
            eligibility: 'pro',
            modelsCount: 22,
            osName: 'macos',
            exitSn: 'SN_BETA',
            exitIp: '198.51.100.22',
            exitCountry: 'US',
            exitCity: 'Los Angeles',
            exitOrg: 'AT&T Mobility',
            canvasSeed: 445566
        });
        const acc3 = await h.seedVaultAccount({
            email: 'gamma.unassigned@example.test',
            deviceId: 'acct-gamma00003',
            password: 'SynthPassGamma!1111',
            totpSecret: 'MZXW6YTBOI======',
            refreshToken: '1//0gSynthRtGamma0003',
            recoveryPhone: '+14155550103',
            proxyPassword: 'PROXY_PASS_GAMMA_SECRET',
            exitSn: 'SN_GAMMA',
            exitIp: '198.51.100.33',
            canvasSeed: 778899
        });

        // Admin assigns ONLY acc1 + acc2 to memberA (NOT acc3)
        const assignRes = await h.api('POST', '/api/admin/account-grants', {
            body: {
                userId: memberA.id,
                accountIds: [acc1.accountId, acc2.accountId],
                perms: [...VAULT_GRANT_PERMS],
                maxSessionMinutes: 180,
                note: 'Phase 1 operator assignment'
            }
        });
        assert.equal(assignRes.status, 200, `Assign grants failed: ${assignRes.text}`);
        assert.equal(assignRes.json.ok, true);
        assert.equal(assignRes.json.grants.length, 2);

        // Admin lists grants for memberA
        const listGrantsRes = await h.api('GET', `/api/admin/account-grants?userId=${encodeURIComponent(memberA.id)}`);
        assert.equal(listGrantsRes.status, 200);
        assert.equal(listGrantsRes.json.grants.length, 2);

        // memberA calls GET /api/workspaces/accounts -> sees ONLY acc1 and acc2
        const wsARes = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.equal(wsARes.status, 200, `Workspace list failed: ${wsARes.text}`);
        assert.equal(wsARes.json.ok, true);
        assert.equal(wsARes.json.viewerId, memberA.id);
        assert.equal(wsARes.json.items.length, 2);

        const emailsA = wsARes.json.items.map((x) => x.email).sort();
        assert.deepEqual(emailsA, ['alpha.workspace@example.test', 'beta.workspace@example.test']);

        const item1 = wsARes.json.items.find((x) => x.accountId === acc1.accountId);
        const item2 = wsARes.json.items.find((x) => x.accountId === acc2.accountId);
        assert.ok(item1 && item2);

        // Full unmasked email + full non-credential metadata
        assert.equal(item1.email, 'alpha.workspace@example.test');
        assert.equal(item1.stage, 'ready');
        assert.equal(item1.gmailOk, true);
        assert.equal(item1.eligibility, 'ready');
        assert.equal(item1.modelsCount, 14);
        assert.equal(item1.deviceId, 'acct-alpha00001');
        assert.equal(item1.os, 'windows');
        assert.equal(item1.exitRegion, 'US / New York');
        assert.equal(item1.status, 'idle');
        assert.equal(item1.maxSessionMinutes, 180);

        assert.equal(item2.email, 'beta.workspace@example.test');
        assert.equal(item2.stage, 'antigravity_ready');
        assert.equal(item2.gmailOk, true);
        assert.equal(item2.eligibility, 'pro');
        assert.equal(item2.modelsCount, 22);
        assert.equal(item2.deviceId, 'acct-beta000002');
        assert.equal(item2.os, 'macos');
        assert.equal(item2.exitRegion, 'US / Los Angeles');

        // ZERO secret fields or values leaked
        assertNoSecretFieldsOrValues(wsARes.json, [
            ...Object.values(acc1.secrets),
            ...Object.values(acc2.secrets),
            ...Object.values(acc3.secrets)
        ]);

        // memberA calling /api/v1/accounts, /api/v1/accounts/:id/reveal, /api/admin/account-grants -> 403
        const v1List = await h.api('GET', '/api/v1/accounts', { cookie: memberA.cookie });
        assert.equal(v1List.status, 403);

        const v1Reveal = await h.api('POST', `/api/v1/accounts/${acc1.accountId}/reveal`, {
            cookie: memberA.cookie,
            body: { field: 'password', reason: 'unauthorized-probe' }
        });
        assert.equal(v1Reveal.status, 403);

        const adminGrantsByMember = await h.api('GET', '/api/admin/account-grants', { cookie: memberA.cookie });
        assert.equal(adminGrantsByMember.status, 403);

        // memberB sees 0 accounts & cannot launch acc1
        const wsBRes = await h.api('GET', '/api/workspaces/accounts', { cookie: memberB.cookie });
        assert.equal(wsBRes.status, 200);
        assert.equal(wsBRes.json.viewerId, memberB.id);
        assert.equal(wsBRes.json.items.length, 0);

        const memberBLaunchAcc1 = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberB.cookie,
            body: {}
        });
        assert.equal(memberBLaunchAcc1.status, 403);

        // memberA cannot launch unassigned acc3
        const memberALaunchAcc3 = await h.api('POST', `/api/workspaces/accounts/${acc3.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(memberALaunchAcc3.status, 403);

        // A broken response from the store must never look like a successful empty list.
        h.vaultStore.listWorkspaceAccountsForUser = async () => ({ items: null });
        const broken = await h.api('GET', '/api/workspaces/accounts', { cookie: memberB.cookie });
        assert.equal(broken.status, 502);
        assert.equal(broken.json.code, 'invalid_workspace_list');
    } finally {
        await h.close();
    }
});

// ===========================================================================
// 2. Concurrent Launch of 2 Assigned Accounts + Locked ProfileSpecV2 Viewport
//    + Zero Browser Restrictions + WebSocket Isolation
// ===========================================================================
test('2. Concurrent dual-launch, locked ProfileSpecV2 resolution, unrestricted clipboard/browser, and WS isolation', async () => {
    const h = await createWorkspaceTestHarness();
    try {
        const memberA = await h.createMember('Member A Dual');
        const memberB = await h.createMember('Member B Outsider');

        const acc1 = await h.seedVaultAccount({
            email: 'dual1.workspace@example.test',
            deviceId: 'acct-dual000001',
            password: 'SynthPassDual1!123',
            totpSecret: 'JBSWY3DPEHPK3PXP',
            refreshToken: '1//0gSynthRtDual1',
            recoveryPhone: '+14155550201',
            screen: { width: 1366, height: 768, devicePixelRatio: 1 },
            windowDim: [1366, 768],
            exitSn: 'SN_DUAL_1',
            exitIp: '198.51.100.41'
        });
        const acc2 = await h.seedVaultAccount({
            email: 'dual2.workspace@example.test',
            deviceId: 'acct-dual000002',
            password: 'SynthPassDual2!123',
            totpSecret: 'KRSXG5CTMVRXEZLU',
            refreshToken: '1//0gSynthRtDual2',
            recoveryPhone: '+14155550202',
            screen: { width: 1600, height: 900, devicePixelRatio: 1 },
            windowDim: [1600, 900],
            exitSn: 'SN_DUAL_2',
            exitIp: '198.51.100.42',
            canvasSeed: 998877
        });

        await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc1.accountId, acc2.accountId] }
        });

        // Verify resolveLockedViewportFromSpec unit behavior too
        assert.deepEqual(resolveLockedViewportFromSpec(acc1.profileSpec), { width: 1366, height: 768 });
        assert.deepEqual(resolveLockedViewportFromSpec(acc2.profileSpec), { width: 1600, height: 900 });

        // Launch BOTH acc1 and acc2 concurrently with spoofed client width/height overrides!
        const [launch1, launch2] = await Promise.all([
            h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
                cookie: memberA.cookie,
                body: { width: 800, height: 600 }
            }),
            h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/launch`, {
                cookie: memberA.cookie,
                body: { width: 1024, height: 700 }
            })
        ]);

        assert.equal(launch1.status, 200, `launch1 failed: ${launch1.text}`);
        assert.equal(launch2.status, 200, `launch2 failed: ${launch2.text}`);

        const s1 = launch1.json.stream;
        const s2 = launch2.json.stream;
        assert.ok(s1.sessionId && s2.sessionId);
        assert.notEqual(s1.sessionId, s2.sessionId);
        assert.notEqual(s1.display, s2.display, 'Concurrent sessions must receive distinct Xvnc displays');

        // Locked dimensions strictly match ProfileSpecV2 (ignoring client 800x600 / 1024x700)
        assert.equal(s1.width, 1366);
        assert.equal(s1.height, 768);
        assert.equal(s2.width, 1600);
        assert.equal(s2.height, 900);

        // Distinct isolated session workdirs & distinct PG account + resource leases
        assert.equal(h.browserLaunches.length, 2);
        const bl1 = h.browserLaunches.find((b) => b.ctx.accountId === acc1.accountId);
        const bl2 = h.browserLaunches.find((b) => b.ctx.accountId === acc2.accountId);
        assert.ok(bl1 && bl2);
        assert.notEqual(bl1.ctx.workDir, bl2.ctx.workDir);
        assert.equal(bl1.workDirExistsAtLaunch, true);
        assert.equal(bl2.workDirExistsAtLaunch, true);

        const state = h.pgSim.getState();
        const activeAcctLeases = state.account_leases.filter((l) => l.status === 'active');
        assert.equal(activeAcctLeases.length, 2);
        const activeResLeases = state.resource_leases.filter((r) => Date.parse(r.expires_at) > h.clock.nowMs);
        assert.deepEqual(
            activeResLeases.map((r) => r.resource_key).sort(),
            ['exit-ip:198.51.100.41', 'exit-ip:198.51.100.42', 'tunnel:SN_DUAL_1', 'tunnel:SN_DUAL_2']
        );

        // Verify Xvnc spawn args: exact locked geometry + clipboard enabled (-AcceptCutText=1 -SendCutText=1)
        const xvncSpawns = h.spawnedProcesses.filter((p) => p.cmd === 'Xvnc');
        assert.equal(xvncSpawns.length, 2);
        const xvncForS1 = xvncSpawns.find((p) => p.args[0] === s1.display);
        const xvncForS2 = xvncSpawns.find((p) => p.args[0] === s2.display);
        assert.ok(xvncForS1 && xvncForS2);
        assert.equal(xvncForS1.args[xvncForS1.args.indexOf('-geometry') + 1], '1366x768');
        assert.equal(xvncForS2.args[xvncForS2.args.indexOf('-geometry') + 1], '1600x900');
        for (const xp of [xvncForS1, xvncForS2]) {
            assert.ok(xp.args.includes('-AcceptCutText=1'), 'Xvnc must keep -AcceptCutText=1');
            assert.ok(xp.args.includes('-SendCutText=1'), 'Xvnc must keep -SendCutText=1');
            assert.equal(xp.args.includes('-AcceptCutText=0'), false);
            assert.equal(xp.args.includes('-SendCutText=0'), false);
        }

        // Verify browser launch options do NOT inject DevTools / download / page restrictions
        for (const bl of [bl1, bl2]) {
            const optsJson = JSON.stringify(bl.ctx.browserOptions);
            assert.equal(bl.ctx.browserOptions.headless, false);
            assert.equal(bl.ctx.browserOptions.allowIdentityMigration, false);
            assert.equal(bl.ctx.browserOptions.enforceCamoufoxVersion, true);
            assert.equal(optsJson.includes('devtools.policy.disabled'), false);
            assert.equal(optsJson.includes('disableDownloads'), false);
            assert.equal(optsJson.includes('blockedUrls'), false);
            assert.equal(optsJson.includes('restrictPages'), false);
        }

        // Idempotent reconnect returns same sessionId without spawning a 3rd Xvnc
        const reconnect1 = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(reconnect1.status, 200);
        assert.equal(reconnect1.json.stream.sessionId, s1.sessionId);
        assert.equal(h.browserLaunches.length, 2);

        // memberA connects to /ws/vault-vnc/:sessionId for BOTH sessions and receives RFB handshake + echo
        const ws1Res = await h.openVncWs(s1.sessionId, memberA.cookie);
        const ws2Res = await h.openVncWs(s2.sessionId, memberA.cookie);
        assert.equal(ws1Res.ok, true, 'memberA must connect to acc1 VNC WS');
        assert.equal(ws2Res.ok, true, 'memberA must connect to acc2 VNC WS');

        const firstMsg1 = await ws1Res.nextMessage();
        const firstMsg2 = await ws2Res.nextMessage();
        assert.equal(firstMsg1, 'RFB 003.008\n');
        assert.equal(firstMsg2, 'RFB 003.008\n');
        // Verify bidirectional echo across the real WS <-> Unix-socket RFB bridge
        ws1Res.ws.send(Buffer.from('PING_ACC1'));
        assert.equal(await ws1Res.nextMessage(), 'PING_ACC1');
        ws2Res.ws.send(Buffer.from('PING_ACC2'));
        assert.equal(await ws2Res.nextMessage(), 'PING_ACC2');

        // memberB attempting to connect to memberA's /ws/vault-vnc/:sessionId -> 403
        const wsBAttempt = await h.openVncWs(s1.sessionId, memberB.cookie);
        assert.equal(wsBAttempt.ok, false);
        assert.equal(wsBAttempt.statusCode, 403);

        // Workspace list reflects both running_by_me
        const wsList = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.equal(wsList.status, 200);
        assert.equal(wsList.json.items.every((x) => x.status === 'running_by_me' && x.activeSession?.mine === true), true);

        ws1Res.ws.close();
        ws2Res.ws.close();
    } finally {
        await h.close();
    }
});

// ===========================================================================
// 3. Single-Active Concurrency (409) Across Subaccount / Mac App / tp5 Runner
//    + Shared Exit Resource Lease Conflict Rollback (Zero Leaked Leases)
// ===========================================================================
test('3. Single-active concurrency (409) across Subaccount, Mac App, and shared exit resource lease rollback', async () => {
    const h = await createWorkspaceTestHarness();
    try {
        const memberA = await h.createMember('Member A Conc');
        const memberB = await h.createMember('Member B Conc');
        const macToken = await h.createMachineToken('mac-studio-client');

        const acc1 = await h.seedVaultAccount({
            email: 'conc1.workspace@example.test',
            deviceId: 'acct-conc000001',
            password: 'SynthPassConc1!123',
            totpSecret: 'JBSWY3DPEHPK3PXP',
            refreshToken: '1//0gSynthRtConc1',
            recoveryPhone: '+14155550301',
            exitSn: 'SN_SHARED_EXIT',
            exitIp: '198.51.100.55'
        });
        const accSharedExit = await h.seedVaultAccount({
            email: 'conc2.sharedexit@example.test',
            deviceId: 'acct-conc000002',
            password: 'SynthPassConc2!123',
            totpSecret: 'KRSXG5CTMVRXEZLU',
            refreshToken: '1//0gSynthRtConc2',
            recoveryPhone: '+14155550302',
            exitSn: 'SN_SHARED_EXIT',
            exitIp: '198.51.100.55',
            canvasSeed: 334455
        });

        // Grant acc1 to BOTH memberA and memberB; grant accSharedExit to memberA
        await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc1.accountId, accSharedExit.accountId] }
        });
        await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberB.id, accountIds: [acc1.accountId] }
        });

        // A) memberA launches acc1 -> holds account lease + exit resource leases
        const launchA = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchA.status, 200);

        // Mac App machine token calling POST /api/v1/leases/acquire -> 409 vault_lease_conflict
        const macAcquireWhileCloud = await h.api('POST', '/api/v1/leases/acquire', {
            cookie: null,
            bearer: macToken,
            body: { accountId: acc1.accountId, deviceId: acc1.deviceId, ttlSec: 120, hostname: 'mac-mini', pid: 4321 }
        });
        assert.equal(macAcquireWhileCloud.status, 409);
        assert.equal(macAcquireWhileCloud.json.code, VAULT_ERROR_CODES.LEASE_CONFLICT);

        // memberB sees acc1 as occupied_by_other and gets 409 on launch & 403 on stop
        const wsB = await h.api('GET', '/api/workspaces/accounts', { cookie: memberB.cookie });
        assert.equal(wsB.status, 200);
        assert.equal(wsB.json.items[0].status, 'occupied_by_other');

        const launchBConflict = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberB.cookie,
            body: {}
        });
        assert.equal(launchBConflict.status, 409);
        assert.equal(launchBConflict.json.code, VAULT_ERROR_CODES.LEASE_CONFLICT);

        const stopBForbidden = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/stop`, {
            cookie: memberB.cookie,
            body: {}
        });
        assert.equal(stopBForbidden.status, 403);

        // B) Shared exit/tunnel resource lease conflict: memberA tries to launch accSharedExit (same SN_SHARED_EXIT / 198.51.100.55)
        const displaysBeforeConflict = h.usedDisplays.size;
        const sharedExitLaunch = await h.api('POST', `/api/workspaces/accounts/${accSharedExit.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(sharedExitLaunch.status, 409, `Expected 409 on shared exit, got ${sharedExitLaunch.status}: ${sharedExitLaunch.text}`);
        assert.equal(sharedExitLaunch.json.code, VAULT_ERROR_CODES.RESOURCE_LEASE_CONFLICT);

        // Verify accSharedExit's acquired account lease was cleanly rolled back (zero leaked leases / displays!)
        const accSharedLease = h.pgSim.getState().account_leases.find((l) => l.account_id === accSharedExit.accountId);
        assert.ok(accSharedLease, 'Account lease row should exist and be released after rollback');
        assert.equal(accSharedLease.status, 'released', 'Rolled-back account lease must be released');
        assert.equal(h.usedDisplays.size, displaysBeforeConflict, 'No display slot leaked on resource conflict');
        assert.equal(h.vaultStreamRunner.getSession(accSharedExit.accountId), null);

        // Stop acc1 cleanly
        const stopA = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/stop`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(stopA.status, 200);

        // C) Conversely: Mac App holds acc1 lease -> memberA calling launch fails with 409
        const macAcquire = await h.api('POST', '/api/v1/leases/acquire', {
            cookie: null,
            bearer: macToken,
            body: { accountId: acc1.accountId, deviceId: acc1.deviceId, ttlSec: 120, hostname: 'mac-mini', pid: 4321 }
        });
        assert.equal(macAcquire.status, 200);

        const wsAAfterMac = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        const acc1Item = wsAAfterMac.json.items.find((x) => x.accountId === acc1.accountId);
        assert.equal(acc1Item.status, 'occupied_by_other');

        const launchWhileMac = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchWhileMac.status, 409);
        assert.equal(launchWhileMac.json.code, VAULT_ERROR_CODES.LEASE_CONFLICT);

        // Mac App releases lease -> memberA can launch again
        const macRelease = await h.api('POST', `/api/v1/leases/${acc1.accountId}/release`, {
            cookie: null,
            bearer: macToken,
            body: {
                leaseToken: macAcquire.json.leaseToken,
                fencingToken: macAcquire.json.fencingToken
            }
        });
        assert.equal(macRelease.status, 200);

        const launchAfterRelease = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchAfterRelease.status, 200);
    } finally {
        await h.close();
    }
});

// ===========================================================================
// 4. ProfileSpecV2 Identity Drift Fail-Closed
// ===========================================================================
test('4. ProfileSpecV2 identity drift fails closed (409 vault_identity_drift) with zero leaked leases or displays', async () => {
    const h = await createWorkspaceTestHarness();
    try {
        const memberA = await h.createMember('Member A Drift');
        const acc = await h.seedVaultAccount({
            email: 'drift.workspace@example.test',
            deviceId: 'acct-drift00001',
            password: 'SynthPassDrift!123',
            totpSecret: 'JBSWY3DPEHPK3PXP',
            refreshToken: '1//0gSynthRtDrift1',
            recoveryPhone: '+14155550401',
            exitSn: 'SN_DRIFT',
            exitIp: '198.51.100.66'
        });

        await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc.accountId] }
        });

        // Tamper identity_sha256 on the device row so it mismatches the stored ProfileSpecV2
        const devRow = h.pgSim.getState().devices.find((d) => d.device_id === acc.deviceId);
        assert.ok(devRow);
        devRow.identity_sha256 = 'deadbeef'.repeat(8);

        const launchRes = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchRes.status, 409, `Expected 409 on identity drift, got ${launchRes.status}: ${launchRes.text}`);
        assert.equal(launchRes.json.code, VAULT_ERROR_CODES.IDENTITY_DRIFT);

        // Zero leaked account leases, resource leases, display slots, or Xvnc/browser spawns
        const leaseRow = h.pgSim.getState().account_leases.find((l) => l.account_id === acc.accountId);
        assert.ok(leaseRow && leaseRow.status === 'released', 'Account lease must be released on identity drift');
        const activeResLeases = h.pgSim.getState().resource_leases.filter((r) => Date.parse(r.expires_at) > h.clock.nowMs);
        assert.equal(activeResLeases.length, 0, 'No resource leases acquired/leaked on identity drift');
        assert.equal(h.usedDisplays.size, 0, 'Zero display slots leaked');
        assert.equal(h.spawnedProcesses.length, 0, 'Xvnc/openbox must NOT spawn on identity drift');
        assert.equal(h.browserLaunches.length, 0, 'Browser must NOT launch on identity drift');
    } finally {
        await h.close();
    }
});

// ===========================================================================
// 5. Graceful Stop, Snapshot Upload, Fencing Token, & Cookie Protection
// ===========================================================================
test('5. Graceful stop (no SIGKILL), snapshot upload with fencing token, empty-cookie good-state guard, and stale fencing rejection', async () => {
    const h = await createWorkspaceTestHarness();
    try {
        const memberA = await h.createMember('Member A Stop');
        const macToken = await h.createMachineToken('mac-takeover');

        const acc = await h.seedVaultAccount({
            email: 'stop.workspace@example.test',
            deviceId: 'acct-stop000001',
            password: 'SynthPassStop!123',
            totpSecret: 'JBSWY3DPEHPK3PXP',
            refreshToken: '1//0gSynthRtStop1',
            recoveryPhone: '+14155550501',
            exitSn: 'SN_STOP',
            exitIp: '198.51.100.77',
            loginCookieCount: 8
        });

        await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc.accountId] }
        });

        // --- 5a. Graceful stop flushes 12 updated cookies, updates good_snapshot_id, releases leases & workdir ---
        const updated12 = makeGoogleStorageState(12, 'FRESH_STOP_', h.clock.nowMs);
        h.nextCookiesOnStop.set(acc.accountId, () => updated12);

        const launch1 = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launch1.status, 200);
        const sess1 = h.vaultStreamRunner.getSession(acc.accountId);
        const workDir1 = sess1.workDir;
        const leaseToken1 = sess1.leaseToken;
        const fencingToken1 = sess1.fencingToken;
        assert.equal(fs.existsSync(workDir1), true);

        const stop1 = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/stop`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(stop1.status, 200);
        assert.equal(stop1.json.ok, true);

        // Verify graceful stop (NO SIGKILL on browser), exact shutdown order: saveLoginState/stop -> pushDeviceBundle -> xvnc kill
        const bl1 = h.browserLaunches[0];
        assert.equal(bl1.sigkilled, false, 'Browser MUST NEVER receive SIGKILL');
        assert.ok(bl1.savedLoginStateCount >= 1, 'Browser must run saveLoginState before stop');
        assert.equal(bl1.gracefulStopCount, 1, 'Browser must receive graceful stop()');

        const idxStop = h.timeline.lastIndexOf(`browser:stop:${acc.email}`);
        const idxPush = h.timeline.lastIndexOf(`vault:pushDeviceBundle:${acc.deviceId}`);
        const idxXvncKill = h.timeline.findLastIndex((e) => e.startsWith('xvnc:kill:SIGTERM:'));
        assert.ok(idxStop >= 0 && idxPush > idxStop, 'pushDeviceBundle must run AFTER graceful browser stop');
        assert.ok(idxXvncKill > idxPush, 'Xvnc teardown must run AFTER pushDeviceBundle');

        // Verify pushDeviceBundle used matching leaseToken + fencingToken
        const stopPushCall = h.pushCalls[h.pushCalls.length - 1];
        assert.equal(stopPushCall.leaseToken, leaseToken1);
        assert.equal(stopPushCall.fencingToken, fencingToken1);
        assert.equal(stopPushCall.requireLease, true);

        // Verify good_snapshot_id updated to 12-cookie snapshot, leases released, workdir cleaned up, display freed
        const devAfter1 = h.pgSim.getState().devices.find((d) => d.device_id === acc.deviceId);
        const goodSnapIdAfter1 = devAfter1.good_snapshot_id;
        assert.ok(goodSnapIdAfter1);
        const pulled1 = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc.accountId, deviceId: acc.deviceId });
        assert.equal(pulled1.goodCookieCount, 12);
        assert.equal(pulled1.storageState.cookies[0].value.startsWith('FRESH_STOP_'), true);

        assert.equal(h.pgSim.getState().account_leases.find((l) => l.account_id === acc.accountId).status, 'released');
        assert.equal(h.pgSim.getState().resource_leases.filter((r) => Date.parse(r.expires_at) > h.clock.nowMs).length, 0);
        assert.equal(fs.existsSync(workDir1), false, 'Isolated session workdir must be cleaned up on stop');
        assert.equal(h.usedDisplays.size, 0, 'Display slot must be released on stop');

        const dbSess1 = h.pgSim.getState().cloud_stream_sessions.find((s) => s.session_id === launch1.json.stream.sessionId);
        assert.equal(dbSess1.status, 'stopped');
        assert.equal(dbSess1.snapshot_revision_out, pulled1.revision);

        // --- 5b. Empty/logged-out cookie state on stop does NOT overwrite good_snapshot_id ---
        h.nextCookiesOnStop.set(acc.accountId, () => ({ cookies: [], origins: [] }));
        const launch2 = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launch2.status, 200);
        const stop2 = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/stop`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(stop2.status, 200);

        const devAfter2 = h.pgSim.getState().devices.find((d) => d.device_id === acc.deviceId);
        assert.equal(
            devAfter2.good_snapshot_id,
            goodSnapIdAfter1,
            'Empty/logged-out cookie state MUST NOT overwrite good_snapshot_id!'
        );
        const pulled2 = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc.accountId, deviceId: acc.deviceId });
        assert.equal(pulled2.goodCookieCount, 12);
        assert.equal(pulled2.goodStorageState.cookies[0].value.startsWith('FRESH_STOP_'), true);

        // --- 5c. Stale fencingToken cannot push snapshot after lease expiry + takeover ---
        h.nextCookiesOnStop.set(acc.accountId, () => makeGoogleStorageState(13, 'STALE_CLOUD_', h.clock.nowMs));
        const launch3 = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launch3.status, 200);
        const sess3 = h.vaultStreamRunner.getSession(acc.accountId);
        const staleLeaseToken = sess3.leaseToken;
        const staleFencingToken = sess3.fencingToken;

        // Advance virtual clock beyond lease TTL (180s -> +300s) and let Mac App take over lease
        h.clock.advanceMs(300_000);
        const takeoverRes = await h.api('POST', '/api/v1/leases/acquire', {
            cookie: null,
            bearer: macToken,
            body: { accountId: acc.accountId, deviceId: acc.deviceId, ttlSec: 300, hostname: 'mac-takeover', pid: 9999 }
        });
        assert.equal(takeoverRes.status, 200);
        assert.ok(takeoverRes.json.fencingToken > staleFencingToken);

        // Direct push with stale fencingToken MUST be rejected 409 vault_lease_revoked
        await assert.rejects(
            () => h.vaultStore.pushDeviceBundle({
                accountIdOrEmail: acc.accountId,
                deviceId: acc.deviceId,
                storageState: makeGoogleStorageState(13, 'STALE_OVERWRITE_', h.clock.nowMs),
                leaseToken: staleLeaseToken,
                fencingToken: staleFencingToken,
                requireLease: true,
                machineId: 'cloud-stream',
                actor: memberA.username
            }),
            (err) => (err?.statusCode === 409 || err?.status === 409) && err?.code === VAULT_ERROR_CODES.LEASE_REVOKED
        );

        // Stopping the stale cloud session must gracefully absorb the 409 push rejection without overwriting Mac's state or crashing
        const stop3 = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/stop`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(stop3.status, 200);
        const pulledAfterStale = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc.accountId, deviceId: acc.deviceId });
        assert.equal(pulledAfterStale.goodStorageState.cookies[0].value.startsWith('FRESH_STOP_'), true);
    } finally {
        await h.close();
    }
});

// ===========================================================================
// 6. Grant Expiry, Instant Admin Revocation, & Member Disable / Delete Cleanup
// ===========================================================================
test('6. Grant expiry, instant admin revocation (WS close + graceful flush), and member disable/delete cleanup', async () => {
    const h = await createWorkspaceTestHarness();
    try {
        const memberA = await h.createMember('Member A Lifecycle');
        const memberC = await h.createMember('Member C Deletable');

        const acc1 = await h.seedVaultAccount({
            email: 'life1.workspace@example.test',
            deviceId: 'acct-life000001',
            password: 'SynthPassLife1!123',
            totpSecret: 'JBSWY3DPEHPK3PXP',
            refreshToken: '1//0gSynthRtLife1',
            recoveryPhone: '+14155550601',
            exitSn: 'SN_LIFE_1',
            exitIp: '198.51.100.81',
            loginCookieCount: 6
        });
        const acc2 = await h.seedVaultAccount({
            email: 'life2.workspace@example.test',
            deviceId: 'acct-life000002',
            password: 'SynthPassLife2!123',
            totpSecret: 'KRSXG5CTMVRXEZLU',
            refreshToken: '1//0gSynthRtLife2',
            recoveryPhone: '+14155550602',
            exitSn: 'SN_LIFE_2',
            exitIp: '198.51.100.82',
            canvasSeed: 667788,
            loginCookieCount: 6
        });

        // --- 6a. Grant expiry ---
        const shortExpiryIso = new Date(h.clock.nowMs + 60_000).toISOString();
        const expGrantRes = await h.api('POST', '/api/admin/account-grants', {
            body: {
                userId: memberA.id,
                accountIds: [acc1.accountId],
                expiresAt: shortExpiryIso
            }
        });
        assert.equal(expGrantRes.status, 200);

        const beforeExpList = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.equal(beforeExpList.json.items.length, 1);

        // Advance virtual clock past expiresAt
        h.clock.advanceMs(120_000);

        const afterExpList = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.equal(afterExpList.status, 200);
        assert.equal(afterExpList.json.items.length, 0, 'Expired grant MUST be excluded from GET /api/workspaces/accounts');

        const afterExpLaunch = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.ok(
            afterExpLaunch.status === 403 || afterExpLaunch.status === 410,
            `Expired grant launch must be rejected (403/410), got ${afterExpLaunch.status}`
        );
        assert.equal(afterExpLaunch.json.code, VAULT_ERROR_CODES.GRANT_EXPIRED);

        // --- 6b. Instant Admin Revocation while WS + browser are active ---
        const reGrantRes = await h.api('POST', '/api/admin/account-grants', {
            body: {
                userId: memberA.id,
                accountIds: [acc1.accountId, acc2.accountId],
                expiresAt: null
            }
        });
        assert.equal(reGrantRes.status, 200);
        const grant1 = reGrantRes.json.grants.find((g) => g.accountId === acc1.accountId);
        assert.ok(grant1);

        // Prepare fresh cookies to verify graceful flush during revocation
        h.nextCookiesOnStop.set(acc1.accountId, () => makeGoogleStorageState(11, 'REVOKED_FLUSH_', h.clock.nowMs));

        const launchAcc1 = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchAcc1.status, 200);
        const ws1Open = await h.openVncWs(launchAcc1.json.stream.sessionId, memberA.cookie);
        assert.equal(ws1Open.ok, true);
        const ws1ClosedPromise = ws1Open.waitClosed();

        // Admin revokes grant1 while WS + browser are active
        const revokeRes = await h.api('DELETE', `/api/admin/account-grants/${grant1.id}`);
        assert.equal(revokeRes.status, 200, `Revoke failed: ${revokeRes.text}`);
        assert.equal(revokeRes.json.ok, true);

        // Active WS disconnected immediately
        await ws1ClosedPromise;
        assert.notEqual(ws1Open.ws.readyState, WebSocket.OPEN);

        // Browser stopped gracefully (NO SIGKILL), cookies pushed, leases released
        const blAcc1 = h.browserLaunches.find((b) => b.ctx.accountId === acc1.accountId);
        assert.equal(blAcc1.sigkilled, false);
        assert.equal(blAcc1.gracefulStopCount, 1);

        const pulledAfterRevoke = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc1.accountId, deviceId: acc1.deviceId });
        assert.equal(pulledAfterRevoke.goodCookieCount, 11);
        assert.equal(pulledAfterRevoke.goodStorageState.cookies[0].value.startsWith('REVOKED_FLUSH_'), true);

        assert.equal(h.pgSim.getState().account_leases.find((l) => l.account_id === acc1.accountId).status, 'released');
        assert.equal(h.vaultStreamRunner.getSession(acc1.accountId), null);

        // Subsequent list & launch fail for acc1
        const listAfterRevoke = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.deepEqual(listAfterRevoke.json.items.map((i) => i.accountId), [acc2.accountId]);
        const relaunchRevoked = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(relaunchRevoked.status, 403);

        // --- 6c. Member Disable while acc2 is running ---
        h.nextCookiesOnStop.set(acc2.accountId, () => makeGoogleStorageState(10, 'DISABLED_FLUSH_', h.clock.nowMs));
        const launchAcc2 = await h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchAcc2.status, 200);
        const ws2Open = await h.openVncWs(launchAcc2.json.stream.sessionId, memberA.cookie);
        assert.equal(ws2Open.ok, true);
        const ws2ClosedPromise = ws2Open.waitClosed();

        const disableRes = await h.api('PATCH', `/api/admin/users/${memberA.id}`, {
            body: { disabled: true }
        });
        assert.equal(disableRes.status, 200, `Disable user failed: ${disableRes.text}`);

        await ws2ClosedPromise;
        assert.notEqual(ws2Open.ws.readyState, WebSocket.OPEN);
        assert.equal(h.vaultStreamRunner.getSession(acc2.accountId), null);
        assert.equal(h.pgSim.getState().account_leases.find((l) => l.account_id === acc2.accountId).status, 'released');

        const pulledAfterDisable = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc2.accountId, deviceId: acc2.deviceId });
        assert.equal(pulledAfterDisable.goodCookieCount, 10);
        assert.equal(pulledAfterDisable.goodStorageState.cookies[0].value.startsWith('DISABLED_FLUSH_'), true);

        // Disabled memberA can no longer access workspace APIs
        const memberAAfterDisable = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.ok(memberAAfterDisable.status === 401 || memberAAfterDisable.status === 403);

        // --- 6d. Member Delete while acc2 is running -> WS closes, browser stops gracefully, cookies pushed, leases released, grants revoked ---
        const grantCRes = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberC.id, accountIds: [acc2.accountId] }
        });
        assert.equal(grantCRes.status, 200);

        h.nextCookiesOnStop.set(acc2.accountId, () => makeGoogleStorageState(12, 'DELETED_FLUSH_', h.clock.nowMs));
        const launchByC = await h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/launch`, {
            cookie: memberC.cookie,
            body: {}
        });
        assert.equal(launchByC.status, 200);
        const wsCOpen = await h.openVncWs(launchByC.json.stream.sessionId, memberC.cookie);
        assert.equal(wsCOpen.ok, true);
        const wsCClosedPromise = wsCOpen.waitClosed();

        const deleteRes = await h.api('DELETE', `/api/admin/users/${memberC.id}`);
        assert.equal(deleteRes.status, 200, `Delete user failed: ${deleteRes.text}`);

        await wsCClosedPromise;
        assert.notEqual(wsCOpen.ws.readyState, WebSocket.OPEN);
        assert.equal(h.vaultStreamRunner.getSession(acc2.accountId), null);
        assert.equal(h.pgSim.getState().account_leases.find((l) => l.account_id === acc2.accountId).status, 'released');
        assert.equal(h.usedDisplays.size, 0);

        const pulledAfterDelete = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc2.accountId, deviceId: acc2.deviceId });
        assert.equal(pulledAfterDelete.goodCookieCount, 12);
        assert.equal(pulledAfterDelete.goodStorageState.cookies[0].value.startsWith('DELETED_FLUSH_'), true);

        // All of memberC's grants must be revoked on delete
        const grantsForC = await h.vaultStore.listAccountGrants({ userId: memberC.id, includeRevoked: false });
        assert.equal(grantsForC.grants.length, 0, 'Deleting member MUST revoke all active Vault account grants');
    } finally {
        await h.close();
    }
});

test('7. Subaccount local workspace Zstd-9 pull/heartbeat/push/release, 0-byte cache hit, lease conflict, and desktop RPC allowlists', async () => {
    const {
        SYNC_FRAME_CONTENT_TYPE,
        decodeSyncBinaryFrame,
        encodeSyncBinaryFrame
    } = await import('../fingerprint/shared/zstd-duplex-dict.mjs');

    // Static checks for Zstd streaming/Zstd-9 default & desktop RPC allowlists
    const profileSyncSrc = fs.readFileSync(new URL('../fingerprint/desktop/profile-sync.mjs', import.meta.url), 'utf8');
    assert.match(profileSyncSrc, /ZSTD_SYNC_COMPRESSION_LEVEL\s*=\s*(?:9|SYNC_DEFAULT_STREAM_LEVEL)\b/);
    const zstdDictSrc = fs.readFileSync(new URL('../fingerprint/shared/zstd-duplex-dict.mjs', import.meta.url), 'utf8');
    assert.match(zstdDictSrc, /level\s*=\s*9\b/);
    const desktopServerSrc = fs.readFileSync(new URL('../fingerprint/desktop/server.mjs', import.meta.url), 'utf8');
    for (const rpcName of [
        'cloud_local_pull',
        'cloud_vault_local_pull',
        'cloud_vault_local_launch',
        'cloud_vault_local_stop',
        'cloud_vault_local_sync_now',
        'cloud_vault_local_release_lease'
    ]) {
        assert.equal(
            desktopServerSrc.split(rpcName).length >= 4,
            true,
            `desktop/server.mjs must register "${rpcName}" in CLIENT_EDITION, ADMIN_GATE_LOCKED, and handleRpc`
        );
    }

    const h = await createWorkspaceTestHarness();
    try {
        const memberA = await h.createMember('local_op_a');
        const memberB = await h.createMember('local_op_b');
        const acc = await h.seedVaultAccount({
            email: 'local.zstd9@example.test',
            deviceId: 'acct-localzstd9',
            exitSn: 'SN_LOCAL9',
            exitIp: '198.51.100.99',
            exitCountry: 'VN',
            loginCookieCount: 8
        });

        // Ungranted pull rejected (403)
        const ungranted = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/pull`, {
            cookie: memberA.cookie,
            body: { acquireLease: false, machineId: 'mac-a' }
        });
        assert.equal(ungranted.status, 403);

        // Grant acc to memberA & memberB
        await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc.accountId], perms: [...VAULT_GRANT_PERMS] }
        });
        await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberB.id, accountIds: [acc.accountId], perms: [...VAULT_GRANT_PERMS] }
        });

        // 1) Zstd-9 CFXS binary pull without lease (⬇ 同步到本地) + 0-byte cache hit on repeat
        const rawPullRes = await fetch(`${h.base}/api/workspaces/accounts/${acc.accountId}/local/pull`, {
            method: 'POST',
            headers: {
                Cookie: memberA.cookie,
                Origin: h.base,
                'Content-Type': 'application/json',
                Accept: SYNC_FRAME_CONTENT_TYPE
            },
            body: JSON.stringify({ acquireLease: false, machineId: 'mac-a' })
        });
        assert.equal(rawPullRes.status, 200);
        assert.equal(rawPullRes.headers.get('content-type'), SYNC_FRAME_CONTENT_TYPE);
        const pullBuf = Buffer.from(await rawPullRes.arrayBuffer());
        const decodedPull = decodeSyncBinaryFrame(pullBuf);
        assert.equal(decodedPull.metaEncoding, 'zstd');
        assert.equal(decodedPull.meta.ok, true);
        assert.equal(decodedPull.meta.archiveUnchanged, false);
        assert.equal(decodedPull.meta.deviceId, 'acct-localzstd9');
        assert.equal(decodedPull.meta.lease, null);
        assert.ok(decodedPull.meta.contentSha256);

        // Repeat with clientContentSha256 -> 0-byte cache hit (archiveUnchanged: true)
        const cachedPull = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/pull`, {
            cookie: memberA.cookie,
            body: {
                acquireLease: false,
                machineId: 'mac-a',
                clientContentSha256: decodedPull.meta.contentSha256
            }
        });
        assert.equal(cachedPull.status, 200);
        assert.equal(cachedPull.json.archiveUnchanged, true);
        assert.equal(cachedPull.json.profileSpec, null);

        // 2) Pull WITH lease (⚡ 本地打开) locks account against memberB local & cloud launch
        const leasedPull = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/pull`, {
            cookie: memberA.cookie,
            body: { acquireLease: true, machineId: 'mac-a', hostname: 'MacBook-A', pid: 12345, ttlSec: 180 }
        });
        assert.equal(leasedPull.status, 200);
        assert.ok(leasedPull.json.lease?.leaseToken);

        const conflictLocalB = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/pull`, {
            cookie: memberB.cookie,
            body: { acquireLease: true, machineId: 'mac-b' }
        });
        assert.equal(conflictLocalB.status, 409);

        const conflictCloudB = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberB.cookie,
            body: {}
        });
        assert.equal(conflictCloudB.status, 409);

        // 3) Heartbeat succeeds
        const hbRes = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/heartbeat`, {
            cookie: memberA.cookie,
            body: {
                leaseToken: leasedPull.json.lease.leaseToken,
                fencingToken: leasedPull.json.lease.fencingToken,
                resourceLeases: leasedPull.json.resourceLeases,
                machineId: 'mac-a'
            }
        });
        assert.equal(hbRes.status, 200);
        assert.equal(hbRes.json.ok, true);

        // 4) Zstd-9 CFXS binary push updates storageState, preserves immutable ProfileSpecV2, and releases lease
        const updatedCookies = makeGoogleStorageState(11, 'LOCAL_ZSTD9_PUSH_', h.clock.nowMs);
        const pushFrame = encodeSyncBinaryFrame({
            meta: {
                deviceId: acc.deviceId,
                storageState: updatedCookies,
                leaseToken: leasedPull.json.lease.leaseToken,
                fencingToken: leasedPull.json.lease.fencingToken,
                resourceLeases: leasedPull.json.resourceLeases,
                machineId: 'mac-a',
                releaseLease: true
            },
            allowDict: false,
            feedToTrainer: false,
            level: 9
        });

        const rawPushRes = await fetch(`${h.base}/api/workspaces/accounts/${acc.accountId}/local/push`, {
            method: 'POST',
            headers: {
                Cookie: memberA.cookie,
                Origin: h.base,
                'Content-Type': SYNC_FRAME_CONTENT_TYPE,
                Accept: 'application/json'
            },
            body: pushFrame.frame
        });
        assert.equal(rawPushRes.status, 200);
        const pushJson = await rawPushRes.json();
        assert.equal(pushJson.ok, true);
        assert.equal(pushJson.released, true);
        assert.equal(pushJson.loginCookieCount, 11);

        // Verify stored snapshot updated, identity unchanged, and lease released so memberB can now acquire
        const afterPushBundle = await h.vaultStore.pullDeviceBundle({
            accountIdOrEmail: acc.accountId,
            deviceId: acc.deviceId
        });
        assert.equal(afterPushBundle.loginCookieCount, 11);
        assert.equal(afterPushBundle.storageState.cookies[0].value.startsWith('LOCAL_ZSTD9_PUSH_'), true);
        assert.equal(afterPushBundle.identitySha256, decodedPull.meta.identitySha256);

        const memberBAcquireAfter = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/pull`, {
            cookie: memberB.cookie,
            body: { acquireLease: true, machineId: 'mac-b' }
        });
        assert.equal(memberBAcquireAfter.status, 200);
        const releaseB = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/local/release`, {
            cookie: memberB.cookie,
            body: {
                leaseToken: memberBAcquireAfter.json.lease.leaseToken,
                fencingToken: memberBAcquireAfter.json.lease.fencingToken,
                resourceLeases: memberBAcquireAfter.json.resourceLeases,
                machineId: 'mac-b'
            }
        });
        assert.equal(releaseB.status, 200);
    } finally {
        await h.close();
    }
});

test('8. Subaccount local Vault single-window tab prefs, persistentContext launch options, non-intrusive checkpointing, and stale native-exit-unconfirmed lock healing', async () => {
    const { __serverTestHooks } = await import('../fingerprint/desktop/server.mjs');
    const { buildVaultEphemeralProfileLaunchConfig } = __serverTestHooks;
    const {
        acquireProfileLease,
        retainProfileLeaseForNativeExit
    } = await import('../fingerprint/src/camoufox/profile-storage.js');
    const { spawn } = await import('node:child_process');
    const { pathToFileURL } = await import('node:url');

    // 1) Verify buildVaultEphemeralProfileLaunchConfig forces single-window tab diversion prefs
    //    WITHOUT drifting ProfileSpecV2 identitySha256!
    const spec = makeSampleProfileSpecV2({
        deviceId: 'acct-singlewin-01',
        osName: 'windows',
        canvasSeed: 778899
    });
    const identityBefore = computeProfileIdentitySha256(spec);
    const tmpDir = makeTempDir('cfx-singlewin-');
    const profilesDir = path.join(tmpDir, 'profiles');
    const profileDir = path.join(profilesDir, 'acct-singlewin-01');
    const storageStatePath = path.join(profileDir, 'storage-state.json');

    const { launchOptions } = buildVaultEphemeralProfileLaunchConfig({
        deviceId: 'acct-singlewin-01',
        profileSpec: spec,
        profilesDir,
        profileDir,
        storageStatePath,
        display: null
    });

    assert.equal(computeProfileIdentitySha256(spec), identityBefore, 'ProfileSpecV2 identitySha256 must remain 100% immutable');
    assert.equal(launchOptions.firefox_user_prefs['browser.link.open_newwindow'], 3);
    assert.equal(launchOptions.firefox_user_prefs['browser.link.open_newwindow.restriction'], 0);
    assert.equal(launchOptions.firefox_user_prefs['browser.link.open_newwindow.override.external'], 3);

    // 2) Static guard on desktop/server.mjs:
    //    - pullAndPrepareLocalVaultWorkspace configures persistentContext: true, userDataDir, and recoverUnconfirmedExit: true
    //    - launchLocalVaultWorkspaceSession watchTimer NEVER calls profileMgr.saveStorageState() periodically (which popped blank windows)
    const desktopServerSrc = fs.readFileSync(new URL('../fingerprint/desktop/server.mjs', import.meta.url), 'utf8');
    assert.match(desktopServerSrc, /launchOptions\.persistentContext\s*=\s*true;/);
    assert.match(desktopServerSrc, /launchOptions\.userDataDir\s*=\s*paths\.browserDataDir;/);
    assert.match(desktopServerSrc, /launchOptions\.recoverUnconfirmedExit\s*=\s*true;/);

    const watchTimerBlockMatch = desktopServerSrc.match(/entry\.watchTimer\s*=\s*setInterval\(\(\)\s*=>\s*\{[\s\S]*?\},\s*2500\);/);
    assert.ok(watchTimerBlockMatch, 'Expected watchTimer block in launchLocalVaultWorkspaceSession');
    assert.equal(
        watchTimerBlockMatch[0].includes('saveStorageState'),
        false,
        'Periodic watchTimer MUST NOT call saveStorageState() (Playwright Firefox storageState() opens blank OS windows for historical origins)'
    );
    assert.equal(
        watchTimerBlockMatch[0].includes('checkpointLocalVaultState()'),
        true,
        'Periodic watchTimer must use non-intrusive checkpointLocalVaultState()'
    );

    // 3) Verify stale dead-PID ~native-exit-unconfirmed lock blocks default acquireProfileLease,
    //    and startProfile with recoverUnconfirmedExit: true heals dead-PID ~native-exit-unconfirmed cleanly
    fs.mkdirSync(profileDir, { recursive: true });
    const storageModHref = pathToFileURL(path.resolve('fingerprint/src/camoufox/profile-storage.js')).href;
    await new Promise((resolve, reject) => {
        const child = spawn(
            process.execPath,
            [
                '--input-type=module',
                '-e',
                `import { locateProfile, acquireProfileLease, retainProfileLeaseForNativeExit } from ${JSON.stringify(storageModHref)};
                 const loc = locateProfile('acct-singlewin-01', ${JSON.stringify(profilesDir)}, true);
                 const lease = acquireProfileLease(loc);
                 retainProfileLeaseForNativeExit(lease);
                 process.exit(0);`
            ],
            { stdio: 'inherit' }
        );
        child.once('error', reject);
        child.once('exit', (code) => (code === 0 ? resolve() : reject(new Error(`child exited ${code}`))));
    });

    const unconfirmedMarker = path.join(profilesDir, '.camoufox-leases~', 'acct-singlewin-01', '~native-exit-unconfirmed');
    assert.equal(fs.existsSync(unconfirmedMarker), true);
    const { locateProfile } = await import('../fingerprint/src/camoufox/profile-storage.js');
    const loc = locateProfile('acct-singlewin-01', profilesDir, true);
    assert.throws(
        () => acquireProfileLease(loc),
        (err) => err?.code === 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED',
        'Default strict acquireProfileLease must still reject ~native-exit-unconfirmed'
    );

    const clientSrc = fs.readFileSync(new URL('../fingerprint/src/camoufox/client.js', import.meta.url), 'utf8');
    assert.match(clientSrc, /options\.recoverUnconfirmedExit\s*===\s*true/);
    assert.match(clientSrc, /captureNonIntrusiveStorageState/);
});

test('9. Device-less third-party ingested accounts auto-provision deterministic Windows ProfileSpec and enable local launch', async (t) => {
    const tmpDir = makeTempDir('vault-deviceless-heal-');
    const kekRing = generateKekRing(1);
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmpDir, 'blobs') });
    const fakeDb = createWorkspacePgSimulator();
    const vaultStore = createAccountVaultStore({ db: fakeDb, kekRing, blobStore });
    await vaultStore.runMigrations();

    // Simulate legacy device-less ingested account (like haynammelo839@gmail.com) already granted with VN proxyOverride
    const ingested = await vaultStore.ingestAccount({
        email: 'haynammelo839@gmail.com',
        acctId: 'acct-119fa35610e0',
        accountPatch: { stage: 'created', exitSn: 'socks-14.191.166.166' },
        actor: 'thirdparty-import',
        ip: '127.0.0.1'
    });
    assert.ok(ingested.accountId);

    const acctBefore = fakeDb.getState().accounts.find((a) => a.id === ingested.accountId);
    assert.equal(acctBefore.primary_device_id, null);
    assert.equal(fakeDb.getState().devices.length, 0);

    const grantRes = await vaultStore.grantAccounts({
        userId: 'member-vn-01',
        usernameSnapshot: 'member_vn',
        accountIds: [ingested.accountId],
        perms: ['view', 'launch_cloud', 'reveal_credentials'],
        actor: 'thirdparty-import',
        ip: '127.0.0.1'
    });
    assert.equal(grantRes.grants.length, 1);
    assert.equal(grantRes.grants[0].primaryDeviceId, 'acct-119fa35610e0');
    assert.equal(fakeDb.getState().devices.length, 1);

    // Clear primary_device_id + devices to also test pre-fix existing DB rows self-healing on listWorkspaceAccountsForUser
    fakeDb.getState().accounts.find((a) => a.id === ingested.accountId).primary_device_id = null;
    fakeDb.getState().devices.length = 0;
    await vaultStore.setGrantProxyOverride({
        userId: 'member-vn-01',
        accountId: ingested.accountId,
        grantId: grantRes.grants[0].id,
        proxyConfig: {
            type: 'socks5',
            host: 'gw.dataimpulse.com',
            port: 12474,
            username: 'f6c3498707b2a373b6ba__cr.VN;sessttl.30',
            password: 'secret'
        },
        allowPrivateHosts: true,
        actor: 'thirdparty-import',
        ip: '127.0.0.1',
        isAdmin: false
    });

    const wsList = await vaultStore.listWorkspaceAccountsForUser({ userId: 'member-vn-01' });
    assert.equal(wsList.items.length, 1);
    const ws = wsList.items[0];
    assert.equal(ws.status, 'idle', 'Device-less granted account must self-heal to idle instead of device_missing');
    assert.equal(ws.deviceId, 'acct-119fa35610e0');
    assert.equal(ws.os, 'windows');
    assert.ok(ws.deviceModel && ws.deviceModel.length > 3);
    assert.equal(ws.resolvedTimezone, 'Asia/Ho_Chi_Minh', 'Must infer VN timezone from __cr.VN proxy username');

    // Verify pulled bundle passes strict cross-host ProfileSpecV2 parity validation
    const { validateSpecBeforeLaunch } = await import('../farm/core/profile-spec-v2.mjs');
    const bundle = await vaultStore.pullDeviceBundle({
        accountIdOrEmail: ingested.accountId,
        deviceId: ws.deviceId,
        includeGoodState: true,
        machineId: 'local-mac',
        actor: 'member_vn',
        ip: '127.0.0.1'
    });
    const parity = validateSpecBeforeLaunch({
        profileSpec: bundle.profileSpec,
        expectedIdentitySha256: bundle.identitySha256,
        enforceCrossHostParity: true,
        throwOnError: false
    });
    assert.equal(parity.ok, true, `Auto-provisioned ProfileSpec must pass cross-host parity: ${JSON.stringify(parity.errors)}`);

    // Verify cloud UI HTML CSS & layout guards against vertical pill wrapping and dead device_missing button
    const cloudHtml = fs.readFileSync(new URL('../ops/cloud-server/public/index.html', import.meta.url), 'utf8');
    assert.match(cloudHtml, /\.pill\s*\{[^}]*white-space:\s*nowrap/);
    assert.match(cloudHtml, /\.vault-ws-table\s*\{[^}]*min-width:\s*1120px/);
    assert.equal(cloudHtml.includes('<button type="button" class="sm" disabled>未绑定设备</button>'), false);

    t.after(() => {
        try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
    });
});
