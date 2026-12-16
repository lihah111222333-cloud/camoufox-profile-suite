// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic Seeded Chaos & Adversarial Fault-Injection Test Suite
// for Subaccount Account Vault Workspaces & Unified Account Vault Parity.
//
// Exercises REAL createCloudGateway + real HTTP & /ws/vault-vnc/:sessionId WebSocket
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
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';
import WebSocket from 'ws';

import * as cloudContract from '../ops/cloud-server/account-vault-contract.mjs';
import * as desktopContract from '../fingerprint/desktop/account-vault-contract.mjs';
import {
    VAULT_ERROR_CODES,
    VAULT_GRANT_PERMS,
    computeProfileIdentitySha256
} from '../ops/cloud-server/account-vault-contract.mjs';
import { generateKekRing } from '../ops/cloud-server/account-vault-crypto.mjs';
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
import { RSYNC_EXCLUDES } from '../ops/scripts/remote-ops.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const CHAOS_SEED = Number.isFinite(Number(process.env.CHAOS_SEED))
    ? (Number(process.env.CHAOS_SEED) >>> 0)
    : 0x20261216;

function createSeededRng(seed = CHAOS_SEED) {
    let state = (seed >>> 0) || 1;
    return {
        next() {
            state = (state + 0x6D2B79F5) >>> 0;
            let t = Math.imul(state ^ (state >>> 15), 1 | state);
            t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
            return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
        },
        int(min, max) {
            return Math.floor(this.next() * (max - min + 1)) + min;
        },
        pick(arr) {
            return arr[this.int(0, arr.length - 1)];
        },
        shuffle(arr) {
            const copy = [...arr];
            for (let i = copy.length - 1; i > 0; i -= 1) {
                const j = this.int(0, i);
                [copy[i], copy[j]] = [copy[j], copy[i]];
            }
            return copy;
        }
    };
}

const trackedTempDirs = new Set();

function makeTempDir(prefix = 'cfx-ws-chaos-') {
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

function makeGoogleStorageState(count = 10, prefix = 'SYNTH_CHAOS_', nowMs = Date.now()) {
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

function makeNonLoginStorageState(nowMs = Date.now()) {
    const exp = Math.floor(nowMs / 1000) + 86400 * 7;
    return {
        cookies: [
            { name: 'pref', value: 'dark', domain: '.example.org', path: '/', secure: true, httpOnly: false, expires: exp },
            { name: 'consent', value: '1', domain: '.example.org', path: '/', secure: true, httpOnly: false, expires: exp }
        ],
        origins: []
    };
}

function makeSampleProfileSpecV2({
    deviceId,
    osName = 'windows',
    screen = { width: 1366, height: 768, devicePixelRatio: 1 },
    windowDim = [1366, 768],
    proxy = { server: 'socks5://198.51.100.10:1080', username: 'scanner+SN_CHAOS', password: 'SUPER_SECRET_PROXY_PASS_99' },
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
        // Yield microtask to maximize async interleaving under concurrency storms
        await Promise.resolve();

        if (norm === 'SELECT NOW() AS db_now') {
            return { rows: [{ db_now: nowFn() }] };
        }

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
                    return { rows: [] };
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
        if (norm.startsWith('SELECT * FROM vault.devices WHERE account_id = $1::uuid ORDER BY updated_at DESC LIMIT 1')) {
            const rows = state.devices
                .filter((d) => d.account_id === params[0])
                .sort((a, b) => String(b.updated_at).localeCompare(String(a.updated_at)));
            return { rows: rows[0] ? [cloneValue(rows[0])] : [] };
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
                        const d = a.primary_device_id
                            ? state.devices.find(
                                (dev) => dev.device_id === a.primary_device_id && (!dev.account_id || dev.account_id === a.id)
                            ) || null
                            : null;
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

        throw new Error(`Unhandled SQL in ChaosPgSimulator: ${norm}`);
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
// Chaos Test Harness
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

function listWorkdirs(workRoot) {
    if (!fs.existsSync(workRoot)) return [];
    return fs.readdirSync(workRoot).filter((name) => !name.startsWith('.'));
}

function assertZeroLeaks(h, label = 'cleanup') {
    const state = h.pgSim.getState();
    const activeAcctLeases = state.account_leases.filter(
        (l) => l.status === 'active' && Date.parse(l.expires_at) > h.clock.nowMs
    );
    const activeResLeases = state.resource_leases.filter(
        (r) => Date.parse(r.expires_at) > h.clock.nowMs
    );
    assert.equal(activeAcctLeases.length, 0, `[${label}] Leaked active PG account leases: ${JSON.stringify(activeAcctLeases)}`);
    assert.equal(activeResLeases.length, 0, `[${label}] Leaked active PG resource leases: ${JSON.stringify(activeResLeases)}`);
    assert.equal(h.usedDisplays.size, 0, `[${label}] Leaked display slots: ${[...h.usedDisplays].join(',')}`);
    assert.equal(h.vaultStreamRunner.listSessions().length, 0, `[${label}] Leaked active runner sessions`);
    assert.deepEqual(listWorkdirs(h.sessionWorkRoot), [], `[${label}] Leaked temp workdirs in ${h.sessionWorkRoot}`);
}

async function createChaosWorkspaceHarness({
    disableDirectEgress = false,
    trustProxy = false,
    beforeBrowserLaunch = null,
    useBackendRpc = false,
    backendRpcImpl = null
} = {}) {
    const tmpDir = makeTempDir('cfx-ws-chaos-');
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
    // accountId or email -> (ctx) => storageStateObj | string (raw disk text if string!)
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
        if (typeof beforeBrowserLaunch === 'function') {
            await beforeBrowserLaunch(ctx);
        }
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
                if (typeof nextState === 'string') {
                    // Allows injecting raw corrupt JSON onto disk
                    fs.writeFileSync(ctx.storageStatePath, nextState, { mode: 0o600 });
                } else if (nextState !== undefined && nextState !== null) {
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

    // Spy on pushDeviceBundle & releaseLease to verify exact ordering
    const origPushDeviceBundle = vaultStore.pushDeviceBundle.bind(vaultStore);
    const pushCalls = [];
    vaultStore.pushDeviceBundle = async (args) => {
        timeline.push(`vault:pushDeviceBundle:${args.deviceId}`);
        pushCalls.push(args);
        return origPushDeviceBundle(args);
    };

    const origReleaseLease = vaultStore.releaseLease.bind(vaultStore);
    vaultStore.releaseLease = async (args) => {
        timeline.push(`vault:releaseLease:${args.accountId || args.accountIdOrEmail}`);
        return origReleaseLease(args);
    };

    const origReleaseResourceLeases = vaultStore.releaseResourceLeases.bind(vaultStore);
    vaultStore.releaseResourceLeases = async (args) => {
        timeline.push(`vault:releaseResourceLeases:${(args.leases || []).map((l) => l.resourceKey).join(',')}`);
        return origReleaseResourceLeases(args);
    };

    const runnerOpts = {
        vaultStore,
        usedDisplays,
        useUnixSocket: true,
        displayStart: 40,
        displayEnd: 120,
        sessionWorkRoot,
        idleTimeoutMs: 10 * 60 * 1000,
        neverConnectedTimeoutMs: 10 * 60 * 1000,
        heartbeatIntervalMs: 0,
        reaperIntervalMs: 0,
        leaseTtlSec: 180,
        openboxSettleMs: 5,
        waitTimeoutMs: 4000,
        terminateTimeoutMs: 500,
        installedCamoufoxVersion: '146.0.1-beta.24',
        enforceCrossHostParity: true,
        spawnImpl,
        pathExistsImpl: () => false,
        nowImpl: () => clock.nowMs,
        disableDirectEgress
    };
    if (useBackendRpc) {
        runnerOpts.backendRpc = backendRpcImpl;
    } else {
        runnerOpts.launchBrowserImpl = launchBrowserImpl;
    }

    const vaultStreamRunner = createVaultStreamRunner(runnerOpts);

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        trustProxy,
        disableDirectEgress: false,
        streamManager: createNoopLineAStreamManager(),
        accountVaultStore: vaultStore,
        vaultStreamRunner,
        backendRpc: backendRpcImpl || (async () => ({ ok: true }))
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const wsBase = `ws://127.0.0.1:${port}`;

    const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));

    async function login(creds, { clientIp = null } = {}) {
        const headers = { 'Content-Type': 'application/json', Origin: base };
        if (clientIp) headers['X-Forwarded-For'] = clientIp;
        const res = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers,
            body: JSON.stringify(creds)
        });
        assert.equal(res.status, 200, `Login failed for ${creds.username}: status=${res.status}`);
        const cookie = res.headers.get('set-cookie').split(';')[0];
        const body = await res.json();
        return { cookie, user: body.user };
    }

    const adminIp = trustProxy ? '198.51.100.1' : null;
    const adminAuth = await login(ownerCreds, { clientIp: adminIp });

    async function api(method, urlPath, { cookie = adminAuth.cookie, bearer = null, body = undefined, clientIp = null } = {}) {
        const headers = { Origin: base };
        if (cookie) headers.Cookie = cookie;
        if (bearer) headers.Authorization = `Bearer ${bearer}`;
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        if (clientIp) headers['X-Forwarded-For'] = clientIp;
        else if (trustProxy && cookie === adminAuth.cookie) headers['X-Forwarded-For'] = adminIp;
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

    async function createMember(displayName, { clientIp = null } = {}) {
        const res = await api('POST', '/api/admin/users', {
            body: { display_name: displayName, role: 'member', project_grants: [] }
        });
        assert.equal(res.status, 201, `createMember failed: ${res.text}`);
        const auth = await login(res.json.credentials, { clientIp });
        return {
            id: res.json.user.id,
            username: res.json.credentials.username,
            credentials: res.json.credentials,
            cookie: auth.cookie,
            user: auth.user,
            clientIp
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
        password = `SynthPass!${deviceId}`,
        totpSecret = 'JBSWY3DPEHPK3PXP',
        refreshToken = `1//0gSynthRt_${deviceId}`,
        recoveryPhone = '+14155550199',
        stage = 'ready',
        gmailOk = true,
        eligibility = 'ready',
        modelsCount = 14,
        exitSn = 'SN_CHAOS_1',
        exitIp = '198.51.100.51',
        exitCountry = 'US',
        exitCity = 'New York',
        exitOrg = 'Verizon Fios',
        osName = 'windows',
        screen = { width: 1366, height: 768, devicePixelRatio: 1 },
        windowDim = [1366, 768],
        proxyPassword = `PROXY_SECRET_${deviceId}`,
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
                via: 'chaos-seed'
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
            machineId: 'chaos-seed-machine',
            actor: 'chaos-seed'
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
            machineId: 'chaos-seed-machine',
            actor: 'chaos-seed'
        });

        return {
            accountId: ing.accountId,
            email,
            deviceId,
            profileSpec,
            secrets: { password, totpSecret, refreshToken, recoveryPhone, proxyPassword }
        };
    }

    function openVncWs(sessionId, cookie, { clientIp = null } = {}) {
        return new Promise((resolve, reject) => {
            const headers = { Cookie: cookie, Origin: base };
            if (clientIp) headers['X-Forwarded-For'] = clientIp;
            const ws = new WebSocket(`${wsBase}/ws/vault-vnc/${encodeURIComponent(sessionId)}`, { headers });
            const messageQueue = [];
            const waiters = [];
            ws.on('message', (data) => {
                const str = data.toString('utf8');
                if (waiters.length > 0) {
                    waiters.shift()(str);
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
            let closeInfo = null;
            const closeWaiters = [];
            ws.once('close', (code, reasonBuf) => {
                closeInfo = { code, reason: reasonBuf ? reasonBuf.toString('utf8') : '' };
                while (closeWaiters.length > 0) {
                    closeWaiters.shift()(closeInfo);
                }
            });
            const waitClosed = (timeoutMs = 5000) => new Promise((resClose, rejClose) => {
                if (closeInfo) {
                    resClose(closeInfo);
                    return;
                }
                const timer = setTimeout(() => {
                    rejClose(new Error(`Timed out waiting for WS close on ${sessionId}`));
                }, timeoutMs);
                timer.unref?.();
                closeWaiters.push((info) => {
                    clearTimeout(timer);
                    resClose(info);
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
    const ALLOWED_BOOL_FLAG_KEYS = new Set(['hasPassword', 'hasTotp', 'hasRefreshToken', 'hasRecoveryPhone']);
    const FORBIDDEN_KEY_RE = /(password|totp|otpauth|refresh_token|refreshtoken|recovery_phone|recoveryphone|profile_spec|profilespec|proxy_pass|proxypass|wrapped_dek|ciphertext|auth_tag)/i;

    function walk(node, keyPath) {
        if (node === null || node === undefined) return;
        if (Array.isArray(node)) {
            node.forEach((item, i) => walk(item, `${keyPath}[${i}]`));
            return;
        }
        if (typeof node === 'object') {
            for (const [k, v] of Object.entries(node)) {
                if (ALLOWED_BOOL_FLAG_KEYS.has(k)) {
                    assert.equal(typeof v, 'boolean', `Flag "${k}" at ${keyPath}.${k} must be boolean`);
                    continue;
                }
                assert.equal(FORBIDDEN_KEY_RE.test(k), false, `Secret key "${k}" leaked at ${keyPath}.${k}`);
                assert.notEqual(k, 'proxy', `Raw proxy object leaked at ${keyPath}.proxy`);
                walk(v, `${keyPath}.${k}`);
            }
        }
    }
    walk(payload, '$');

    const serialized = JSON.stringify(payload);
    for (const secret of forbiddenValues) {
        if (!secret) continue;
        assert.equal(serialized.includes(secret), false, 'Secret value leaked in workspace API response');
    }
}

// ===========================================================================
// Test 1: Concurrency Storm & Strict Single-Active Invariant (24 Contenders)
// ===========================================================================
test('Chaos 1: 24-way concurrency storm across member-A, member-B, admin, and Mac App machine tokens enforces strict single-active invariant and zero leaks', async () => {
    const rng = createSeededRng(CHAOS_SEED ^ 0x1111);
    const h = await createChaosWorkspaceHarness();
    try {
        const acc = await h.seedVaultAccount({
            email: 'storm.single@example.test',
            deviceId: 'acct-storm00001',
            exitSn: 'SN_STORM_1',
            exitIp: '198.51.100.111'
        });

        // Build 24 distinct competing principals:
        // member-A, member-B, 17 more members, admin, and 4 Mac App machine tokens
        const members = [];
        const memberA = await h.createMember('Member A Storm');
        const memberB = await h.createMember('Member B Storm');
        members.push(memberA, memberB);
        for (let i = 3; i <= 19; i += 1) {
            members.push(await h.createMember(`Member ${i} Storm`));
        }
        for (const m of members) {
            const gRes = await h.api('POST', '/api/admin/account-grants', {
                body: { userId: m.id, accountIds: [acc.accountId], perms: [...VAULT_GRANT_PERMS] }
            });
            assert.equal(gRes.status, 200);
        }

        const macTokens = [];
        for (let i = 1; i <= 4; i += 1) {
            macTokens.push({
                machineId: `mac-storm-${i}`,
                token: await h.createMachineToken(`mac-storm-${i}`)
            });
        }

        // Wave A: 24 distinct principals shuffled deterministically fire in parallel
        const contendersWaveA = rng.shuffle([
            ...members.map((m) => ({
                kind: 'cloud',
                label: m.username,
                cookie: m.cookie,
                run: () => h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
                    cookie: m.cookie,
                    body: {}
                })
            })),
            {
                kind: 'cloud',
                label: 'admin',
                cookie: h.adminAuth.cookie,
                run: () => h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
                    cookie: h.adminAuth.cookie,
                    body: {}
                })
            },
            ...macTokens.map((mt) => ({
                kind: 'mac',
                label: mt.machineId,
                token: mt.token,
                run: () => h.api('POST', '/api/v1/leases/acquire', {
                    cookie: null,
                    bearer: mt.token,
                    body: {
                        accountId: acc.accountId,
                        deviceId: acc.deviceId,
                        ttlSec: 120,
                        hostname: mt.machineId,
                        pid: 4000
                    }
                })
            }))
        ]);
        assert.equal(contendersWaveA.length, 24);

        const resultsA = await Promise.all(
            contendersWaveA.map(async (c) => ({ contender: c, res: await c.run() }))
        );

        const winnersA = resultsA.filter((r) => r.res.status === 200);
        const losersA = resultsA.filter((r) => r.res.status !== 200);

        assert.equal(
            winnersA.length,
            1,
            `Strictly 1 of 24 contenders must win, got ${winnersA.length}: ${JSON.stringify(resultsA.map((r) => [r.contender.label, r.res.status, r.res.json?.code]))}`
        );
        assert.equal(losersA.length, 23);
        for (const loser of losersA) {
            assert.equal(loser.res.status, 409, `Loser ${loser.contender.label} must get 409, got ${loser.res.status}: ${loser.res.text}`);
            assert.equal(
                loser.res.json?.code,
                VAULT_ERROR_CODES.LEASE_CONFLICT,
                `Loser ${loser.contender.label} must get vault_lease_conflict, got ${loser.res.json?.code}`
            );
        }

        // Release / stop the single winner and verify ZERO leaked leases, displays, or temp workdirs
        const winA = winnersA[0];
        if (winA.contender.kind === 'mac') {
            const rel = await h.api('POST', `/api/v1/leases/${acc.accountId}/release`, {
                cookie: null,
                bearer: winA.contender.token,
                body: {
                    leaseToken: winA.res.json.leaseToken,
                    fencingToken: winA.res.json.fencingToken
                }
            });
            assert.equal(rel.status, 200);
        } else {
            assert.equal(h.usedDisplays.size, 1);
            assert.equal(h.vaultStreamRunner.listSessions().length, 1);
            const stp = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/stop`, {
                cookie: winA.contender.cookie,
                body: {}
            });
            assert.equal(stp.status, 200);
        }
        assertZeroLeaks(h, 'Chaos 1 Wave A');

        // Wave B: 24 pure cloud contenders (member-A + member-B + 17 members + admin + 4 extra members)
        // Guarantees cloud runner winner + checks Xvnc/display/workdir/resource-lease cleanup
        const extraMembers = [];
        for (let i = 20; i <= 23; i += 1) {
            const m = await h.createMember(`Member ${i} Storm`);
            await h.api('POST', '/api/admin/account-grants', {
                body: { userId: m.id, accountIds: [acc.accountId], perms: [...VAULT_GRANT_PERMS] }
            });
            extraMembers.push(m);
        }
        const cloudContenders = rng.shuffle([
            ...members,
            ...extraMembers,
            { username: 'admin', cookie: h.adminAuth.cookie }
        ]);
        assert.equal(cloudContenders.length, 24);

        const launchesBefore = h.browserLaunches.length;
        const resultsB = await Promise.all(
            cloudContenders.map(async (u) => ({
                u,
                res: await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
                    cookie: u.cookie,
                    body: {}
                })
            }))
        );
        const winnersB = resultsB.filter((r) => r.res.status === 200);
        const losersB = resultsB.filter((r) => r.res.status !== 200);
        assert.equal(winnersB.length, 1, 'Strictly 1 cloud contender must win Wave B');
        assert.equal(losersB.length, 23);
        for (const l of losersB) {
            assert.equal(l.res.status, 409);
            assert.equal(l.res.json?.code, VAULT_ERROR_CODES.LEASE_CONFLICT);
        }
        assert.equal(h.browserLaunches.length, launchesBefore + 1, 'Strictly 1 browser launched across 24 parallel cloud requests');
        assert.equal(h.usedDisplays.size, 1);
        assert.equal(listWorkdirs(h.sessionWorkRoot).length, 1);

        // Stop winner -> verify 0 leaks
        const stopB = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/stop`, {
            cookie: winnersB[0].u.cookie,
            body: {}
        });
        assert.equal(stopB.status, 200);
        assertZeroLeaks(h, 'Chaos 1 Wave B');
    } finally {
        await h.close();
    }
});

// ===========================================================================
// Test 2: Dual-Account Concurrency + Shared Exit-IP / Tunnel Collision
// ===========================================================================
test('Chaos 2: Dual-account concurrent execution on distinct exits + shared exit-ip/tunnel fail-closed 409 rollback with zero leaks', async () => {
    const h = await createChaosWorkspaceHarness();
    try {
        const memberA = await h.createMember('Member A Dual Chaos');

        const acc1 = await h.seedVaultAccount({
            email: 'dual.chaos1@example.test',
            deviceId: 'acct-dc000001',
            exitSn: 'SN_DUAL_ALPHA',
            exitIp: '198.51.100.121',
            screen: { width: 1366, height: 768, devicePixelRatio: 1 },
            windowDim: [1366, 768],
            canvasSeed: 10001
        });
        const acc2 = await h.seedVaultAccount({
            email: 'dual.chaos2@example.test',
            deviceId: 'acct-dc000002',
            exitSn: 'SN_DUAL_BETA',
            exitIp: '198.51.100.122',
            screen: { width: 1600, height: 900, devicePixelRatio: 1 },
            windowDim: [1600, 900],
            canvasSeed: 20002
        });
        // acc3 shares BOTH tunnel and exit-ip with acc1
        const acc3 = await h.seedVaultAccount({
            email: 'dual.chaos3.sameboth@example.test',
            deviceId: 'acct-dc000003',
            exitSn: 'SN_DUAL_ALPHA',
            exitIp: '198.51.100.121',
            screen: { width: 1440, height: 900, devicePixelRatio: 1 },
            windowDim: [1440, 900],
            canvasSeed: 30003
        });
        // acc4 has a DIFFERENT tunnel SN but shares exit-ip with acc2 (AGENTS.md §10!)
        const acc4 = await h.seedVaultAccount({
            email: 'dual.chaos4.sameip@example.test',
            deviceId: 'acct-dc000004',
            exitSn: 'SN_DUAL_DELTA',
            exitIp: '198.51.100.122',
            screen: { width: 1280, height: 800, devicePixelRatio: 1 },
            windowDim: [1280, 800],
            canvasSeed: 40004
        });

        const grantRes = await h.api('POST', '/api/admin/account-grants', {
            body: {
                userId: memberA.id,
                accountIds: [acc1.accountId, acc2.accountId, acc3.accountId, acc4.accountId]
            }
        });
        assert.equal(grantRes.status, 200);

        // (a) Launch acc1 and acc2 simultaneously -> both succeed with independent displays & locked viewports
        const [r1, r2] = await Promise.all([
            h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, { cookie: memberA.cookie, body: {} }),
            h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/launch`, { cookie: memberA.cookie, body: {} })
        ]);
        assert.equal(r1.status, 200, `acc1 launch failed: ${r1.text}`);
        assert.equal(r2.status, 200, `acc2 launch failed: ${r2.text}`);
        assert.notEqual(r1.json.stream.display, r2.json.stream.display);
        assert.equal(r1.json.stream.width, 1366);
        assert.equal(r1.json.stream.height, 768);
        assert.equal(r2.json.stream.width, 1600);
        assert.equal(r2.json.stream.height, 900);
        assert.equal(h.usedDisplays.size, 2);
        assert.equal(listWorkdirs(h.sessionWorkRoot).length, 2);

        // Connect VNC WS to both and verify simultaneous traffic
        const ws1 = await h.openVncWs(r1.json.stream.sessionId, memberA.cookie);
        const ws2 = await h.openVncWs(r2.json.stream.sessionId, memberA.cookie);
        assert.equal(ws1.ok, true);
        assert.equal(ws2.ok, true);
        assert.equal(await ws1.nextMessage(), 'RFB 003.008\n');
        assert.equal(await ws2.nextMessage(), 'RFB 003.008\n');

        // (b) Launch acc3 (same tunnel + ip as acc1) & acc4 (different tunnel, same ip as acc2) in parallel -> both fail 409!
        const [r3, r4] = await Promise.all([
            h.api('POST', `/api/workspaces/accounts/${acc3.accountId}/launch`, { cookie: memberA.cookie, body: {} }),
            h.api('POST', `/api/workspaces/accounts/${acc4.accountId}/launch`, { cookie: memberA.cookie, body: {} })
        ]);
        assert.equal(r3.status, 409, `acc3 must fail 409 on shared exit, got ${r3.status}: ${r3.text}`);
        assert.equal(r3.json?.code, VAULT_ERROR_CODES.RESOURCE_LEASE_CONFLICT);
        assert.equal(r4.status, 409, `acc4 must fail 409 on shared exit-ip, got ${r4.status}: ${r4.text}`);
        assert.equal(r4.json?.code, VAULT_ERROR_CODES.RESOURCE_LEASE_CONFLICT);

        // Verify clean rollback of acc3 & acc4 account leases, resource leases, displays, and workdirs
        const state = h.pgSim.getState();
        for (const failedAcc of [acc3, acc4]) {
            const l = state.account_leases.find((x) => x.account_id === failedAcc.accountId);
            assert.ok(l && l.status === 'released', `Rolled-back account lease for ${failedAcc.email} must be released`);
            assert.equal(h.vaultStreamRunner.getSession(failedAcc.accountId), null);
        }
        // acc4's non-conflicting tunnel:SN_DUAL_DELTA must NOT remain locked (all-or-nothing PG tx rollback!)
        const activeResKeys = state.resource_leases
            .filter((r) => Date.parse(r.expires_at) > h.clock.nowMs)
            .map((r) => r.resource_key)
            .sort();
        assert.deepEqual(activeResKeys, [
            'exit-ip:198.51.100.121',
            'exit-ip:198.51.100.122',
            'tunnel:SN_DUAL_ALPHA',
            'tunnel:SN_DUAL_BETA'
        ]);
        assert.equal(h.usedDisplays.size, 2, 'Zero display slots leaked on resource lease collision');
        assert.equal(listWorkdirs(h.sessionWorkRoot).length, 2, 'Zero workdirs leaked on resource lease collision');

        // Existing acc1 & acc2 streams remain live and echo normally
        ws1.ws.send(Buffer.from('STILL_ALIVE_1'));
        ws2.ws.send(Buffer.from('STILL_ALIVE_2'));
        assert.equal(await ws1.nextMessage(), 'STILL_ALIVE_1');
        assert.equal(await ws2.nextMessage(), 'STILL_ALIVE_2');

        // Stop acc1 -> acc3 can now acquire the freed exit and launch cleanly!
        ws1.ws.close();
        const stop1 = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/stop`, { cookie: memberA.cookie, body: {} });
        assert.equal(stop1.status, 200);

        const r3Retry = await h.api('POST', `/api/workspaces/accounts/${acc3.accountId}/launch`, { cookie: memberA.cookie, body: {} });
        assert.equal(r3Retry.status, 200, `acc3 must succeed after acc1 stops: ${r3Retry.text}`);
        assert.equal(r3Retry.json.stream.width, 1440);
        assert.equal(r3Retry.json.stream.height, 900);

        // Stop all and verify zero leaks
        ws2.ws.close();
        await h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/stop`, { cookie: memberA.cookie, body: {} });
        await h.api('POST', `/api/workspaces/accounts/${acc3.accountId}/stop`, { cookie: memberA.cookie, body: {} });
        assertZeroLeaks(h, 'Chaos 2 end');
    } finally {
        await h.close();
    }
});

// ===========================================================================
// Test 3: Mid-Flight TOCTOU Revocation, Disable, Ban, Delete & Kick Storms
// ===========================================================================
test('Chaos 3a: Mid-flight TOCTOU grant revocation (both runner cancel and post-launch gateway re-check) aborts cleanly with zero leaks', async () => {
    let launchGate = null;
    let onEnteredLaunch = null;

    const h = await createChaosWorkspaceHarness({
        beforeBrowserLaunch: async (ctx) => {
            if (typeof onEnteredLaunch === 'function') {
                onEnteredLaunch(ctx);
            }
            if (launchGate) {
                await launchGate;
            }
        }
    });

    try {
        const memberA = await h.createMember('Member A TOCTOU');
        const acc = await h.seedVaultAccount({
            email: 'toctou.midflight@example.test',
            deviceId: 'acct-toctou001',
            exitSn: 'SN_TOCTOU_1',
            exitIp: '198.51.100.131'
        });

        // Sub-case 1: Admin calls DELETE /api/admin/account-grants/:id WHILE browser launch is paused mid-flight
        const g1 = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc.accountId] }
        });
        assert.equal(g1.status, 200);
        const grantId1 = g1.json.grants[0].id;

        let releaseGate1;
        launchGate = new Promise((r) => { releaseGate1 = r; });
        let enteredLaunch1;
        const enteredPromise1 = new Promise((r) => { enteredLaunch1 = r; });
        onEnteredLaunch = () => enteredLaunch1();

        const launchPromise1 = h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        await enteredPromise1;

        // Fire revoke while launch is blocked inside launchBrowserImpl
        const revokePromise1 = h.api('DELETE', `/api/admin/account-grants/${grantId1}`);
        // Give revoke a tick to cancel pendingStart, then release browser launch gate
        await new Promise((r) => setTimeout(r, 25));
        releaseGate1();

        const [launchRes1, revokeRes1] = await Promise.all([launchPromise1, revokePromise1]);
        assert.equal(revokeRes1.status, 200);
        assert.ok(
            launchRes1.status === 403 || launchRes1.status === 409,
            `Mid-flight revoked launch must fail closed (403/409), got ${launchRes1.status}: ${launchRes1.text}`
        );
        // Browser handle created right before assertNotCancelled must have been stopped gracefully (NEVER SIGKILL)
        for (const bl of h.browserLaunches) {
            assert.equal(bl.sigkilled, false, 'Mid-flight rollback MUST NEVER SIGKILL browser');
        }
        assertZeroLeaks(h, 'Chaos 3a sub-case 1 (admin revoke mid-launch)');

        // Sub-case 2: Direct store grant revocation mid-launch (tests gateway post-launch TOCTOU guard!)
        const g2 = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc.accountId] }
        });
        assert.equal(g2.status, 200);
        const grantId2 = g2.json.grants[0].id;

        let releaseGate2;
        launchGate = new Promise((r) => { releaseGate2 = r; });
        let enteredLaunch2;
        const enteredPromise2 = new Promise((r) => { enteredLaunch2 = r; });
        onEnteredLaunch = () => enteredLaunch2();

        const launchPromise2 = h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        await enteredPromise2;

        // Revoke grant directly in vaultStore (simulating another gateway instance revoking it!)
        await h.vaultStore.revokeAccountGrant({ grantId: grantId2, actor: 'peer-gateway' });
        releaseGate2();

        const launchRes2 = await launchPromise2;
        assert.equal(launchRes2.status, 403, `Post-launch TOCTOU guard must return 403, got ${launchRes2.status}: ${launchRes2.text}`);
        assert.equal(launchRes2.json?.code, 'vault_grant_forbidden');
        for (const bl of h.browserLaunches) {
            assert.equal(bl.sigkilled, false, 'Post-launch TOCTOU stop MUST NEVER SIGKILL browser');
        }
        assertZeroLeaks(h, 'Chaos 3a sub-case 2 (gateway post-launch TOCTOU)');
    } finally {
        await h.close();
    }
});

test('Chaos 3b: Kick, Disable, Ban, and Delete storms while 2 sessions + VNC WebSockets are active close WS (4003), flush cookies BEFORE lease release, NEVER SIGKILL, and block subsequent access', async () => {
    const h = await createChaosWorkspaceHarness({ trustProxy: true });
    try {
        const acc1 = await h.seedVaultAccount({
            email: 'storm.act1@example.test',
            deviceId: 'acct-act00001',
            exitSn: 'SN_ACT_1',
            exitIp: '198.51.100.141',
            loginCookieCount: 5
        });
        const acc2 = await h.seedVaultAccount({
            email: 'storm.act2@example.test',
            deviceId: 'acct-act00002',
            exitSn: 'SN_ACT_2',
            exitIp: '198.51.100.142',
            canvasSeed: 554433,
            loginCookieCount: 5
        });

        const scenarios = [
            {
                name: 'kick',
                clientIp: '203.0.113.10',
                cookieCount: 8,
                cookiePrefix: 'KICK_FLUSH_',
                trigger: (member) => h.api('POST', `/api/admin/users/${member.id}/kick`, { body: {} }),
                expectedPostStatuses: [401, 403]
            },
            {
                name: 'disable',
                clientIp: '203.0.113.11',
                cookieCount: 9,
                cookiePrefix: 'DISABLE_FLUSH_',
                trigger: (member) => h.api('PATCH', `/api/admin/users/${member.id}`, { body: { disabled: true } }),
                expectedPostStatuses: [401, 403]
            },
            {
                name: 'ban',
                clientIp: '203.0.113.12',
                cookieCount: 10,
                cookiePrefix: 'BAN_FLUSH_',
                trigger: (member) => h.api('PATCH', `/api/admin/users/${member.id}`, {
                    body: { banned: true, ban_reason: 'chaos-security-ban' }
                }),
                expectedPostStatuses: [403]
            },
            {
                name: 'delete',
                clientIp: '203.0.113.13',
                cookieCount: 11,
                cookiePrefix: 'DELETE_FLUSH_',
                trigger: (member) => h.api('DELETE', `/api/admin/users/${member.id}`),
                expectedPostStatuses: [401, 403]
            }
        ];

        for (const sc of scenarios) {
            const member = await h.createMember(`Member_${sc.name}`, { clientIp: sc.clientIp });
            const gr = await h.api('POST', '/api/admin/account-grants', {
                body: { userId: member.id, accountIds: [acc1.accountId, acc2.accountId] }
            });
            assert.equal(gr.status, 200);

            h.timeline.length = 0;
            const launchCountBefore = h.browserLaunches.length;
            h.nextCookiesOnStop.set(acc1.accountId, () => makeGoogleStorageState(sc.cookieCount, `${sc.cookiePrefix}A1_`, h.clock.nowMs));
            h.nextCookiesOnStop.set(acc2.accountId, () => makeGoogleStorageState(sc.cookieCount, `${sc.cookiePrefix}A2_`, h.clock.nowMs));

            const [l1, l2] = await Promise.all([
                h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
                    cookie: member.cookie,
                    clientIp: member.clientIp,
                    body: {}
                }),
                h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/launch`, {
                    cookie: member.cookie,
                    clientIp: member.clientIp,
                    body: {}
                })
            ]);
            assert.equal(l1.status, 200, `[${sc.name}] launch acc1 failed: ${l1.text}`);
            assert.equal(l2.status, 200, `[${sc.name}] launch acc2 failed: ${l2.text}`);

            const ws1 = await h.openVncWs(l1.json.stream.sessionId, member.cookie, { clientIp: member.clientIp });
            const ws2 = await h.openVncWs(l2.json.stream.sessionId, member.cookie, { clientIp: member.clientIp });
            assert.equal(ws1.ok, true, `[${sc.name}] ws1 open failed`);
            assert.equal(ws2.ok, true, `[${sc.name}] ws2 open failed`);
            assert.equal(await ws1.nextMessage(), 'RFB 003.008\n');
            assert.equal(await ws2.nextMessage(), 'RFB 003.008\n');

            const closeP1 = ws1.waitClosed();
            const closeP2 = ws2.waitClosed();

            const trigRes = await sc.trigger(member);
            assert.equal(trigRes.status, 200, `[${sc.name}] trigger failed: ${trigRes.text}`);

            const [close1, close2] = await Promise.all([closeP1, closeP2]);
            assert.equal(close1.code, 4003, `[${sc.name}] ws1 must close with code 4003, got ${close1.code}`);
            assert.equal(close2.code, 4003, `[${sc.name}] ws2 must close with code 4003, got ${close2.code}`);

            // Verify graceful stop (saveLoginState + stop, NEVER SIGKILL)
            const newLaunches = h.browserLaunches.slice(launchCountBefore);
            assert.equal(newLaunches.length, 2);
            for (const bl of newLaunches) {
                assert.equal(bl.sigkilled, false, `[${sc.name}] Browser MUST NEVER be SIGKILLed`);
                assert.ok(bl.savedLoginStateCount >= 1, `[${sc.name}] saveLoginState must run before stop`);
                assert.equal(bl.gracefulStopCount, 1, `[${sc.name}] graceful stop() must run`);
            }

            // Verify fresh cookies pushed to Vault BEFORE lease release for BOTH accounts!
            for (const a of [acc1, acc2]) {
                const idxStop = h.timeline.lastIndexOf(`browser:stop:${a.email}`);
                const idxPush = h.timeline.lastIndexOf(`vault:pushDeviceBundle:${a.deviceId}`);
                const idxRelease = h.timeline.lastIndexOf(`vault:releaseLease:${a.accountId}`);
                assert.ok(idxStop >= 0 && idxPush > idxStop, `[${sc.name}] ${a.email}: pushDeviceBundle must run AFTER browser:stop`);
                assert.ok(idxRelease > idxPush, `[${sc.name}] ${a.email}: releaseLease must run AFTER pushDeviceBundle`);

                const pulled = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: a.accountId, deviceId: a.deviceId });
                assert.equal(pulled.goodCookieCount, sc.cookieCount, `[${sc.name}] ${a.email} fresh cookies must be stored`);
                assert.equal(pulled.goodStorageState.cookies[0].value.startsWith(sc.cookiePrefix), true);
            }

            assertZeroLeaks(h, `Chaos 3b (${sc.name})`);

            // Subsequent workspace call MUST return 401/403
            const postList = await h.api('GET', '/api/workspaces/accounts', {
                cookie: member.cookie,
                clientIp: member.clientIp
            });
            assert.ok(
                sc.expectedPostStatuses.includes(postList.status),
                `[${sc.name}] post-action GET /api/workspaces/accounts must return ${sc.expectedPostStatuses.join('/')}, got ${postList.status}`
            );

            if (sc.name === 'delete') {
                const remainingGrants = await h.vaultStore.listAccountGrants({ userId: member.id, includeRevoked: false });
                assert.equal(remainingGrants.grants.length, 0, 'Deleting member must revoke all active grants');
            }
        }
    } finally {
        await h.close();
    }
});

// ===========================================================================
// Test 4: Fencing Token Split-Brain & Anti-Downgrade Cookie Integrity
// ===========================================================================
test('Chaos 4: Fencing token split-brain rejection (409) & anti-downgrade cookie protection (empty, zero-login, corrupt, downgraded, richer)', async () => {
    const h = await createChaosWorkspaceHarness();
    try {
        const memberA = await h.createMember('Member A Fence');
        const macToken = await h.createMachineToken('mac-fence-chaos');

        const acc = await h.seedVaultAccount({
            email: 'fence.chaos@example.test',
            deviceId: 'acct-fence0001',
            exitSn: 'SN_FENCE_1',
            exitIp: '198.51.100.151',
            loginCookieCount: 10
        });
        await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc.accountId] }
        });

        const initBundle = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc.accountId, deviceId: acc.deviceId });
        assert.equal(initBundle.goodCookieCount, 10);
        const initGoodSnapId = h.pgSim.getState().devices.find((d) => d.device_id === acc.deviceId).good_snapshot_id;
        const initRev = initBundle.revision;

        // --- 4a. Empty cookies on exit -> preserves good_snapshot_id (preservedGoodSnapshot=true) ---
        h.nextCookiesOnStop.set(acc.accountId, () => ({ cookies: [], origins: [] }));
        assert.equal((await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, { cookie: memberA.cookie, body: {} })).status, 200);
        const stopEmpty = await h.vaultStreamRunner.stopAccountSession(acc.accountId, { reason: 'chaos_empty_exit' });
        assert.equal(stopEmpty.stopped, true);
        assert.equal(stopEmpty.pushResult?.preservedGoodSnapshot, true);
        assert.equal(
            h.pgSim.getState().devices.find((d) => d.device_id === acc.deviceId).good_snapshot_id,
            initGoodSnapId,
            'Empty cookie exit MUST preserve good_snapshot_id'
        );

        // --- 4b. Non-Google zero-login cookies on exit -> preserves good_snapshot_id ---
        h.nextCookiesOnStop.set(acc.accountId, () => makeNonLoginStorageState(h.clock.nowMs));
        assert.equal((await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, { cookie: memberA.cookie, body: {} })).status, 200);
        const stopZeroLogin = await h.vaultStreamRunner.stopAccountSession(acc.accountId, { reason: 'chaos_zero_login' });
        assert.equal(stopZeroLogin.pushResult?.preservedGoodSnapshot, true);
        assert.equal(
            h.pgSim.getState().devices.find((d) => d.device_id === acc.deviceId).good_snapshot_id,
            initGoodSnapId,
            'Zero-login cookie exit MUST preserve good_snapshot_id'
        );

        // --- 4c. Corrupt / truncated storage-state.json on disk -> graceful absorption, good_snapshot_id untouched ---
        h.nextCookiesOnStop.set(acc.accountId, () => '{"cookies": [{"name": "SID", "val');
        assert.equal((await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, { cookie: memberA.cookie, body: {} })).status, 200);
        const stopCorrupt = await h.vaultStreamRunner.stopAccountSession(acc.accountId, { reason: 'chaos_corrupt_disk' });
        assert.equal(stopCorrupt.stopped, true);
        assert.equal(
            h.pgSim.getState().devices.find((d) => d.device_id === acc.deviceId).good_snapshot_id,
            initGoodSnapId,
            'Corrupt disk storage-state.json MUST NOT overwrite good_snapshot_id'
        );

        // --- 4d. Downgraded login cookie count (3 < 10) -> preserves good_snapshot_id; explicit rejectOnGoodDowngrade returns 409 ---
        h.nextCookiesOnStop.set(acc.accountId, () => makeGoogleStorageState(3, 'DOWNGRADED_', h.clock.nowMs));
        assert.equal((await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, { cookie: memberA.cookie, body: {} })).status, 200);
        const stopDowngrade = await h.vaultStreamRunner.stopAccountSession(acc.accountId, { reason: 'chaos_downgrade' });
        assert.equal(stopDowngrade.pushResult?.preservedGoodSnapshot, true);
        assert.equal(
            h.pgSim.getState().devices.find((d) => d.device_id === acc.deviceId).good_snapshot_id,
            initGoodSnapId,
            'Downgraded 3-cookie exit MUST NOT overwrite 10-cookie good_snapshot_id'
        );

        await assert.rejects(
            () => h.vaultStore.pushDeviceBundle({
                accountIdOrEmail: acc.accountId,
                deviceId: acc.deviceId,
                storageState: makeGoogleStorageState(3, 'EXPLICIT_REJECT_', h.clock.nowMs),
                rejectOnGoodDowngrade: true,
                machineId: 'chaos-checker',
                actor: 'chaos'
            }),
            (err) => (err?.status === 409 || err?.statusCode === 409) && err?.code === VAULT_ERROR_CODES.GOOD_STATE_DOWNGRADE
        );

        // --- 4e. Richer cookie set (13 > 10) advances revision AND updates good_snapshot_id ---
        h.nextCookiesOnStop.set(acc.accountId, () => makeGoogleStorageState(13, 'RICHER_13_', h.clock.nowMs));
        assert.equal((await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, { cookie: memberA.cookie, body: {} })).status, 200);
        const stopRicher = await h.vaultStreamRunner.stopAccountSession(acc.accountId, { reason: 'chaos_richer' });
        assert.equal(Boolean(stopRicher.pushResult?.preservedGoodSnapshot), false);
        const richerGoodSnapId = h.pgSim.getState().devices.find((d) => d.device_id === acc.deviceId).good_snapshot_id;
        assert.notEqual(richerGoodSnapId, initGoodSnapId, 'Richer 13-cookie state MUST advance good_snapshot_id');
        const pulledRicher = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc.accountId, deviceId: acc.deviceId });
        assert.ok(pulledRicher.revision > initRev);
        assert.equal(pulledRicher.goodCookieCount, 13);
        assert.equal(pulledRicher.goodStorageState.cookies[0].value.startsWith('RICHER_13_'), true);

        // --- 4f. Fencing Token Split-Brain via HTTP PUT /api/v1/devices/:id/bundle ---
        const lease1 = await h.api('POST', '/api/v1/leases/acquire', {
            cookie: null,
            bearer: macToken,
            body: { accountId: acc.accountId, deviceId: acc.deviceId, ttlSec: 60, hostname: 'host-old', pid: 1001 }
        });
        assert.equal(lease1.status, 200);

        // Expire lease1 and acquire lease2 (strictly higher fencingToken)
        h.clock.advanceMs(120_000);
        const lease2 = await h.api('POST', '/api/v1/leases/acquire', {
            cookie: null,
            bearer: macToken,
            body: { accountId: acc.accountId, deviceId: acc.deviceId, ttlSec: 180, hostname: 'host-new', pid: 2002 }
        });
        assert.equal(lease2.status, 200);
        assert.ok(lease2.json.fencingToken > lease1.json.fencingToken);

        // Stale fencingToken push via HTTP -> 409 vault_lease_revoked
        const stalePush = await h.api('PUT', `/api/v1/devices/${encodeURIComponent(acc.deviceId)}/bundle`, {
            cookie: null,
            bearer: macToken,
            body: {
                accountId: acc.accountId,
                storageState: makeGoogleStorageState(14, 'STALE_SPLIT_BRAIN_', h.clock.nowMs),
                leaseToken: lease1.json.leaseToken,
                fencingToken: lease1.json.fencingToken,
                requireLease: true
            }
        });
        assert.equal(stalePush.status, 409, `Stale fencing token push must return 409, got ${stalePush.status}: ${stalePush.text}`);
        assert.equal(stalePush.json?.code, VAULT_ERROR_CODES.LEASE_REVOKED);

        // Valid fencingToken push via HTTP -> 200 and advances revision + good_snapshot_id
        const validPush = await h.api('PUT', `/api/v1/devices/${encodeURIComponent(acc.deviceId)}/bundle`, {
            cookie: null,
            bearer: macToken,
            body: {
                accountId: acc.accountId,
                storageState: makeGoogleStorageState(14, 'VALID_FENCE_14_', h.clock.nowMs),
                leaseToken: lease2.json.leaseToken,
                fencingToken: lease2.json.fencingToken,
                requireLease: true
            }
        });
        assert.equal(validPush.status, 200, `Valid fencing token push failed: ${validPush.text}`);
        const finalBundle = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc.accountId, deviceId: acc.deviceId });
        assert.equal(finalBundle.goodCookieCount, 14);
        assert.equal(finalBundle.goodStorageState.cookies[0].value.startsWith('VALID_FENCE_14_'), true);

        // Release lease2 and verify zero leaks
        const rel2 = await h.api('POST', `/api/v1/leases/${acc.accountId}/release`, {
            cookie: null,
            bearer: macToken,
            body: { leaseToken: lease2.json.leaseToken, fencingToken: lease2.json.fencingToken }
        });
        assert.equal(rel2.status, 200);
        assertZeroLeaks(h, 'Chaos 4 end');
    } finally {
        await h.close();
    }
});

// ===========================================================================
// Test 5: ProfileSpecV2 Viewport Lock Fuzzing, Identity Drift Fail-Closed,
//         Full Browser Permissions & Unmasked Email / Zero Secret Leakage
// ===========================================================================
test('Chaos 5: Seeded viewport lock fuzzing, immutable identity drift fail-closed (409), unrestricted Xvnc/browser permissions, and zero secret leakage', async () => {
    const rng = createSeededRng(CHAOS_SEED ^ 0x5555);
    const h = await createChaosWorkspaceHarness();
    try {
        const memberA = await h.createMember('Member A Fuzz');

        const specs = [
            { width: 1366, height: 768, email: 'fuzz.win1366@example.test', deviceId: 'acct-fz000001', osName: 'windows', sn: 'SN_FZ1', ip: '198.51.100.161' },
            { width: 1512, height: 982, email: 'fuzz.mac1512@example.test', deviceId: 'acct-fz000002', osName: 'macos', sn: 'SN_FZ2', ip: '198.51.100.162' },
            { width: 1600, height: 900, email: 'fuzz.win1600@example.test', deviceId: 'acct-fz000003', osName: 'windows', sn: 'SN_FZ3', ip: '198.51.100.163' }
        ];
        const accounts = [];
        for (let i = 0; i < specs.length; i += 1) {
            const s = specs[i];
            accounts.push(await h.seedVaultAccount({
                email: s.email,
                deviceId: s.deviceId,
                osName: s.osName,
                screen: { width: s.width, height: s.height, devicePixelRatio: 1 },
                windowDim: [s.width, s.height],
                exitSn: s.sn,
                exitIp: s.ip,
                canvasSeed: 70000 + i
            }));
        }

        await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: accounts.map((a) => a.accountId) }
        });

        // 5a. Workspace list exposes FULL UNMASKED email + metadata and ZERO secrets
        const wsList = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.equal(wsList.status, 200);
        assert.equal(wsList.json.items.length, 3);
        assert.deepEqual(
            wsList.json.items.map((x) => x.email).sort(),
            specs.map((s) => s.email).sort(),
            'Workspace list MUST expose full unmasked email addresses'
        );
        const allSecrets = accounts.flatMap((a) => Object.values(a.secrets));
        assertNoSecretFieldsOrValues(wsList.json, allSecrets);

        // 5b. Fuzz 12 random adversarial client width/height payloads -> Xvnc -geometry ALWAYS locked to ProfileSpecV2!
        const weirdPayloads = [
            { width: 1, height: 1 },
            { width: -1920, height: -1080 },
            { width: 99999, height: 99999 },
            { width: '800', height: '600' },
            { width: null, height: undefined },
            { width: NaN, height: Infinity },
            ...Array.from({ length: 6 }, () => ({
                width: rng.int(320, 4096),
                height: rng.int(240, 2560)
            }))
        ];

        for (let round = 0; round < weirdPayloads.length; round += 1) {
            const idx = round % accounts.length;
            const acc = accounts[idx];
            const expected = specs[idx];
            const fuzzBody = weirdPayloads[round];

            const xvncCountBefore = h.spawnedProcesses.filter((p) => p.cmd === 'Xvnc').length;
            const launchCountBefore = h.browserLaunches.length;

            const launchRes = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
                cookie: memberA.cookie,
                body: fuzzBody
            });
            assert.equal(launchRes.status, 200, `Fuzz round ${round} failed: ${launchRes.text}`);
            assertNoSecretFieldsOrValues(launchRes.json, allSecrets);

            // Locked dimensions strictly match ProfileSpecV2
            assert.equal(launchRes.json.stream.width, expected.width);
            assert.equal(launchRes.json.stream.height, expected.height);

            const xvncSpawns = h.spawnedProcesses.filter((p) => p.cmd === 'Xvnc');
            assert.equal(xvncSpawns.length, xvncCountBefore + 1);
            const xp = xvncSpawns[xvncSpawns.length - 1];
            const geomIdx = xp.args.indexOf('-geometry');
            assert.ok(geomIdx >= 0);
            assert.equal(
                xp.args[geomIdx + 1],
                `${expected.width}x${expected.height}`,
                `Fuzz round ${round}: Xvnc -geometry must be locked to ${expected.width}x${expected.height}`
            );

            // Full browser permissions: Xvnc CutText enabled, zero DevTools/download/page/clipboard restrictions
            assert.ok(xp.args.includes('-AcceptCutText=1'), 'Xvnc must keep -AcceptCutText=1');
            assert.ok(xp.args.includes('-SendCutText=1'), 'Xvnc must keep -SendCutText=1');
            assert.equal(xp.args.includes('-AcceptCutText=0'), false);
            assert.equal(xp.args.includes('-SendCutText=0'), false);

            const bl = h.browserLaunches[launchCountBefore];
            assert.ok(bl);
            const optsJson = JSON.stringify(bl.ctx.browserOptions);
            const profJson = JSON.stringify(bl.profileJsonAtLaunch);
            for (const forbidden of ['devtools.policy.disabled', 'disableDownloads', 'blockedUrls', 'restrictPages', 'disableClipboard']) {
                assert.equal(optsJson.includes(forbidden), false, `Forbidden restriction "${forbidden}" found in browserOptions`);
                assert.equal(profJson.includes(forbidden), false, `Forbidden restriction "${forbidden}" found in profile.json`);
            }

            const stopRes = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/stop`, {
                cookie: memberA.cookie,
                body: {}
            });
            assert.equal(stopRes.status, 200);
        }
        assertZeroLeaks(h, 'Chaos 5 after viewport fuzzing');

        // 5c. Mutate immutable identity fields in ProfileSpecV2 -> fail-closed 409 BEFORE launching browser, leases released
        const targetAcc = accounts[0];
        const origPull = h.vaultStore.pullDeviceBundle.bind(h.vaultStore);
        const mutations = [
            ['timezoneId', (spec) => ({ ...spec, immutable: { ...spec.immutable, timezoneId: 'Europe/Berlin' } })],
            ['locale', (spec) => ({ ...spec, immutable: { ...spec.immutable, locale: 'de-DE' } })],
            ['userAgent', (spec) => ({ ...spec, immutable: { ...spec.immutable, userAgent: 'Mozilla/5.0 (Tampered)' } })],
            ['seeds.canvas', (spec) => ({ ...spec, immutable: { ...spec.immutable, seeds: { ...spec.immutable.seeds, canvas: 9999999 } } })],
            ['window', (spec) => ({ ...spec, immutable: { ...spec.immutable, window: [1024, 768] } })]
        ];

        for (const [fieldName, mutateFn] of mutations) {
            h.vaultStore.pullDeviceBundle = async (args) => {
                const b = await origPull(args);
                const drifted = mutateFn(b.profileSpec);
                delete drifted.hashes;
                assert.notEqual(computeProfileIdentitySha256(drifted), b.identitySha256, `Mutation ${fieldName} must alter sha256`);
                return { ...b, profileSpec: drifted };
            };

            const xvncBefore = h.spawnedProcesses.filter((p) => p.cmd === 'Xvnc').length;
            const browsersBefore = h.browserLaunches.length;

            const driftRes = await h.api('POST', `/api/workspaces/accounts/${targetAcc.accountId}/launch`, {
                cookie: memberA.cookie,
                body: {}
            });
            assert.equal(driftRes.status, 409, `Identity drift (${fieldName}) must fail closed with 409, got ${driftRes.status}: ${driftRes.text}`);
            assert.equal(driftRes.json?.code, VAULT_ERROR_CODES.IDENTITY_DRIFT);
            assert.equal(h.spawnedProcesses.filter((p) => p.cmd === 'Xvnc').length, xvncBefore, `Xvnc must NOT spawn on ${fieldName} drift`);
            assert.equal(h.browserLaunches.length, browsersBefore, `Browser must NOT launch on ${fieldName} drift`);
            assertZeroLeaks(h, `Chaos 5c drift (${fieldName})`);
        }
        h.vaultStore.pullDeviceBundle = origPull;
    } finally {
        await h.close();
    }
});

// ===========================================================================
// Test 6: Backend RPC Delegation (camoufox-gw -> camoufox-browser)
//         & Flat Cloud Release Isolation
// ===========================================================================
test('Chaos 6a: createVaultStreamRunner with backendRpc delegates vault_session_launch / vault_session_status / vault_session_stop and pushes returned storageState with fencingToken', async () => {
    const rpcCalls = [];
    const liveRemoteSessions = new Map();
    let freshRemoteCookies = null;

    const backendRpcImpl = async (method, params = {}) => {
        rpcCalls.push({ method, params: cloneValue(params) });
        if (method === 'vault_session_launch') {
            liveRemoteSessions.set(params.sessionId, {
                sessionId: params.sessionId,
                deviceId: params.deviceId,
                display: params.display,
                running: true
            });
            return { ok: true, sessionId: params.sessionId, deviceId: params.deviceId, running: true };
        }
        if (method === 'vault_session_status') {
            const s = liveRemoteSessions.get(params.sessionId);
            return { ok: true, running: Boolean(s && s.running) };
        }
        if (method === 'vault_session_stop') {
            const hadSession = liveRemoteSessions.has(params.sessionId);
            liveRemoteSessions.delete(params.sessionId);
            const storageState = freshRemoteCookies || { cookies: [], origins: [] };
            return {
                ok: true,
                stopped: true,
                hadSession,
                storageState,
                cookieCount: Array.isArray(storageState?.cookies) ? storageState.cookies.length : 0
            };
        }
        return { ok: true };
    };

    const h = await createChaosWorkspaceHarness({
        useBackendRpc: true,
        backendRpcImpl
    });

    try {
        const memberA = await h.createMember('Member A RPC');
        const acc = await h.seedVaultAccount({
            email: 'rpc.delegate@example.test',
            deviceId: 'acct-rpc000001',
            exitSn: 'SN_RPC_1',
            exitIp: '198.51.100.171',
            screen: { width: 1440, height: 900, devicePixelRatio: 1 },
            windowDim: [1440, 900],
            loginCookieCount: 7
        });
        await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc.accountId] }
        });

        freshRemoteCookies = makeGoogleStorageState(12, 'RPC_RETURNED_', h.clock.nowMs);

        // Start session -> must delegate to vault_session_launch via backendRpc
        const launchRes = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchRes.status, 200, `RPC launch failed: ${launchRes.text}`);
        const sess = h.vaultStreamRunner.getSession(acc.accountId);
        assert.ok(sess);

        const launchRpc = rpcCalls.find((c) => c.method === 'vault_session_launch');
        assert.ok(launchRpc, 'Runner MUST call backendRpc("vault_session_launch", ...)');
        assert.equal(launchRpc.params.sessionId, sess.sessionId);
        assert.equal(launchRpc.params.deviceId, acc.deviceId);
        assert.equal(launchRpc.params.display, sess.display, 'vault_session_launch must receive allocated DISPLAY=:N');
        assert.ok(launchRpc.params.profileSpec && typeof launchRpc.params.profileSpec === 'object', 'vault_session_launch must pass profileSpec');
        assert.ok(launchRpc.params.storageState && Array.isArray(launchRpc.params.storageState.cookies), 'vault_session_launch must pass storageState');
        assert.ok(launchRpc.params.proxy, 'vault_session_launch must pass resolved proxy');

        // Reaper liveness tick while remote session is alive -> calls vault_session_status and keeps session running
        await h.vaultStreamRunner._runReaperTick();
        const statusRpc1 = rpcCalls.find((c) => c.method === 'vault_session_status');
        assert.ok(statusRpc1, 'Liveness check MUST call backendRpc("vault_session_status", ...)');
        assert.equal(statusRpc1.params.sessionId, sess.sessionId);
        assert.ok(h.vaultStreamRunner.getSession(acc.accountId), 'Session must remain active while remote reports running=true');

        // Stop session -> calls vault_session_stop and pushes returned storageState to Vault PG with leaseToken + fencingToken!
        const expectedLeaseToken = sess.leaseToken;
        const expectedFencingToken = sess.fencingToken;

        const stopRes = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/stop`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(stopRes.status, 200);

        const stopRpc = rpcCalls.find((c) => c.method === 'vault_session_stop');
        assert.ok(stopRpc, 'Stop MUST call backendRpc("vault_session_stop", ...)');
        assert.equal(stopRpc.params.sessionId, sess.sessionId);

        // Verify returned storageState was pushed to Vault PG with matching leaseToken + fencingToken
        const lastPush = h.pushCalls[h.pushCalls.length - 1];
        assert.ok(lastPush, 'pushDeviceBundle must be called with RPC-returned storageState');
        assert.equal(lastPush.leaseToken, expectedLeaseToken);
        assert.equal(lastPush.fencingToken, expectedFencingToken);
        assert.equal(lastPush.requireLease, true);

        const pulled = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc.accountId, deviceId: acc.deviceId });
        assert.equal(pulled.goodCookieCount, 12);
        assert.equal(pulled.goodStorageState.cookies[0].value.startsWith('RPC_RETURNED_'), true);
        assertZeroLeaks(h, 'Chaos 6a stop');

        // Also verify reaper stops session automatically when vault_session_status returns running: false
        freshRemoteCookies = makeGoogleStorageState(13, 'RPC_EXITED_LIVENESS_', h.clock.nowMs);
        const launch2 = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launch2.status, 200);
        const sid2 = launch2.json.stream.sessionId;
        liveRemoteSessions.get(sid2).running = false;

        await h.vaultStreamRunner._runReaperTick();
        assert.equal(h.vaultStreamRunner.getSession(acc.accountId), null, 'Reaper must stop session when vault_session_status reports running=false');
        const pulled2 = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc.accountId, deviceId: acc.deviceId });
        assert.equal(pulled2.goodCookieCount, 13);
        assert.equal(pulled2.goodStorageState.cookies[0].value.startsWith('RPC_EXITED_LIVENESS_'), true);
        assertZeroLeaks(h, 'Chaos 6a liveness-reap');

        // Mid-launch TOCTOU cancellation after vault_session_launch completes -> must call vault_session_stop rollback!
        const stopsBeforeCancel = rpcCalls.filter((c) => c.method === 'vault_session_stop').length;
        const origBackendRpc = backendRpcImpl;
        let launchedSidForCancel = null;
        let releaseGate = null;
        const gateEntered = new Promise((resolve) => {
            releaseGate = resolve;
        });
        let continueLaunch = null;
        const waitGate = new Promise((resolve) => {
            continueLaunch = resolve;
        });
        // Create a second harness with gated RPC launch to verify mid-flight rollback calls vault_session_stop
        const h2 = await createChaosWorkspaceHarness({
            useBackendRpc: true,
            backendRpcImpl: async (method, params = {}) => {
                const res = await origBackendRpc(method, params);
                if (method === 'vault_session_launch') {
                    launchedSidForCancel = params.sessionId;
                    releaseGate();
                    await waitGate;
                }
                return res;
            }
        });
        try {
            const memberB = await h2.createMember('Member B RPC Cancel');
            const acc2 = await h2.seedVaultAccount({
                email: 'rpc.cancel@example.test',
                deviceId: 'acct-rpc000002',
                exitSn: 'SN_RPC_2',
                exitIp: '198.51.100.172'
            });
            const gRes = await h2.api('POST', '/api/admin/account-grants', {
                body: { userId: memberB.id, accountIds: [acc2.accountId] }
            });
            const grantId = gRes.json.grants[0].id;
            const launchPromise = h2.api('POST', `/api/workspaces/accounts/${acc2.accountId}/launch`, {
                cookie: memberB.cookie,
                body: {}
            });
            await gateEntered;
            // Revoke grant while vault_session_launch already returned on backend;
            // run DELETE concurrently so inFlightStarts teardown can wait for launch unwind without deadlocking the test gate.
            const revPromise = h2.api('DELETE', `/api/admin/account-grants/${grantId}`);
            await new Promise((r) => setTimeout(r, 50));
            continueLaunch();
            const [revRes, aborted] = await Promise.all([revPromise, launchPromise]);
            assert.equal(revRes.status, 200);
            assert.ok([403, 409].includes(aborted.status), `Expected 403/409 on mid-launch RPC revoke, got ${aborted.status}`);
            assert.ok(launchedSidForCancel, 'vault_session_launch should have been invoked');
            const stopsAfterCancel = rpcCalls.filter((c) => c.method === 'vault_session_stop' && c.params.sessionId === launchedSidForCancel);
            assert.ok(stopsAfterCancel.length >= 1, 'Mid-launch revocation MUST invoke vault_session_stop rollback on backend');
            assert.equal(liveRemoteSessions.has(launchedSidForCancel), false, 'Backend remote session must be cleaned up after rollback');
            assertZeroLeaks(h2, 'Chaos 6a mid-launch RPC rollback');
        } finally {
            continueLaunch?.();
            await h2.close();
        }
        assert.ok(rpcCalls.filter((c) => c.method === 'vault_session_stop').length > stopsBeforeCancel);
    } finally {
        await h.close();
    }
});

test('Chaos 6c: Studio backend server.mjs internal vault RPCs enforce auth gating, validate IDs, isolate ephemeral dirs, and clean up on stop/failure', async () => {
    const prevNodeEnv = process.env.NODE_ENV;
    const prevTestMode = process.env.CAMOUFOX_TEST_MODE;
    const prevXdg = process.env.XDG_STATE_HOME;
    const isolatedStateHome = makeTempDir('cfx-server-vault-rpc-');
    process.env.NODE_ENV = 'test';
    process.env.CAMOUFOX_TEST_MODE = '1';
    process.env.XDG_STATE_HOME = isolatedStateHome;

    const { __serverTestHooks } = await import(pathToFileURL(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs')).href);
    const {
        INTERNAL_VAULT_RPC_METHODS,
        ephemeralVaultSessions,
        handleRpc,
        handleVaultSessionRpc,
        stopAllEphemeralVaultSessions,
        setVaultProfileFactoryForTests
    } = __serverTestHooks;

    assert.ok(INTERNAL_VAULT_RPC_METHODS.has('vault_session_launch'));
    assert.ok(INTERNAL_VAULT_RPC_METHODS.has('vault_session_stop'));
    assert.ok(INTERNAL_VAULT_RPC_METHODS.has('vault_session_status'));

    const createdProfiles = [];
    let shouldFailStart = false;
    let stopFlushCookies = null;

    const prevFactory = setVaultProfileFactoryForTests((deviceId, launchOptions, meta) => {
        const rec = {
            deviceId,
            launchOptions,
            meta,
            started: false,
            saved: 0,
            stopped: 0,
            running: false
        };
        createdProfiles.push(rec);
        return {
            storageStatePath: meta.storageStatePath,
            isRunning: () => rec.running,
            async start() {
                if (shouldFailStart) {
                    throw new Error('simulated_camoufox_launch_failure');
                }
                rec.started = true;
                rec.running = true;
            },
            async saveStorageState() {
                rec.saved += 1;
                if (stopFlushCookies) {
                    fs.writeFileSync(meta.storageStatePath, JSON.stringify(stopFlushCookies, null, 2), { mode: 0o600 });
                }
            },
            async stop() {
                rec.stopped += 1;
                rec.running = false;
                if (stopFlushCookies) {
                    fs.writeFileSync(meta.storageStatePath, JSON.stringify(stopFlushCookies, null, 2), { mode: 0o600 });
                }
            }
        };
    });

    try {
        // 1. Desktop page MUST be rejected with 403 internal_rpc_only for all internal vault RPCs
        for (const method of ['vault_session_launch', 'vault_session_status', 'vault_session_stop']) {
            await assert.rejects(
                () => handleRpc(method, { sessionId: 'vs-deny-1' }, true, {}),
                (err) => err?.status === 403 && err?.code === 'internal_rpc_only',
                `${method} must reject desktopPage with 403 internal_rpc_only`
            );
        }

        // 2. Unsafe sessionId / deviceId / display MUST be rejected with 400
        const badInputs = [
            { sessionId: '../escape', deviceId: 'acct-ok1', display: ':42', profileSpec: {} },
            { sessionId: 'a/b', deviceId: 'acct-ok1', display: ':42', profileSpec: {} },
            { sessionId: 'x'.repeat(129), deviceId: 'acct-ok1', display: ':42', profileSpec: {} },
            { sessionId: 'vs-ok1', deviceId: '../bad', display: ':42', profileSpec: {} },
            { sessionId: 'vs-ok1', deviceId: 'acct-ok1', display: 'evil;rm -rf /', profileSpec: {} }
        ];
        for (const bad of badInputs) {
            await assert.rejects(
                () => handleVaultSessionRpc('vault_session_launch', bad),
                (err) => err?.status === 400,
                `Unsafe vault_session_launch input must reject with 400: ${JSON.stringify(bad)}`
            );
        }

        // 3. Launch with 0-cookie storageState + non-empty goodStorageState -> falls back to goodStorageState
        const goodCookies = makeGoogleStorageState(9, 'GOOD_FALLBACK_', Date.now());
        stopFlushCookies = makeGoogleStorageState(14, 'FLUSHED_ON_STOP_', Date.now());
        const profileSpec = makeSampleProfileSpecV2({
            deviceId: 'acct-srvrpc01',
            osName: 'windows',
            screen: { width: 1366, height: 768, devicePixelRatio: 1 },
            windowDim: [1366, 768],
            proxy: { server: 'socks5h://198.51.100.88:1080', username: 'scanner+SN88', password: 'pw' }
        });

        const launchRes = await handleVaultSessionRpc('vault_session_launch', {
            sessionId: 'vs-chaos-srv-1',
            accountId: 'acc-srv-1',
            deviceId: 'acct-srvrpc01',
            email: 'srv.rpc@example.test',
            display: ':47',
            profileSpec,
            storageState: { cookies: [], origins: [] },
            goodStorageState: goodCookies,
            proxy: 'socks5h://scanner+SN88:pw@198.51.100.88:1080',
            width: 1366,
            height: 768
        });
        assert.equal(launchRes.ok, true);
        assert.equal(launchRes.running, true);
        assert.equal(ephemeralVaultSessions.has('vs-chaos-srv-1'), true);

        const entry = ephemeralVaultSessions.get('vs-chaos-srv-1');
        const sessionDir = entry.sessionDir;
        assert.ok(fs.existsSync(sessionDir), 'Ephemeral session dir must exist while running');
        const initialWritten = JSON.parse(fs.readFileSync(entry.storageStatePath, 'utf8'));
        assert.equal(initialWritten.cookies.length, 9, 'Empty storageState must fall back to goodStorageState');
        assert.equal(createdProfiles[0].launchOptions.env.DISPLAY, ':47');
        assert.equal(createdProfiles[0].launchOptions.headless, false);
        assert.equal(createdProfiles[0].launchOptions.contextOptions.acceptDownloads, true);

        // 4. Status reports running: true
        const st1 = await handleVaultSessionRpc('vault_session_status', { sessionId: 'vs-chaos-srv-1' });
        assert.equal(st1.ok, true);
        assert.equal(st1.running, true);

        // 5. Stop flushes storageState gracefully, returns cookies, deletes map entry & cleans ephemeral dir
        const stopRes = await handleVaultSessionRpc('vault_session_stop', { sessionId: 'vs-chaos-srv-1' });
        assert.equal(stopRes.ok, true);
        assert.equal(stopRes.stopped, true);
        assert.equal(stopRes.hadSession, true);
        assert.equal(stopRes.cookieCount, 14);
        assert.equal(stopRes.storageState.cookies[0].value.startsWith('FLUSHED_ON_STOP_'), true);
        assert.equal(createdProfiles[0].saved, 1, 'saveStorageState must be called on stop');
        assert.equal(createdProfiles[0].stopped, 1, 'graceful stop must be called on stop');
        assert.equal(ephemeralVaultSessions.has('vs-chaos-srv-1'), false);
        assert.equal(fs.existsSync(sessionDir), false, 'Ephemeral session dir must be removed after stop');

        // 6. Launch failure must roll back ephemeral dir and leave zero leaked map entries
        shouldFailStart = true;
        await assert.rejects(
            () => handleVaultSessionRpc('vault_session_launch', {
                sessionId: 'vs-chaos-srv-fail',
                accountId: 'acc-srv-fail',
                deviceId: 'acct-srvrpc02',
                email: 'srv.fail@example.test',
                display: ':48',
                profileSpec,
                storageState: goodCookies
            }),
            /simulated_camoufox_launch_failure/
        );
        assert.equal(ephemeralVaultSessions.has('vs-chaos-srv-fail'), false);
        const ephemeralRoot = path.join(isolatedStateHome, 'camoufox-vault-ephemeral');
        if (fs.existsSync(ephemeralRoot)) {
            assert.deepEqual(fs.readdirSync(ephemeralRoot), [], 'Failed launch must not leak ephemeral session directories');
        }
    } finally {
        await stopAllEphemeralVaultSessions();
        setVaultProfileFactoryForTests(prevFactory);
        if (prevNodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prevNodeEnv;
        if (prevTestMode === undefined) delete process.env.CAMOUFOX_TEST_MODE; else process.env.CAMOUFOX_TEST_MODE = prevTestMode;
        if (prevXdg === undefined) delete process.env.XDG_STATE_HOME; else process.env.XDG_STATE_HOME = prevXdg;
    }
});

test('Chaos 6b: Flat cloud release isolation — importing vault-stream-runner.mjs from an isolated /tmp flat dir (no ../../farm) succeeds cleanly', async () => {
    const flatRoot = makeTempDir('cfx-flat-cloud-');
    const cloudDir = path.join(flatRoot, 'cloud-server');
    fs.mkdirSync(cloudDir, { recursive: true });

    for (const file of ['vault-stream-runner.mjs', 'stream-manager.mjs', 'account-vault-contract.mjs']) {
        fs.copyFileSync(
            path.join(REPO_ROOT, 'ops', 'cloud-server', file),
            path.join(cloudDir, file)
        );
    }

    // Confirm ../../farm truly does NOT exist relative to cloudDir
    assert.equal(fs.existsSync(path.resolve(cloudDir, '../../farm')), false);

    const modUrl = `${pathToFileURL(path.join(cloudDir, 'vault-stream-runner.mjs')).href}?t=${Date.now()}`;
    const imported = await import(modUrl);
    assert.equal(typeof imported.createVaultStreamRunner, 'function');
    assert.equal(typeof imported.resolveLockedViewportFromSpec, 'function');

    const vp = imported.resolveLockedViewportFromSpec({
        immutable: { screen: { width: 1512, height: 982 } }
    });
    assert.deepEqual(vp, { width: 1512, height: 982 });

    // Instantiate runner from flat dir and confirm self-contained fallback drift rejection works without ../../farm
    const flatRunner = imported.createVaultStreamRunner({
        vaultStore: {
            checkUserAccountGrant: async () => ({
                allowed: true,
                grant: { maxSessionMinutes: 60 },
                account: { id: 'acc-flat-1', email: 'flat@example.test', primaryDeviceId: 'dev-flat-1' }
            }),
            acquireLease: async () => ({ leaseToken: 'lt-flat', fencingToken: 1, expiresAt: new Date(Date.now() + 60000).toISOString() }),
            releaseLease: async () => ({ ok: true }),
            pullDeviceBundle: async () => ({
                revision: 1,
                identitySha256: 'deadbeef'.repeat(8),
                profileSpec: {
                    schemaVersion: 2,
                    immutable: {
                        targetOs: 'windows',
                        presetId: 'win-flat',
                        screen: { width: 1366, height: 768 },
                        window: [1366, 768]
                    }
                }
            })
        },
        sessionWorkRoot: path.join(flatRoot, 'sessions'),
        heartbeatIntervalMs: 0,
        reaperIntervalMs: 0
    });

    await assert.rejects(
        () => flatRunner.startAccountSession({
            accountId: 'acc-flat-1',
            user: { id: 'u1', username: 'member1' }
        }),
        (err) => (err?.status === 409 || err?.statusCode === 409) && err?.code === VAULT_ERROR_CODES.IDENTITY_DRIFT
    );
    await flatRunner.shutdownAll();
});

// ===========================================================================
// Test 7: UI/Static Contract & Requirement 1 Parity Guard
// ===========================================================================
test('Chaos 7: UI/Static contract guards (viewer.html, index.html, remote-ops.mjs RSYNC_EXCLUDES, contract mirror parity)', () => {
    // 7a. viewer.html static contract & JS syntax
    const viewerHtml = fs.readFileSync(path.join(REPO_ROOT, 'ops', 'cloud-server', 'public', 'viewer.html'), 'utf8');
    const viewerScriptMatch = viewerHtml.match(/<script\b[^>]*>([\s\S]*?)<\/script>/i);
    assert.ok(viewerScriptMatch, 'viewer.html must contain inline script');
    const viewerJs = viewerScriptMatch[1].replace(/^\s*import\s+RFB\s+from\s+['"][^'"]+['"];?/m, 'const RFB = null;');
    assert.doesNotThrow(() => new vm.Script(viewerJs, { filename: 'viewer.html' }), 'viewer.html inline script must parse cleanly');

    assert.match(viewerHtml, /params\.get\(['"]vaultSession['"]\)/, 'viewer.html must read vaultSession query param');
    assert.match(viewerHtml, /\/ws\/vault-vnc\//, 'viewer.html must connect vault sessions to /ws/vault-vnc/');
    assert.match(viewerHtml, /resizeSession\s*=\s*isVaultSession\s*\?\s*false\s*:/, 'viewer.html must lock resizeSession = false for vault sessions');
    assert.match(viewerHtml, /scaleViewport\s*=\s*isVaultSession\s*\?\s*true\s*:/, 'viewer.html must lock scaleViewport = true for vault sessions');
    assert.match(viewerHtml, /closeCode\s*===\s*4003/, 'viewer.html must explicitly surface 4003 revocation/stop disconnects');
    assert.match(viewerHtml, /\/api\/workspaces\/accounts\/\$\{encodeURIComponent\([^)]+\)\}\/stop/, 'viewer.html must wire Stop to /api/workspaces/accounts/.../stop');
    assert.match(viewerHtml, /btnClip/, 'viewer.html must preserve clipboard sync control');

    // 7b. index.html static contract & JS syntax
    const indexHtml = fs.readFileSync(path.join(REPO_ROOT, 'ops', 'cloud-server', 'public', 'index.html'), 'utf8');
    const indexScripts = [...indexHtml.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
    assert.ok(indexScripts.length >= 1, 'index.html must contain inline script');
    indexScripts.forEach((m, idx) => {
        if (!m[1].trim()) return;
        assert.doesNotThrow(() => new vm.Script(m[1], { filename: `index.html#script-${idx}` }), `index.html script #${idx} must parse cleanly`);
    });

    assert.match(indexHtml, /\/api\/workspaces\/accounts/, 'index.html must query /api/workspaces/accounts');
    assert.match(indexHtml, /\/api\/workspaces\/accounts\/\$\{encodeURIComponent\([^)]+\)\}\/launch/, 'index.html must launch via /api/workspaces/accounts/:id/launch');
    assert.match(indexHtml, /\/api\/workspaces\/accounts\/\$\{encodeURIComponent\([^)]+\)\}\/stop/, 'index.html must stop via /api/workspaces/accounts/:id/stop');

    const renderVaultFnMatch = indexHtml.match(/function\s+renderVaultWorkspaces\s*\(\)\s*\{[\s\S]*?\n\s{6}\}/);
    assert.ok(renderVaultFnMatch, 'index.html must define renderVaultWorkspaces()');
    const renderVaultSrc = renderVaultFnMatch[0];
    assert.match(renderVaultSrc, /esc\(email\)/, 'renderVaultWorkspaces must render full unmasked email');
    for (const forbidden of ['password', 'totpSecret', 'otpauth', 'refreshToken', 'recoveryPhone', 'proxyPassword']) {
        assert.equal(
            renderVaultSrc.includes(forbidden),
            false,
            `renderVaultWorkspaces MUST NOT render credential field "${forbidden}"`
        );
    }

    // Verify per-account named window target for concurrent multi-tab opening in openCloudViewerUrl / launchVaultWorkspace
    const viewerOpenSection = indexHtml.slice(
        Math.max(0, indexHtml.indexOf('function makeVaultViewerWindowName')),
        indexHtml.indexOf('async function launchProfile')
    );
    assert.match(viewerOpenSection, /cfx_vault_/, 'index.html must compute per-account cfx_vault_<id> window name');
    assert.ok(
        /window\.open\([^)]*,\s*(?:windowTarget|targetName|windowName|winName)/.test(viewerOpenSection),
        'index.html must open vault viewers in distinct per-account named windows so 2 accounts can run concurrently'
    );

    // 7c. remote-ops.mjs RSYNC_EXCLUDES guard
    assert.ok(Array.isArray(RSYNC_EXCLUDES));
    assert.ok(RSYNC_EXCLUDES.includes('farm/state/'), 'RSYNC_EXCLUDES must exclude farm/state/');
    assert.ok(
        RSYNC_EXCLUDES.some((e) => e.includes('account-outbox')),
        'RSYNC_EXCLUDES must exclude account-outbox/'
    );
    assert.ok(
        RSYNC_EXCLUDES.some((e) => e.includes('account-upload-queue')),
        'RSYNC_EXCLUDES must exclude account-upload-queue/'
    );

    // 7d. Requirement 1 contract mirror parity
    assert.deepEqual(
        Object.keys(cloudContract).sort(),
        Object.keys(desktopContract).sort(),
        'ops/cloud-server and fingerprint/desktop account-vault-contract.mjs must stay identical'
    );
    assert.deepEqual(cloudContract.VAULT_ERROR_CODES, desktopContract.VAULT_ERROR_CODES);
    assert.equal(cloudContract.PROFILE_SPEC_SCHEMA_VERSION, 2);
});
