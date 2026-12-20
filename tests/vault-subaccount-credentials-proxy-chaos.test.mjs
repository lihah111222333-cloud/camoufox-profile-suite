// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic Seeded Automated & Chaos Test Suite for:
//   1. Subaccount Per-Grant Full Credential Reveal (Isolation, Full Unmasked Data & Dual Audit)
//   2. Per-Grant Encrypted Proxy Override Isolation (Zero Cross-Account / Cross-Member Bleed, SSRF, Admin Clear)
//   3. Original Tunnel Offline -> Launch via Grant Proxy Override + Fail-Closed Probes & Geo Consistency
//   4. Running-Session Immutability + Concurrent Exit-IP Collision + Reveal/Launch/Revoke Chaos Storm
//   5. Flat Cloud Release, Server RPC Gating (vault_proxy_probe / geoip:false), & UI Static Contract Verification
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
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';

import * as cloudContract from '../ops/cloud-server/account-vault-contract.mjs';
import * as desktopContract from '../fingerprint/desktop/account-vault-contract.mjs';
import {
    VAULT_ERROR_CODES,
    VAULT_GRANT_PERMS,
    VAULT_PROXY_OVERRIDE_TYPES,
    VAULT_SUPPORTED_CLOUD_PROXY_TYPES,
    VAULT_WORKSPACE_REVEAL_FIELDS,
    buildSafeProxyOverrideMeta,
    computeProfileIdentitySha256,
    normalizeAndValidateProxyOverride,
    redactUrlForAudit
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

function makeTempDir(prefix = 'cfx-cred-proxy-') {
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
// Synthetic Fixtures (ZERO real account or network secrets)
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

const SAMPLE_WG_PRIVATE_KEY = 'c2VudGluZWxXRVJFR1VBUkRQUklWQVRFSEVSRT09PT0=';
const SAMPLE_WG_PUBLIC_KEY = 'cHVibGljS2V5U2FtcGxlV2lyZUd1YXJkMTIzNDU2Nzg=';

function makeValidWireguardConfig(endpoint = '203.0.113.77:51820', privateKey = SAMPLE_WG_PRIVATE_KEY) {
    return [
        '[Interface]',
        `PrivateKey = ${privateKey}`,
        'Address = 10.66.66.2/32',
        'DNS = 1.1.1.1',
        '',
        '[Peer]',
        `PublicKey = ${SAMPLE_WG_PUBLIC_KEY}`,
        `Endpoint = ${endpoint}`,
        'AllowedIPs = 0.0.0.0/0'
    ].join('\n');
}

function makeGoogleStorageState(count = 10, prefix = 'SYNTH_CP_', nowMs = Date.now()) {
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
    proxy = { server: 'socks5://198.51.100.10:1080', username: 'scanner+SN_CP_ALPHA', password: 'SUPER_SECRET_ORIG_PROXY_PASS_99' },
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

function assertTextContainsNoSecrets(text, secrets, contextLabel) {
    const hay = typeof text === 'string' ? text : JSON.stringify(text ?? '');
    for (const secret of secrets) {
        if (!secret) continue;
        assert.equal(
            hay.includes(secret),
            false,
            `[${contextLabel}] MUST NOT leak secret "${String(secret).slice(0, 6)}..."`
        );
    }
}

// ---------------------------------------------------------------------------
// Deterministic ACID In-Memory PostgreSQL Simulator (v1 + v2 + v3 + v4)
// ---------------------------------------------------------------------------

function createV4WorkspacePgSimulator({ nowFn = () => new Date() } = {}) {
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
        v4Ready: true,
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
            return {
                rows: [{
                    v1_ready: v1Ready,
                    v2_ready: v2Ready,
                    v3_ready: v3Ready,
                    v4_ready: Boolean(state.v4Ready)
                }]
            };
        }
        if (norm.includes('information_schema.columns') && norm.includes('proxy_override_meta_json')) {
            return {
                rows: state.v4Ready
                    ? [{ v4_ready: true, exists: true, column_name: 'proxy_override_meta_json' }]
                    : [{ v4_ready: false, exists: false }]
            };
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
            if (norm.includes('ALTER TABLE vault.account_grants') || norm.includes('proxy_override_meta_json')) {
                state.v4Ready = true;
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
        if (norm.includes("FROM vault.account_credentials WHERE account_id = $1::uuid AND cred_type = 'password' AND is_current = TRUE")) {
            const row = state.account_credentials.find(
                (c) => c.account_id === params[0] && c.cred_type === 'password' && c.is_current === true
            );
            return { rows: row ? [cloneValue(row)] : [] };
        }
        if (norm.includes('FROM vault.account_credentials WHERE account_id = $1::uuid AND cred_type = $2 AND is_current = TRUE')) {
            const row = state.account_credentials.find(
                (c) => c.account_id === params[0] && c.cred_type === params[1] && c.is_current === true
            );
            return { rows: row ? [cloneValue(row)] : [] };
        }
        if (norm.includes('FROM vault.account_credentials WHERE account_id = $1::uuid AND cred_type = ANY($2::text[])')) {
            const types = Array.isArray(params[1]) ? params[1] : [];
            const matching = state.account_credentials
                .filter((c) => c.account_id === params[0] && types.includes(c.cred_type) && c.is_current === true)
                .sort((a, b) => (a.cred_type === 'totp_secret' ? 0 : 1) - (b.cred_type === 'totp_secret' ? 0 : 1));
            return { rows: matching[0] ? [cloneValue(matching[0])] : [] };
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
        if (norm.includes("FROM vault.account_oauth_tokens WHERE account_id = $1::uuid AND provider = 'antigravity' AND is_current = TRUE")) {
            const row = state.account_oauth_tokens.find(
                (t) => t.account_id === params[0] && t.provider === 'antigravity' && t.is_current === true
            );
            return { rows: row ? [cloneValue(row)] : [] };
        }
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
            if (norm.includes('allow_proxy_geo_mismatch = $9')) {
                row.allow_proxy_geo_mismatch = Boolean(params[8]);
                row.updated_at = params[9];
            } else if (norm.includes('allow_proxy_geo_mismatch = $10')) {
                row.updated_at = params[8];
                row.allow_proxy_geo_mismatch = Boolean(params[9]);
            } else {
                row.updated_at = params[8];
            }
            return { rows: [cloneValue(row)] };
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
        if (norm.startsWith('UPDATE vault.account_grants SET proxy_override_meta_json = $2')) {
            const row = state.account_grants.find((g) => g.id === params[0]);
            if (!row) return { rows: [] };
            row.proxy_override_meta_json = typeof params[1] === 'string' ? JSON.parse(params[1]) : cloneValue(params[1]);
            if (params.length >= 4) {
                row.proxy_override_updated_at = params[2];
                row.proxy_override_updated_by = params[3];
                row.updated_at = params[2];
            }
            return { rows: [cloneValue(row)] };
        }
        if (norm.startsWith('UPDATE vault.account_grants SET note = $2')) {
            const row = state.account_grants.find((g) => g.id === params[0]);
            if (!row) return { rows: [] };
            row.note = params[1] ?? null;
            row.updated_at = params[2];
            return { rows: [cloneValue(row)] };
        }
        if (norm.startsWith('INSERT INTO vault.account_grants (')) {
            const hasGeoCol = norm.includes('allow_proxy_geo_mismatch');
            const id = params[0];
            const userId = params[1];
            const usernameSnapshot = params[2];
            const accountId = params[3];
            const perms = params[4];
            const executionMode = params[5];
            const maxSessionMinutes = params[6];
            const expiresAt = params[7];
            const grantedBy = params[8];
            const note = params[9];
            let allowGeo = false;
            let nowIso = params[10];
            if (hasGeoCol) {
                if (typeof params[10] === 'boolean') {
                    allowGeo = params[10];
                    nowIso = params[11];
                } else {
                    nowIso = params[10];
                    allowGeo = Boolean(params[11]);
                }
            }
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
                allow_proxy_geo_mismatch: allowGeo,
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
            if (norm.includes('WHERE g.id = $1::uuid')) {
                const mustBeActive = norm.includes('g.revoked_at IS NULL');
                const g = state.account_grants.find(
                    (row) => row.id === params[0] && (!mustBeActive || row.revoked_at === null)
                );
                if (!g) return { rows: [] };
                const a = state.accounts.find((x) => x.id === g.account_id);
                if (!a) return { rows: [] };
                return {
                    rows: [{
                        ...cloneValue(g),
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
                        const hasPassword = state.account_credentials.some(
                            (c) => c.account_id === a.id && c.cred_type === 'password' && c.is_current === true
                        );
                        const hasTotp = state.account_credentials.some(
                            (c) =>
                                c.account_id === a.id &&
                                (c.cred_type === 'totp_secret' || c.cred_type === 'otpauth_uri') &&
                                c.is_current === true
                        );
                        const hasRefreshToken = state.account_oauth_tokens.some(
                            (t) => t.account_id === a.id && t.provider === 'antigravity' && t.is_current === true
                        );
                        const hasRecoveryPhone = Boolean(a.recovery_phone_enc);
                        return {
                            grant_id: g.id,
                            account_id: g.account_id,
                            perms: cloneValue(g.perms),
                            execution_mode: g.execution_mode,
                            max_session_minutes: g.max_session_minutes,
                            grant_expires_at: g.expires_at,
                            grant_note: g.note,
                            allow_proxy_geo_mismatch: Boolean(g.allow_proxy_geo_mismatch),
                            proxy_override_meta_json: cloneValue(g.proxy_override_meta_json),
                            proxy_override_updated_at: g.proxy_override_updated_at ?? null,
                            proxy_override_updated_by: g.proxy_override_updated_by ?? null,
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
                            exit_ip: a.exit_ip,
                            exit_country: a.exit_country,
                            exit_city: a.exit_city,
                            exit_org: a.exit_org,
                            has_password: hasPassword,
                            has_totp: hasTotp,
                            has_2fa: hasTotp,
                            has_refresh_token: hasRefreshToken,
                            has_rt: hasRefreshToken,
                            has_recovery_phone: hasRecoveryPhone,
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

        throw new Error(`Unhandled SQL in V4WorkspacePgSimulator: ${norm}`);
    }

    function cloneState(src) {
        return {
            tables: new Set(src.tables),
            v4Ready: src.v4Ready,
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
// Test Harness: Real Gateway + Real VaultStore + Real VaultStreamRunner + DI Probe & Browser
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

async function createCredProxyTestHarness({
    disableDirectEgress = false,
    allowPrivateProxyHosts = false,
    probeProxyImpl = null,
    rotateProxyImpl = null,
    resolveExitProxy = null,
    beforeBrowserLaunch = null
} = {}) {
    const tmpDir = makeTempDir('cfx-cp-');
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

    const pgSim = createV4WorkspacePgSimulator({ nowFn: () => clock.now() });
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
    const probeCalls = [];
    const rotateCalls = [];
    const timeline = [];
    const nextCookiesOnStop = new Map();

    // Dynamic probe map: key ("type://host:port" or "host:port" or "wireguard") -> result or fn
    const probeRules = new Map();
    const rotateRules = new Map();
    const effectiveRotateImpl = async (ipRotationUrl) => {
        rotateCalls.push(String(ipRotationUrl || ''));
        if (typeof rotateProxyImpl === 'function') {
            return rotateProxyImpl(ipRotationUrl);
        }
        const rule = rotateRules.get(ipRotationUrl) ?? rotateRules.get('*') ?? null;
        if (typeof rule === 'function') {
            return rule(ipRotationUrl);
        }
        if (rule) {
            return { rotatedAt: clock.now().toISOString(), ...cloneValue(rule) };
        }
        return {
            ok: true,
            status: 200,
            rotatedAt: clock.now().toISOString(),
            error: null
        };
    };
    const effectiveProbeImpl = async (proxy, opts = {}) => {
        probeCalls.push(cloneValue(proxy));
        if (typeof probeProxyImpl === 'function') {
            return probeProxyImpl(proxy, opts);
        }
        const keyFull = proxy?.host && proxy?.port ? `${proxy.type}://${proxy.host}:${proxy.port}` : String(proxy?.type || '');
        const keyHp = proxy?.host && proxy?.port ? `${proxy.host}:${proxy.port}` : '';
        const rule = probeRules.get(keyFull) ?? probeRules.get(keyHp) ?? probeRules.get(proxy?.type) ?? null;
        if (typeof rule === 'function') {
            return rule(proxy, opts);
        }
        if (rule) {
            return { checkedAt: clock.now().toISOString(), latencyMs: 42, ...cloneValue(rule) };
        }
        const baseProbe = {
            ok: true,
            ip: proxy?.host || '203.0.113.10',
            country: 'US',
            city: 'New York',
            region: 'NY',
            timezone: 'America/New_York',
            org: 'Test ISP',
            latencyMs: 35,
            checkedAt: clock.now().toISOString(),
            error: null
        };
        if (opts?.includeReputation) {
            baseProbe.reputation = {
                schemaVersion: 2,
                ip: baseProbe.ip,
                country: 'US',
                timezone: 'America/New_York',
                overallScore: 96,
                riskScore: 4,
                grade: 'A',
                recommendation: 'adopt',
                verdictLabelZh: '建议采用',
                verdictReasonZh: '原生住宅 IP · 0 欺诈风险',
                shortReasonZh: '原生住宅',
                sourcesAvailable: 6,
                checkedAt: baseProbe.checkedAt,
                flags: { isResidential: true, isDatacenter: false, isTor: false, isBlacklisted: false },
                providers: {
                    ippure: { status: 'ok', score: 98, summaryZh: '原生住宅 · 2% 风险', url: 'https://ippure.com/' },
                    scamalytics: { status: 'ok', score: 100, summaryZh: '欺诈分 0 / 100', url: `https://scamalytics.com/ip/${baseProbe.ip}` }
                }
            };
        }
        return baseProbe;
    };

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
            ctx: cloneValue(ctx),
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

    const origPushDeviceBundle = vaultStore.pushDeviceBundle.bind(vaultStore);
    const pushCalls = [];
    vaultStore.pushDeviceBundle = async (args) => {
        timeline.push(`vault:pushDeviceBundle:${args.deviceId}`);
        pushCalls.push(cloneValue(args));
        return origPushDeviceBundle(args);
    };

    const vaultStreamRunner = createVaultStreamRunner({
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
        launchBrowserImpl,
        resolveExitProxy,
        probeProxyImpl: effectiveProbeImpl,
        rotateProxyImpl: effectiveRotateImpl,
        allowPrivateProxyHosts,
        pathExistsImpl: () => false,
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
        probeProxyImpl: effectiveProbeImpl,
        rotateProxyImpl: effectiveRotateImpl,
        allowPrivateProxyHosts,
        backendRpc: async () => ({ ok: true })
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;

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

    async function seedVaultAccount({
        email,
        deviceId,
        password = `SynthPass!${deviceId}_Full99`,
        totpSecret = 'JBSWY3DPEHPK3PXP',
        refreshToken = `1//0gSynthRt_${deviceId}_FULL_UNMASKED`,
        recoveryPhone = '+14155550199',
        stage = 'ready',
        gmailOk = true,
        eligibility = 'ready',
        modelsCount = 14,
        exitSn = 'SN_CP_1',
        exitIp = '198.51.100.51',
        exitCountry = 'US',
        exitCity = 'New York',
        exitOrg = 'Verizon Fios',
        osName = 'windows',
        screen = { width: 1366, height: 768, devicePixelRatio: 1 },
        windowDim = [1366, 768],
        proxy = undefined,
        proxyPassword = `ORIG_PROXY_SECRET_${deviceId}`,
        timezoneId = 'America/New_York',
        locale = 'en-US',
        canvasSeed = 112233,
        loginCookieCount = 10
    }) {
        const otpauthUri = totpSecret
            ? `otpauth://totp/Google:${email}?secret=${totpSecret}&issuer=Google`
            : null;
        const ing = await vaultStore.ingestAccount({
            email,
            acctId: deviceId,
            credentials: {
                ...(password ? { password } : {}),
                ...(totpSecret ? { totpSecret } : {}),
                ...(otpauthUri ? { otpauthUri } : {}),
                via: 'chaos-seed'
            },
            ...(refreshToken
                ? {
                    oauthToken: {
                        provider: 'antigravity',
                        refreshToken,
                        accessToken: `ya29.synth_${deviceId}`,
                        eligibility,
                        projectId: `proj-${deviceId}`,
                        modelsCount
                    }
                }
                : {}),
            accountPatch: {
                stage,
                gmailOk,
                primaryDeviceId: deviceId,
                exitSn,
                exitIp,
                exitCountry,
                exitCity,
                exitOrg,
                ...(recoveryPhone ? { recoveryPhone } : {}),
                eligibility,
                modelsCount
            },
            machineId: 'seed-machine',
            actor: 'seed-admin'
        });

        const effectiveProxy = proxy === undefined
            ? { server: 'socks5://198.51.100.10:1080', username: `scanner+${exitSn}`, password: proxyPassword }
            : proxy;

        const profileSpec = makeSampleProfileSpecV2({
            deviceId,
            osName,
            screen,
            windowDim,
            proxy: effectiveProxy,
            timezoneId,
            locale,
            country: exitCountry,
            canvasSeed
        });
        const initialCookies = makeGoogleStorageState(loginCookieCount, `SEED_${deviceId}_`, clock.nowMs);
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
            actor: 'seed-admin',
            requireLease: false
        });

        return {
            accountId: ing.accountId,
            email,
            deviceId,
            password,
            totpSecret,
            otpauthUri,
            refreshToken,
            recoveryPhone,
            proxyPassword,
            profileSpec,
            identitySha256: computeProfileIdentitySha256(profileSpec)
        };
    }

    async function close() {
        await gateway.close();
        for (const r of rfbServers) {
            for (const s of [...r.sockets]) {
                try { s.destroy(); } catch {}
            }
            try { r.server.close(); } catch {}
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
        gateway,
        base,
        adminAuth,
        usedDisplays,
        spawnedProcesses,
        browserLaunches,
        probeCalls,
        probeRules,
        rotateCalls,
        rotateRules,
        pushCalls,
        timeline,
        nextCookiesOnStop,
        api,
        login,
        createMember,
        seedVaultAccount,
        close
    };
}

// ===========================================================================
// Test 1: Credential Reveal Isolation, Full Unmasked Data & Dual Audit
// ===========================================================================
test('1. Credential Reveal Isolation: list never leaks secrets, reveal returns full unmasked data + live TOTP, dual audit zero-secret, strict ACL/revocation/expiry/ban isolation', async () => {
    const h = await createCredProxyTestHarness();
    try {
        const memberA = await h.createMember('Member A Reveal');
        const memberB = await h.createMember('Member B Revoked/Expired');
        const memberC = await h.createMember('Member C Banned');
        const memberNoReveal = await h.createMember('Member D No Reveal Perm');

        const acc1 = await h.seedVaultAccount({
            email: 'reveal.one@example.test',
            deviceId: 'acct-rev000001',
            password: 'UltraSecret!Pass#2026_Unmasked',
            totpSecret: 'JBSWY3DPEHPK3PXP',
            refreshToken: '1//0gUltraSecretRT_Token_Value_XYZ987654',
            recoveryPhone: '+14155559876',
            proxyPassword: 'ORIG_PROXY_DO_NOT_LEAK_777'
        });
        const acc2 = await h.seedVaultAccount({
            email: 'reveal.two@example.test',
            deviceId: 'acct-rev000002',
            password: 'SecondAcctSecret!Pass_999',
            totpSecret: 'NB2HI4DTHIXS653XO4',
            refreshToken: '1//0gSecondAcctRT_999',
            recoveryPhone: '+13105551111'
        });
        const allSecrets = [
            acc1.password,
            acc1.totpSecret,
            acc1.otpauthUri,
            acc1.refreshToken,
            acc1.recoveryPhone,
            acc1.proxyPassword,
            acc2.password,
            acc2.totpSecret,
            acc2.refreshToken,
            acc2.recoveryPhone
        ];

        // Grant Account 1 to Member A (default perms MUST include reveal_credentials)
        const gA = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc1.accountId] }
        });
        assert.equal(gA.status, 200, `grant A failed: ${gA.text}`);
        assert.ok(gA.json.grants[0].perms.includes('reveal_credentials'), 'Default grant perms must include reveal_credentials');

        // 1a. Workspace list NEVER exposes plaintext secrets, only safe boolean availability flags
        const listRes = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.equal(listRes.status, 200, `list failed: ${listRes.text}`);
        assert.equal(listRes.json.items.length, 1);
        assertTextContainsNoSecrets(listRes.text, allSecrets, 'GET /api/workspaces/accounts');

        const item = listRes.json.items[0];
        assert.equal(item.email, acc1.email);
        assert.equal(item.hasPassword, true, 'List must return hasPassword=true');
        assert.equal(item.hasTotp, true, 'List must return hasTotp=true');
        assert.equal(item.hasRefreshToken, true, 'List must return hasRefreshToken=true');
        assert.equal(item.hasRecoveryPhone, true, 'List must return hasRecoveryPhone=true');
        for (const secretKey of ['password', 'totpSecret', 'totp_secret', 'otpauthUri', 'otpauth_uri', 'refreshToken', 'refresh_token', 'recoveryPhone', 'recovery_phone', 'proxyPassword']) {
            assert.equal(item[secretKey], undefined, `List item MUST NOT contain key "${secretKey}"`);
        }

        // 1b. Member A reveals each credential category -> FULL unmasked data + Cache-Control: no-store
        const revPass = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: memberA.cookie,
            body: { fields: ['password'], reason: 'login check' }
        });
        assert.equal(revPass.status, 200, `reveal password failed: ${revPass.text}`);
        assert.match(String(revPass.headers.get('cache-control') || ''), /no-store/i, 'Reveal must set Cache-Control: no-store');
        assert.equal(revPass.json.fields.password, acc1.password, 'Password must be FULL unmasked');
        assert.equal(revPass.json.fields.refresh_token, undefined, 'Must only return requested fields');

        const revTotp = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: memberA.cookie,
            body: { fields: ['totp_code'] }
        });
        assert.equal(revTotp.status, 200, `reveal totp_code failed: ${revTotp.text}`);
        assert.match(String(revTotp.headers.get('cache-control') || ''), /no-store/i);
        assert.match(String(revTotp.json.fields.totp_code || ''), /^\d{6}$/, 'totp_code must be a live 6-digit code');
        const remSec = revTotp.json.totpSecondsRemaining ?? revTotp.json.fields.totpSecondsRemaining;
        assert.ok(Number.isInteger(remSec) && remSec >= 1 && remSec <= 30, `totpSecondsRemaining must be 1..30, got ${remSec}`);

        const revSeed = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: memberA.cookie,
            body: { fields: ['totp_secret', 'otpauth_uri'] }
        });
        assert.equal(revSeed.status, 200, `reveal totp_secret/otpauth_uri failed: ${revSeed.text}`);
        assert.match(String(revSeed.headers.get('cache-control') || ''), /no-store/i);
        assert.equal(revSeed.json.fields.totp_secret, acc1.totpSecret, 'totp_secret must be FULL unmasked');
        assert.equal(revSeed.json.fields.otpauth_uri, acc1.otpauthUri, 'otpauth_uri must be FULL unmasked');

        const revRt = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: memberA.cookie,
            body: { fields: ['refresh_token'] }
        });
        assert.equal(revRt.status, 200, `reveal refresh_token failed: ${revRt.text}`);
        assert.match(String(revRt.headers.get('cache-control') || ''), /no-store/i);
        assert.equal(revRt.json.fields.refresh_token, acc1.refreshToken, 'refresh_token must be FULL unmasked');

        const revPhone = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: memberA.cookie,
            body: { fields: ['recovery_phone'] }
        });
        assert.equal(revPhone.status, 200, `reveal recovery_phone failed: ${revPhone.text}`);
        assert.match(String(revPhone.headers.get('cache-control') || ''), /no-store/i);
        assert.equal(revPhone.json.fields.recovery_phone, acc1.recoveryPhone, 'recovery_phone must be FULL unmasked');

        // Invalid fields rejected with 400 vault_invalid_input
        const badField1 = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: memberA.cookie,
            body: { fields: [] }
        });
        assert.equal(badField1.status, 400);
        assert.equal(badField1.json?.code, VAULT_ERROR_CODES.INVALID_INPUT);

        const badField2 = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: memberA.cookie,
            body: { fields: ['access_token'] }
        });
        assert.equal(badField2.status, 400);
        assert.equal(badField2.json?.code, VAULT_ERROR_CODES.INVALID_INPUT);

        // 1c. Dual Audit Verification (Vault audit_logs + Gateway cloudDb audit_logs), ZERO plaintext secrets!
        const vaultAudits = h.pgSim.getState().audit_logs.filter((a) => a.action === 'workspace.credentials.reveal');
        assert.ok(vaultAudits.length >= 5, `Expected >=5 Vault workspace.credentials.reveal audit entries, got ${vaultAudits.length}`);
        assertTextContainsNoSecrets(vaultAudits, allSecrets, 'Vault audit_logs');

        const gwAudits = h.gateway.cloudDb.listAudit({ limit: 200 }).filter((a) => a.action === 'workspace.credentials.reveal');
        assert.ok(gwAudits.length >= 5, `Expected >=5 Gateway authDb workspace.credentials.reveal audit entries, got ${gwAudits.length}`);
        assertTextContainsNoSecrets(gwAudits, allSecrets, 'Gateway authDb audit_logs');

        // 1d. Strict Isolation Matrix
        // Unassigned account -> 403
        const unassignedRes = await h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/reveal`, {
            cookie: memberA.cookie,
            body: { fields: ['password'] }
        });
        assert.equal(unassignedRes.status, 403, `Unassigned reveal must be 403, got ${unassignedRes.status}`);

        // Member calling admin/machine /api/v1/accounts/:id/credentials/reveal -> 403
        const v1Res = await h.api('POST', `/api/v1/accounts/${acc1.accountId}/credentials/reveal`, {
            cookie: memberA.cookie,
            body: { field: 'password' }
        });
        assert.equal(v1Res.status, 403, `Member calling /api/v1 reveal must be 403, got ${v1Res.status}`);

        // Grant without reveal_credentials perm -> 403
        const gNoRev = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberNoReveal.id, accountIds: [acc1.accountId], perms: ['view', 'launch_cloud'] }
        });
        assert.equal(gNoRev.status, 200);
        const noPermRes = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: memberNoReveal.cookie,
            body: { fields: ['password'] }
        });
        assert.equal(noPermRes.status, 403, `Grant without reveal_credentials perm must return 403, got ${noPermRes.status}`);

        // Revoked grant -> 403
        const gB = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberB.id, accountIds: [acc1.accountId] }
        });
        assert.equal(gB.status, 200);
        const revBefore = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: memberB.cookie,
            body: { fields: ['password'] }
        });
        assert.equal(revBefore.status, 200);
        const delGB = await h.api('DELETE', `/api/admin/account-grants/${gB.json.grants[0].id}`);
        assert.equal(delGB.status, 200);
        const revAfter = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: memberB.cookie,
            body: { fields: ['password'] }
        });
        assert.equal(revAfter.status, 403, `Revoked grant reveal must return 403, got ${revAfter.status}`);

        // Expired grant -> 410
        const expiresSoonIso = new Date(h.clock.nowMs + 30_000).toISOString();
        const gExp = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberB.id, accountIds: [acc2.accountId], expiresAt: expiresSoonIso }
        });
        assert.equal(gExp.status, 200);
        h.clock.advanceMs(60_000);
        const expRes = await h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/reveal`, {
            cookie: memberB.cookie,
            body: { fields: ['password'] }
        });
        assert.equal(expRes.status, 410, `Expired grant reveal must return 410, got ${expRes.status}`);

        // Disabled / banned member -> 401/403
        const gC = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberC.id, accountIds: [acc1.accountId] }
        });
        assert.equal(gC.status, 200);
        const banC = await h.api('PATCH', `/api/admin/users/${memberC.id}`, {
            body: { disabled: true }
        });
        assert.equal(banC.status, 200);
        const bannedRes = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
            cookie: memberC.cookie,
            body: { fields: ['password'] }
        });
        assert.ok([401, 403].includes(bannedRes.status), `Disabled member reveal must return 401/403, got ${bannedRes.status}`);
    } finally {
        await h.close();
    }
});

// ===========================================================================
// Test 2: Per-Grant Proxy Override Isolation, Encryption, Keep-Password, SSRF & Admin Clear
// ===========================================================================
test('2. Per-Grant Proxy Override Isolation: encrypted DB storage, keepExistingPassword, zero cross-member/cross-account bleed, SSRF blocklist, WireGuard validation, Admin view & clear', async () => {
    const h = await createCredProxyTestHarness();
    try {
        const memberA = await h.createMember('Member A Proxy');
        const memberB = await h.createMember('Member B Proxy');

        const acc1 = await h.seedVaultAccount({
            email: 'proxy.iso1@example.test',
            deviceId: 'acct-prx000001',
            exitSn: 'SN_PRX_1',
            exitIp: '198.51.100.11',
            exitCountry: 'US'
        });
        const acc2 = await h.seedVaultAccount({
            email: 'proxy.iso2@example.test',
            deviceId: 'acct-prx000002',
            exitSn: 'SN_PRX_2',
            exitIp: '198.51.100.12',
            exitCountry: 'US'
        });

        // Grant Account 1 to Member A & Member B; Account 2 only to Member A
        const gA1 = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc1.accountId, acc2.accountId] }
        });
        assert.equal(gA1.status, 200);
        const grantA1Id = gA1.json.grants.find((g) => g.accountId === acc1.accountId).id;

        const gB1 = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberB.id, accountIds: [acc1.accountId] }
        });
        assert.equal(gB1.status, 200);

        // 2a. Contract validation for socks5, http, https + WireGuard fail-closed + SSRF guard + URL redaction
        assert.deepEqual([...VAULT_PROXY_OVERRIDE_TYPES], ['socks5', 'http', 'https', 'wireguard']);
        assert.deepEqual([...VAULT_SUPPORTED_CLOUD_PROXY_TYPES], ['socks5', 'http', 'https']);
        for (const pType of ['socks5', 'http', 'https']) {
            const norm = normalizeAndValidateProxyOverride({
                type: pType,
                host: '203.0.113.20',
                port: 1080,
                username: 'usr_demo',
                password: 'SUPER_SECRET_OVERRIDE_PW_1',
                ipRotationUrl: 'https://rotate.example.com/hook?id=1&token=SECRET_Q_TOKEN',
                ipCheckUrl: 'https://ip.example.com/json',
                label: `test-${pType}`
            });
            assert.equal(norm.type, pType);
            const meta = buildSafeProxyOverrideMeta(
                norm,
                { ok: true, ip: '203.0.113.21', country: 'US' },
                {
                    lastRotatedAt: '2026-12-16T10:00:00.000Z',
                    lastRotationStatus: { ok: true, status: 200, rotatedAt: '2026-12-16T10:00:00.000Z', error: null }
                }
            );
            assertTextContainsNoSecrets(meta, ['SUPER_SECRET_OVERRIDE_PW_1'], `buildSafeProxyOverrideMeta(${pType})`);
            assert.equal(meta.hasPassword, true);
            assert.equal(meta.lastRotatedAt, '2026-12-16T10:00:00.000Z');
            assert.equal(meta.lastRotationStatus?.ok, true);
        }

        // redactUrlForAudit strips query tokens, userinfo, and hash fragments
        assert.equal(
            redactUrlForAudit('https://user:TOP_SECRET_PW@rotate.example.com:8443/api/v1/rotate?token=SECRET_API_KEY_999&slot=2#frag'),
            'https://rotate.example.com:8443/api/v1/rotate'
        );
        assertTextContainsNoSecrets(
            redactUrlForAudit('https://user:TOP_SECRET_PW@rotate.example.com/hook?key=NEVER_LEAK_ME'),
            ['TOP_SECRET_PW', 'NEVER_LEAK_ME'],
            'redactUrlForAudit'
        );

        // WireGuard MUST fail closed by default with 422 vault_wireguard_unsupported
        assert.throws(
            () => normalizeAndValidateProxyOverride({
                type: 'wireguard',
                wireguardConfig: makeValidWireguardConfig('203.0.113.77:51820', SAMPLE_WG_PRIVATE_KEY),
                label: 'wg-us'
            }),
            (err) => (err?.status === 422 || err?.statusCode === 422) && err?.code === VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED,
            'normalizeAndValidateProxyOverride({ type: "wireguard" }) must throw 422 vault_wireguard_unsupported by default'
        );

        // Explicit opt-in allowWireguard: true still validates WireGuard syntax safely
        const wgNorm = normalizeAndValidateProxyOverride({
            type: 'wireguard',
            wireguardConfig: makeValidWireguardConfig('203.0.113.77:51820', SAMPLE_WG_PRIVATE_KEY),
            label: 'wg-us'
        }, { allowWireguard: true });
        assert.equal(wgNorm.type, 'wireguard');
        assert.equal(wgNorm.host, '203.0.113.77');
        assert.equal(wgNorm.port, 51820);
        const wgMeta = buildSafeProxyOverrideMeta(wgNorm);
        assertTextContainsNoSecrets(wgMeta, [SAMPLE_WG_PRIVATE_KEY], 'buildSafeProxyOverrideMeta(wireguard)');
        assert.equal(wgMeta.hasWireguardConfig, true);

        // Invalid WireGuard config rejected when allowWireguard: true
        assert.throws(
            () => normalizeAndValidateProxyOverride(
                { type: 'wireguard', wireguardConfig: '[Interface]\nAddress = 10.0.0.2/32' },
                { allowWireguard: true }
            ),
            (err) => err?.code === VAULT_ERROR_CODES.PROXY_INVALID
        );

        // 2b. SSRF Protection via HTTP API (host, ipRotationUrl, ipCheckUrl, WireGuard Endpoint)
        const ssrfHosts = ['127.0.0.1', 'localhost', '::1', '169.254.169.254', '10.0.0.1', '192.168.1.1', '172.16.5.4', '0.0.0.0', 'meta.internal', 'printer.local'];
        for (const badHost of ssrfHosts) {
            const resHost = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
                cookie: memberA.cookie,
                body: { type: 'socks5', host: badHost, port: 1080 }
            });
            assert.equal(resHost.status, 400, `SSRF host "${badHost}" must return 400, got ${resHost.status}: ${resHost.text}`);
            assert.equal(resHost.json?.code, VAULT_ERROR_CODES.PROXY_INVALID, `SSRF host "${badHost}" code must be vault_proxy_invalid`);
        }

        const ssrfUrls = [
            'http://127.0.0.1:8080/rotate',
            'http://localhost/rotate',
            'http://[::1]/rotate',
            'http://169.254.169.254/latest/meta-data/',
            'http://10.0.0.1/api',
            'http://192.168.1.1/api',
            'file:///etc/passwd',
            'ftp://203.0.113.5/file'
        ];
        for (const badUrl of ssrfUrls) {
            const resRot = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
                cookie: memberA.cookie,
                body: { type: 'socks5', host: '203.0.113.30', port: 1080, ipRotationUrl: badUrl }
            });
            assert.equal(resRot.status, 400, `SSRF ipRotationUrl "${badUrl}" must return 400, got ${resRot.status}`);
            assert.equal(resRot.json?.code, VAULT_ERROR_CODES.PROXY_INVALID);

            const resChk = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
                cookie: memberA.cookie,
                body: { type: 'socks5', host: '203.0.113.30', port: 1080, ipCheckUrl: badUrl }
            });
            assert.equal(resChk.status, 400, `SSRF ipCheckUrl "${badUrl}" must return 400, got ${resChk.status}`);
            assert.equal(resChk.json?.code, VAULT_ERROR_CODES.PROXY_INVALID);
        }

        // WireGuard fail-closed on BOTH POST /proxy/test and PUT /proxy (422 vault_wireguard_unsupported, never saved, never probed)
        h.probeCalls.length = 0;
        const resWgTest = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/test`, {
            cookie: memberA.cookie,
            body: { type: 'wireguard', wireguardConfig: makeValidWireguardConfig('203.0.113.77:51820', SAMPLE_WG_PRIVATE_KEY) }
        });
        assert.equal(resWgTest.status, 422, `WireGuard POST /proxy/test must return 422, got ${resWgTest.status}: ${resWgTest.text}`);
        assert.equal(resWgTest.json?.code, VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED);
        assert.equal(h.probeCalls.length, 0, 'WireGuard /proxy/test must fail closed before calling probeProxyImpl');
        assertTextContainsNoSecrets(resWgTest.text, [SAMPLE_WG_PRIVATE_KEY], 'WireGuard /proxy/test error');

        const resWgPut = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'wireguard', wireguardConfig: makeValidWireguardConfig('203.0.113.77:51820', SAMPLE_WG_PRIVATE_KEY) }
        });
        assert.equal(resWgPut.status, 422, `WireGuard PUT /proxy must return 422, got ${resWgPut.status}: ${resWgPut.text}`);
        assert.equal(resWgPut.json?.code, VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED);
        assert.equal(h.probeCalls.length, 0, 'WireGuard PUT /proxy must fail closed before calling probeProxyImpl');
        assert.equal(
            await h.vaultStore.getGrantProxyOverrideDecrypted({ userId: memberA.id, accountId: acc1.accountId }),
            null,
            'WireGuard proxy MUST NEVER be persisted'
        );

        const resWgSsrf = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'wireguard', wireguardConfig: makeValidWireguardConfig('169.254.169.254:51820') }
        });
        assert.equal(resWgSsrf.status, 422);
        assert.equal(resWgSsrf.json?.code, VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED);

        // 2c. Member A saves socks5 override on Account 1 -> encrypted in DB, zero plaintext secrets anywhere
        const overrideSecretPw = 'MY_GRANT_ONLY_PROXY_PASS_XYZ_888';
        h.probeRules.set('socks5://203.0.113.40:1080', {
            ok: true,
            ip: '203.0.113.41',
            country: 'US',
            city: 'Miami',
            region: 'FL',
            timezone: 'America/New_York',
            org: 'Override Carrier'
        });

        const saveRes = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: {
                type: 'socks5',
                host: '203.0.113.40',
                port: 1080,
                username: 'memberA_user',
                password: overrideSecretPw,
                ipRotationUrl: 'https://rotate.example.com/a1',
                ipCheckUrl: 'https://check.example.com/ip',
                label: 'Member A US Socks5'
            }
        });
        assert.equal(saveRes.status, 200, `PUT /proxy failed: ${saveRes.text}`);
        assertTextContainsNoSecrets(saveRes.text, [overrideSecretPw], 'PUT /proxy response');
        assert.equal(saveRes.json.proxyOverride.type, 'socks5');
        assert.equal(saveRes.json.proxyOverride.host, '203.0.113.40');
        assert.equal(saveRes.json.proxyOverride.port, 1080);
        assert.equal(saveRes.json.proxyOverride.hasPassword, true);

        // Inspect raw PG DB row directly -> proxy_override_enc MUST be encrypted Buffer without plaintext secret!
        const rawGrantA1 = h.pgSim.getState().account_grants.find((g) => g.id === grantA1Id);
        assert.ok(Buffer.isBuffer(rawGrantA1.proxy_override_enc) && rawGrantA1.proxy_override_enc.length > 32, 'proxy_override_enc must be a non-empty encrypted Buffer');
        assert.equal(rawGrantA1.proxy_override_enc.includes(Buffer.from(overrideSecretPw, 'utf8')), false, 'Raw encrypted Buffer MUST NOT contain plaintext password');
        assertTextContainsNoSecrets(rawGrantA1.proxy_override_meta_json, [overrideSecretPw], 'raw proxy_override_meta_json');

        // 2d. keepExistingPassword: true preserves existing password when updating port & ipRotationUrl
        h.probeRules.set('socks5://203.0.113.40:2080', {
            ok: true,
            ip: '203.0.113.42',
            country: 'US',
            city: 'Dallas',
            region: 'TX',
            timezone: 'America/Chicago',
            org: 'Override Carrier 2'
        });
        h.probeCalls.length = 0;
        const updateRes = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: {
                type: 'socks5',
                host: '203.0.113.40',
                port: 2080,
                username: 'memberA_user',
                keepExistingPassword: true,
                ipRotationUrl: 'https://rotate.example.com/a1-v2',
                label: 'Member A US Socks5 v2'
            }
        });
        assert.equal(updateRes.status, 200, `keepExistingPassword update failed: ${updateRes.text}`);
        assertTextContainsNoSecrets(updateRes.text, [overrideSecretPw], 'keepExistingPassword response');
        assert.equal(h.probeCalls.length, 1, 'Update must probe proxy with preserved password');
        assert.equal(h.probeCalls[0].password, overrideSecretPw, 'keepExistingPassword must preserve original password during probe');
        const decryptedAfterUpdate = await h.vaultStore.getGrantProxyOverrideDecrypted({
            userId: memberA.id,
            accountId: acc1.accountId
        });
        assert.equal(decryptedAfterUpdate.proxy.password, overrideSecretPw, 'keepExistingPassword must preserve original password in DB');
        assert.equal(decryptedAfterUpdate.proxy.port, 2080);
        assert.equal(decryptedAfterUpdate.proxy.ipRotationUrl, 'https://rotate.example.com/a1-v2');

        // Also test HTTP and HTTPS save paths
        h.probeRules.set('https://203.0.113.45:8443', { ok: true, ip: '203.0.113.46', country: 'US', city: 'New York' });
        const httpsRes = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'https', host: '203.0.113.45', port: 8443, username: 'u2', password: 'HTTPS_SECRET_PW_2' }
        });
        assert.equal(httpsRes.status, 200, `HTTPS save failed: ${httpsRes.text}`);
        assertTextContainsNoSecrets(httpsRes.text, ['HTTPS_SECRET_PW_2'], 'HTTPS save response');

        // 2e. Zero Cross-Member / Zero Cross-Account Bleed
        // Member B on Account 1 -> still inherits account default exit (proxyOverride === null)
        const listB = await h.api('GET', '/api/workspaces/accounts', { cookie: memberB.cookie });
        assert.equal(listB.status, 200);
        assert.equal(listB.json.items.length, 1);
        assert.equal(listB.json.items[0].accountId, acc1.accountId);
        assert.equal(listB.json.items[0].proxyOverride, null, 'Member B on Account 1 MUST NOT see Member A proxy override');
        assertTextContainsNoSecrets(listB.text, [overrideSecretPw, 'HTTPS_SECRET_PW_2'], 'Member B workspace list');

        // Member A on Account 2 -> still inherits account default exit (proxyOverride === null)
        const listA = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.equal(listA.status, 200);
        const itemA1 = listA.json.items.find((i) => i.accountId === acc1.accountId);
        const itemA2 = listA.json.items.find((i) => i.accountId === acc2.accountId);
        assert.ok(itemA1.proxyOverride && itemA1.proxyOverride.host === '203.0.113.45');
        assert.equal(itemA2.proxyOverride, null, 'Member A Account 2 MUST NOT inherit Account 1 proxy override');
        assertTextContainsNoSecrets(listA.text, [overrideSecretPw, 'HTTPS_SECRET_PW_2'], 'Member A workspace list');

        // Admin launching Account 1 remains unaffected (uses account default exit, NOT Member A override)
        const adminLaunch = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: h.adminAuth.cookie,
            body: {}
        });
        assert.equal(adminLaunch.status, 200, `Admin launch failed: ${adminLaunch.text}`);
        const adminLaunchRec = h.browserLaunches[h.browserLaunches.length - 1];
        const adminProxyStr = typeof adminLaunchRec.ctx.proxy === 'string'
            ? adminLaunchRec.ctx.proxy
            : JSON.stringify(adminLaunchRec.ctx.proxy || '');
        assert.equal(adminProxyStr.includes('203.0.113.45'), false, 'Admin launch MUST NOT use Member A per-grant proxy override');
        await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/stop`, { cookie: h.adminAuth.cookie, body: {} });
        assertZeroLeaks(h, 'Test 2 admin launch stop');

        // 2f. Cross-member tampering: Member B cannot test/set/delete proxy on Member A's unassigned Account 2 -> 403
        const tamperTest = await h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/proxy/test`, {
            cookie: memberB.cookie,
            body: { type: 'socks5', host: '203.0.113.40', port: 1080 }
        });
        assert.equal(tamperTest.status, 403, `Cross-member proxy/test must be 403, got ${tamperTest.status}`);

        const tamperPut = await h.api('PUT', `/api/workspaces/accounts/${acc2.accountId}/proxy`, {
            cookie: memberB.cookie,
            body: { type: 'socks5', host: '203.0.113.40', port: 1080 }
        });
        assert.equal(tamperPut.status, 403, `Cross-member PUT /proxy must be 403, got ${tamperPut.status}`);

        const tamperDel = await h.api('DELETE', `/api/workspaces/accounts/${acc2.accountId}/proxy`, {
            cookie: memberB.cookie
        });
        assert.equal(tamperDel.status, 403, `Cross-member DELETE /proxy must be 403, got ${tamperDel.status}`);

        // 2f-bis. Subaccount per-grant remark (POST /api/workspaces/accounts/:accountId/note):
        //   - Assigned memberA can add/update/clear note on acc1 without affecting memberB's grant on acc1
        //   - Unassigned memberB cannot modify note on acc2 -> 403
        //   - Admin re-granting without explicit `note` preserves memberA's remark
        const setNoteA = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/note`, {
            cookie: memberA.cookie,
            body: { note: '康师傅备注：Claude Max 已开通' }
        });
        assert.equal(setNoteA.status, 200, `Member A note save failed: ${setNoteA.text}`);
        assert.equal(setNoteA.json.grantNote, '康师傅备注：Claude Max 已开通');

        const tamperNoteB = await h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/note`, {
            cookie: memberB.cookie,
            body: { note: '越权备注' }
        });
        assert.equal(tamperNoteB.status, 403, `Cross-member note tamper must be 403, got ${tamperNoteB.status}`);

        const listAfterNoteA = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.equal(listAfterNoteA.json.items.find((i) => i.accountId === acc1.accountId)?.grantNote, '康师傅备注：Claude Max 已开通');

        const listAfterNoteB = await h.api('GET', '/api/workspaces/accounts', { cookie: memberB.cookie });
        assert.notEqual(listAfterNoteB.json.items[0]?.grantNote, '康师傅备注：Claude Max 已开通', 'Per-grant note MUST NOT bleed across members');

        // Re-granting memberA without explicit `note` field preserves memberA's saved remark
        const regrantPreserve = await h.api('POST', '/api/admin/account-grants', {
            body: {
                userId: memberA.id,
                accountIds: [acc1.accountId],
                perms: ['view', 'launch_cloud', 'reveal_credentials'],
                maxSessionMinutes: 180
            }
        });
        assert.equal(regrantPreserve.status, 200);
        const listAfterRegrant = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.equal(
            listAfterRegrant.json.items.find((i) => i.accountId === acc1.accountId)?.grantNote,
            '康师傅备注：Claude Max 已开通',
            'Admin re-grant omitting note MUST preserve existing user remark'
        );

        // 2g. Admin views non-secret summary via GET /api/admin/account-grants & clears via DELETE /api/admin/account-grants/:grantId/proxy
        const adminGrantsRes = await h.api('GET', `/api/admin/account-grants?userId=${encodeURIComponent(memberA.id)}`);
        assert.equal(adminGrantsRes.status, 200);
        assertTextContainsNoSecrets(adminGrantsRes.text, [overrideSecretPw, 'HTTPS_SECRET_PW_2'], 'GET /api/admin/account-grants');
        const adminGrantA1 = adminGrantsRes.json.grants.find((g) => g.id === grantA1Id);
        assert.ok(adminGrantA1.proxyOverride, 'Admin must see non-secret proxyOverride summary');
        assert.equal(adminGrantA1.proxyOverride.host, '203.0.113.45');
        assert.equal(adminGrantA1.proxyOverride.password, undefined);

        const adminClearRes = await h.api('DELETE', `/api/admin/account-grants/${grantA1Id}/proxy`);
        assert.equal(adminClearRes.status, 200, `Admin clear proxy failed: ${adminClearRes.text}`);
        assert.equal(adminClearRes.json.cleared, true);

        const rawAfterClear = h.pgSim.getState().account_grants.find((g) => g.id === grantA1Id);
        assert.equal(rawAfterClear.proxy_override_enc, null);
        assert.equal(rawAfterClear.proxy_override_meta_json, null);
        assert.equal(rawAfterClear.proxy_override_kek_version, null);
        assert.equal(rawAfterClear.proxy_override_updated_at, null);
        assert.equal(rawAfterClear.proxy_override_updated_by, null);

        // Verify Vault + Gateway audit logs recorded set & clear with ZERO secrets
        const vaultSetAudits = h.pgSim.getState().audit_logs.filter((a) => a.action === 'grant.proxy_override.set');
        const vaultClrAudits = h.pgSim.getState().audit_logs.filter((a) => a.action === 'grant.proxy_override.clear');
        assert.ok(vaultSetAudits.length >= 2, 'Vault audit must log grant.proxy_override.set');
        assert.ok(vaultClrAudits.length >= 1, 'Vault audit must log grant.proxy_override.clear');
        assertTextContainsNoSecrets(h.pgSim.getState().audit_logs, [overrideSecretPw, 'HTTPS_SECRET_PW_2'], 'Vault audit_logs');
        assertTextContainsNoSecrets(h.gateway.cloudDb.listAudit({ limit: 200 }), [overrideSecretPw, 'HTTPS_SECRET_PW_2'], 'Gateway audit_logs');
    } finally {
        await h.close();
    }
});

// ===========================================================================
// Test 3: Original Tunnel Offline -> Launch via Grant Proxy Override + Fail-Closed Probes & Geo
// ===========================================================================
test('3. Original Tunnel Offline: default launch fails closed 409, reachable override succeeds with exit-ip/proxy-endpoint leases & frozen ProfileSpecV2, unreachable/geo-mismatch fail closed with zero leaks', async () => {
    const h = await createCredProxyTestHarness({
        disableDirectEgress: true,
        // Simulate completely offline original tunnel (SN missing from tunnels.json, proxy: null)
        resolveExitProxy: ({ account }) => ({
            proxy: null,
            exitSn: account?.exitSn || 'SN_OFFLINE_DEAD_99',
            exitIp: null
        })
    });
    try {
        const memberA = await h.createMember('Member A OfflineTunnel');
        const acc = await h.seedVaultAccount({
            email: 'offline.tunnel@example.test',
            deviceId: 'acct-off000001',
            exitSn: 'SN_OFFLINE_DEAD_99',
            exitIp: null,
            exitCountry: 'US',
            exitCity: 'New York',
            timezoneId: 'America/New_York',
            locale: 'en-US',
            screen: { width: 1366, height: 768, devicePixelRatio: 1 },
            windowDim: [1366, 768],
            proxy: null
        });

        const gRes = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc.accountId] }
        });
        assert.equal(gRes.status, 200);

        // 3a. Launching without override fails closed (409 vault_proxy_required)
        const noOverrideLaunch = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(noOverrideLaunch.status, 409, `Offline tunnel without override must fail 409, got ${noOverrideLaunch.status}: ${noOverrideLaunch.text}`);
        assert.equal(noOverrideLaunch.json?.code, 'vault_proxy_required');
        assertZeroLeaks(h, 'Test 3a offline fail-closed');

        // 3b. Unreachable proxy on PUT /proxy -> fails closed 422 vault_proxy_unreachable and NOT saved
        h.probeRules.set('socks5://203.0.113.200:1080', {
            ok: false,
            ip: null,
            country: null,
            error: 'ECONNREFUSED 203.0.113.200:1080'
        });
        const badSave = await h.api('PUT', `/api/workspaces/accounts/${acc.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'socks5', host: '203.0.113.200', port: 1080, username: 'u', password: 'p' }
        });
        assert.equal(badSave.status, 422, `Unreachable proxy PUT must fail 422, got ${badSave.status}: ${badSave.text}`);
        assert.equal(badSave.json?.code, VAULT_ERROR_CODES.PROXY_UNREACHABLE);
        const decCheck = await h.vaultStore.getGrantProxyOverrideDecrypted({ userId: memberA.id, accountId: acc.accountId });
        assert.equal(decCheck, null, 'Unreachable proxy MUST NOT be persisted');

        // 3c. Save reachable same-country (US) override proxy -> launch SUCCEEDS!
        h.probeRules.set('socks5://203.0.113.50:1080', {
            ok: true,
            ip: '203.0.113.55',
            country: 'US',
            city: 'New York',
            region: 'NY',
            timezone: 'America/New_York',
            org: 'Clean US ISP'
        });
        const saveOk = await h.api('PUT', `/api/workspaces/accounts/${acc.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'socks5', host: '203.0.113.50', port: 1080, username: 'us_user', password: 'US_PROXY_PASS_55' }
        });
        assert.equal(saveOk.status, 200, `Reachable US override PUT failed: ${saveOk.text}`);

        const launchOk = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchOk.status, 200, `Launch via grant proxy override failed: ${launchOk.text}`);

        // Verify browser received override proxy and immutable ProfileSpecV2 fields stayed 100% frozen
        const rec = h.browserLaunches[h.browserLaunches.length - 1];
        const proxyStr = typeof rec.ctx.proxy === 'string' ? rec.ctx.proxy : JSON.stringify(rec.ctx.proxy || '');
        assert.ok(proxyStr.includes('203.0.113.50') && proxyStr.includes('1080'), `Browser must receive override proxy, got: ${proxyStr}`);
        assert.equal(rec.profileJsonAtLaunch.immutable?.timezoneId || rec.profileJsonAtLaunch.resolvedTimezoneId, 'America/New_York');
        assert.equal(rec.profileJsonAtLaunch.immutable?.locale || rec.profileJsonAtLaunch.resolvedLocale, 'en-US');
        assert.deepEqual(rec.profileJsonAtLaunch.immutable?.screen || rec.profileJsonAtLaunch.screen, { width: 1366, height: 768, devicePixelRatio: 1 });
        assert.equal(computeProfileIdentitySha256(rec.profileJsonAtLaunch), acc.identitySha256, 'ProfileSpecV2 identity_sha256 MUST stay identical');

        // Verify PG resource_leases acquired exit-ip + proxy-endpoint, NOT offline tunnel:<old_sn>
        const activeResKeys = h.pgSim.getState().resource_leases
            .filter((r) => Date.parse(r.expires_at) > h.clock.nowMs)
            .map((r) => r.resource_key);
        assert.ok(activeResKeys.includes('exit-ip:203.0.113.55'), `Expected exit-ip:203.0.113.55 in ${JSON.stringify(activeResKeys)}`);
        assert.ok(activeResKeys.includes('proxy-endpoint:socks5://203.0.113.50:1080'), `Expected proxy-endpoint in ${JSON.stringify(activeResKeys)}`);
        assert.equal(activeResKeys.includes('tunnel:SN_OFFLINE_DEAD_99'), false, 'MUST NOT lock offline original tunnel');

        const stop1 = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/stop`, { cookie: memberA.cookie, body: {} });
        assert.equal(stop1.status, 200);
        assertZeroLeaks(h, 'Test 3c override launch stop');

        // 3d. Previously saved proxy goes offline before launch -> 422 vault_proxy_unreachable, ZERO leaks!
        h.probeRules.set('socks5://203.0.113.50:1080', {
            ok: false,
            ip: null,
            country: null,
            error: 'ETIMEDOUT'
        });
        const launchDead = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchDead.status, 422, `Offline saved proxy launch must fail 422, got ${launchDead.status}: ${launchDead.text}`);
        assert.equal(launchDead.json?.code, VAULT_ERROR_CODES.PROXY_UNREACHABLE);
        assertZeroLeaks(h, 'Test 3d offline saved proxy rollback');

        // 3e. Cross-country mismatch (account US, proxy probes DE) -> fail closed 409 vault_proxy_geo_mismatch on BOTH save and launch!
        h.probeRules.set('http://203.0.113.60:8080', {
            ok: true,
            ip: '203.0.113.66',
            country: 'DE',
            city: 'Frankfurt',
            region: 'HE',
            timezone: 'Europe/Berlin',
            org: 'German Fiber'
        });
        const testGeoRes = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/proxy/test`, {
            cookie: memberA.cookie,
            body: { type: 'http', host: '203.0.113.60', port: 8080 }
        });
        assert.equal(testGeoRes.status, 200);
        assert.equal(testGeoRes.json.ok, true);
        assert.equal(testGeoRes.json.geoCompatible, false, 'proxy/test must report geoCompatible=false for US vs DE');
        assert.equal(testGeoRes.json.expectedCountry, 'US');

        const saveGeoFail = await h.api('PUT', `/api/workspaces/accounts/${acc.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'http', host: '203.0.113.60', port: 8080 }
        });
        assert.equal(saveGeoFail.status, 409, `Cross-country PUT must fail 409, got ${saveGeoFail.status}: ${saveGeoFail.text}`);
        assert.equal(saveGeoFail.json?.code, VAULT_ERROR_CODES.PROXY_GEO_MISMATCH);

        // Also simulate previously saved US proxy drifting to DE at launch time -> 409 vault_proxy_geo_mismatch, zero leaks!
        h.probeRules.set('socks5://203.0.113.50:1080', {
            ok: true,
            ip: '203.0.113.67',
            country: 'DE',
            city: 'Munich',
            timezone: 'Europe/Berlin'
        });
        const launchGeoFail = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchGeoFail.status, 409, `Geo-drifted saved proxy launch must fail 409, got ${launchGeoFail.status}: ${launchGeoFail.text}`);
        assert.equal(launchGeoFail.json?.code, VAULT_ERROR_CODES.PROXY_GEO_MISMATCH);
        assertZeroLeaks(h, 'Test 3e geo-drift launch fail-closed');

        // 3f. Admin explicitly grants allowProxyGeoMismatch: true -> save & launch SUCCEED, ProfileSpecV2 still frozen!
        const gAllowGeo = await h.api('POST', '/api/admin/account-grants', {
            body: {
                userId: memberA.id,
                accountIds: [acc.accountId],
                allowProxyGeoMismatch: true
            }
        });
        assert.equal(gAllowGeo.status, 200, `grant allowProxyGeoMismatch failed: ${gAllowGeo.text}`);
        assert.equal(gAllowGeo.json.grants[0].allowProxyGeoMismatch, true);

        const saveGeoOk = await h.api('PUT', `/api/workspaces/accounts/${acc.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'http', host: '203.0.113.60', port: 8080 }
        });
        assert.equal(saveGeoOk.status, 200, `Cross-country PUT with allowProxyGeoMismatch=true failed: ${saveGeoOk.text}`);

        const launchGeoOk = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchGeoOk.status, 200, `Cross-country launch with allowProxyGeoMismatch=true failed: ${launchGeoOk.text}`);
        const recGeo = h.browserLaunches[h.browserLaunches.length - 1];
        assert.equal(recGeo.profileJsonAtLaunch.immutable?.timezoneId || recGeo.profileJsonAtLaunch.resolvedTimezoneId, 'America/New_York', 'ProfileSpecV2 timezoneId MUST remain frozen even with DE proxy');
        assert.equal(recGeo.profileJsonAtLaunch.immutable?.locale || recGeo.profileJsonAtLaunch.resolvedLocale, 'en-US', 'ProfileSpecV2 locale MUST remain frozen even with DE proxy');
        assert.equal(computeProfileIdentitySha256(recGeo.profileJsonAtLaunch), acc.identitySha256, 'ProfileSpecV2 identity_sha256 MUST stay frozen');

        const stop2 = await h.api('POST', `/api/workspaces/accounts/${acc.accountId}/stop`, { cookie: memberA.cookie, body: {} });
        assert.equal(stop2.status, 200);
        assertZeroLeaks(h, 'Test 3f allowProxyGeoMismatch stop');
    } finally {
        await h.close();
    }
});

// ===========================================================================
// Test 4: Running-Session Immutability + Concurrent Exit-IP Collision + Reveal/Launch/Revoke Chaos Storm
// ===========================================================================
test('4. Chaos: starting/running proxy immutability (409), graceful stop -> update -> relaunch, concurrent exit-IP collision rollback, and reveal+launch+revoke storm', async () => {
    const rng = createSeededRng(CHAOS_SEED ^ 0x4444);

    // 4a + 4b: Starting-state & running-state immutability + graceful stop -> update -> relaunch
    let releaseStartGate = null;
    let startGatePromise = null;
    let onStartEntered = null;
    let startEnteredPromise = null;

    const h = await createCredProxyTestHarness({
        disableDirectEgress: true,
        resolveExitProxy: () => ({ proxy: null, exitSn: 'SN_DEAD_4', exitIp: null }),
        beforeBrowserLaunch: async () => {
            if (onStartEntered) {
                onStartEntered();
                onStartEntered = null;
            }
            if (startGatePromise) {
                await startGatePromise;
            }
        }
    });

    try {
        const memberA = await h.createMember('Member A Chaos4');
        const memberB = await h.createMember('Member B Chaos4');

        const acc1 = await h.seedVaultAccount({
            email: 'chaos4.one@example.test',
            deviceId: 'acct-ch4000001',
            exitSn: 'SN_DEAD_4A',
            exitIp: null,
            exitCountry: 'US',
            proxy: null,
            loginCookieCount: 8
        });
        const acc2 = await h.seedVaultAccount({
            email: 'chaos4.two@example.test',
            deviceId: 'acct-ch4000002',
            exitSn: 'SN_DEAD_4B',
            exitIp: null,
            exitCountry: 'US',
            proxy: null,
            loginCookieCount: 8
        });

        const gA = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc1.accountId] }
        });
        const grantAId = gA.json.grants[0].id;
        await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberB.id, accountIds: [acc2.accountId] }
        });

        // Save initial proxy v1 for Member A
        h.probeRules.set('socks5://203.0.113.70:1080', { ok: true, ip: '203.0.113.71', country: 'US', city: 'Seattle' });
        h.probeRules.set('http://203.0.113.80:8080', { ok: true, ip: '203.0.113.88', country: 'US', city: 'Boston' });
        assert.equal((await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'socks5', host: '203.0.113.70', port: 1080, username: 'u1', password: 'pw1' }
        })).status, 200);

        // Hold launch mid-start to verify starting-state immutability!
        startEnteredPromise = new Promise((r) => { onStartEntered = r; });
        startGatePromise = new Promise((r) => { releaseStartGate = r; });

        const launchPromise = h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        await startEnteredPromise;

        // While STARTING: Member PUT, Member DELETE, Admin DELETE ALL return 409 vault_session_running
        const putStarting = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'http', host: '203.0.113.80', port: 8080 }
        });
        assert.equal(putStarting.status, 409, `Starting PUT /proxy must be 409, got ${putStarting.status}`);
        assert.equal(putStarting.json?.code, VAULT_ERROR_CODES.SESSION_RUNNING);

        const delStarting = await h.api('DELETE', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie
        });
        assert.equal(delStarting.status, 409, `Starting DELETE /proxy must be 409, got ${delStarting.status}`);
        assert.equal(delStarting.json?.code, VAULT_ERROR_CODES.SESSION_RUNNING);

        const adminDelStarting = await h.api('DELETE', `/api/admin/account-grants/${grantAId}/proxy`);
        assert.equal(adminDelStarting.status, 409, `Starting Admin DELETE /proxy must be 409, got ${adminDelStarting.status}`);
        assert.equal(adminDelStarting.json?.code, VAULT_ERROR_CODES.SESSION_RUNNING);

        // Release start gate -> session enters RUNNING
        releaseStartGate();
        startGatePromise = null;
        const launchRes1 = await launchPromise;
        assert.equal(launchRes1.status, 200, `Launch 1 failed: ${launchRes1.text}`);

        // While RUNNING: Member PUT, Member DELETE, Admin DELETE ALL return 409 vault_session_running
        const putRunning = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'http', host: '203.0.113.80', port: 8080 }
        });
        assert.equal(putRunning.status, 409);
        assert.equal(putRunning.json?.code, VAULT_ERROR_CODES.SESSION_RUNNING);

        const delRunning = await h.api('DELETE', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie
        });
        assert.equal(delRunning.status, 409);
        assert.equal(delRunning.json?.code, VAULT_ERROR_CODES.SESSION_RUNNING);

        const adminDelRunning = await h.api('DELETE', `/api/admin/account-grants/${grantAId}/proxy`);
        assert.equal(adminDelRunning.status, 409);
        assert.equal(adminDelRunning.json?.code, VAULT_ERROR_CODES.SESSION_RUNNING);

        // Graceful stop flushes fresh cookies with leaseToken + fencingToken and preserves/upgrades good_snapshot_id
        const sess1 = h.vaultStreamRunner.getSession(acc1.accountId);
        const expectedLeaseToken = sess1.leaseToken;
        const expectedFencingToken = sess1.fencingToken;
        h.nextCookiesOnStop.set(acc1.accountId, () => makeGoogleStorageState(11, 'GRACEFUL_STOP_V1_', h.clock.nowMs));

        const stopRes1 = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/stop`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(stopRes1.status, 200);
        const lastPush = h.pushCalls[h.pushCalls.length - 1];
        assert.equal(lastPush.leaseToken, expectedLeaseToken);
        assert.equal(lastPush.fencingToken, expectedFencingToken);
        assert.equal(lastPush.requireLease, true);
        const pulled1 = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc1.accountId, deviceId: acc1.deviceId });
        assert.equal(pulled1.goodCookieCount, 11, 'good_snapshot_id must be preserved/upgraded on graceful stop');
        assertZeroLeaks(h, 'Test 4a graceful stop');

        // After graceful stop: Member A updates proxy to v2 -> succeeds -> next launch uses v2!
        const putAfterStop = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'http', host: '203.0.113.80', port: 8080, username: 'u2', password: 'pw2' }
        });
        assert.equal(putAfterStop.status, 200, `Update after stop failed: ${putAfterStop.text}`);

        const launchRes2 = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchRes2.status, 200, `Relaunch with v2 proxy failed: ${launchRes2.text}`);
        const rec2 = h.browserLaunches[h.browserLaunches.length - 1];
        const proxyStr2 = typeof rec2.ctx.proxy === 'string' ? rec2.ctx.proxy : JSON.stringify(rec2.ctx.proxy || '');
        assert.ok(proxyStr2.includes('203.0.113.80') && proxyStr2.includes('8080'), `Next launch MUST use updated proxy v2, got: ${proxyStr2}`);
        await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/stop`, { cookie: memberA.cookie, body: {} });
        assertZeroLeaks(h, 'Test 4b relaunch v2 stop');

        // 4c. Concurrency Storm: 2 accounts/members concurrently launching with SAME override exit IP!
        const sharedExitIp = '203.0.113.99';
        h.probeRules.set('socks5://203.0.113.91:1080', { ok: true, ip: sharedExitIp, country: 'US', city: 'Austin' });
        h.probeRules.set('socks5://203.0.113.92:1080', { ok: true, ip: sharedExitIp, country: 'US', city: 'Austin' });

        assert.equal((await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'socks5', host: '203.0.113.91', port: 1080 }
        })).status, 200);
        assert.equal((await h.api('PUT', `/api/workspaces/accounts/${acc2.accountId}/proxy`, {
            cookie: memberB.cookie,
            body: { type: 'socks5', host: '203.0.113.92', port: 1080 }
        })).status, 200);

        const [raceA, raceB] = await Promise.all([
            h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, { cookie: memberA.cookie, body: {} }),
            h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/launch`, { cookie: memberB.cookie, body: {} })
        ]);
        const statuses = [raceA.status, raceB.status].sort((x, y) => x - y);
        assert.deepEqual(statuses, [200, 409], `Concurrent same-exit-IP launches must yield [200, 409], got ${JSON.stringify(statuses)}`);

        const loser = raceA.status === 409 ? raceA : raceB;
        const winnerAcctId = raceA.status === 200 ? acc1.accountId : acc2.accountId;
        const loserAcctId = raceA.status === 409 ? acc1.accountId : acc2.accountId;
        const winnerCookie = raceA.status === 200 ? memberA.cookie : memberB.cookie;

        assert.equal(loser.json?.code, VAULT_ERROR_CODES.RESOURCE_LEASE_CONFLICT, `Loser must fail with vault_resource_lease_conflict, got ${loser.text}`);
        // Loser MUST have rolled back its PG account lease cleanly
        const loserLease = h.pgSim.getState().account_leases.find((l) => l.account_id === loserAcctId);
        assert.ok(!loserLease || loserLease.status !== 'active', 'Loser account lease MUST be rolled back cleanly');

        // Stop winner -> zero leaks
        const stopWinner = await h.api('POST', `/api/workspaces/accounts/${winnerAcctId}/stop`, { cookie: winnerCookie, body: {} });
        assert.equal(stopWinner.status, 200);
        assertZeroLeaks(h, 'Test 4c exit-IP collision cleanup');

        // 4d. Reveal + Launch + Revoke Chaos Storm
        h.nextCookiesOnStop.set(acc1.accountId, () => makeGoogleStorageState(12, 'REVOKE_STORM_SAVED_', h.clock.nowMs));
        const launchStorm = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchStorm.status, 200);

        const revealFieldChoices = [['password'], ['totp_code'], ['refresh_token'], ['recovery_phone'], ['totp_secret', 'otpauth_uri']];
        const concurrentReveals = Array.from({ length: 6 }, () =>
            h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
                cookie: memberA.cookie,
                body: { fields: rng.pick(revealFieldChoices) }
            })
        );
        const revokePromise = h.api('DELETE', `/api/admin/account-grants/${grantAId}`);
        const [revokeRes, ...stormRevealResults] = await Promise.all([revokePromise, ...concurrentReveals]);
        assert.equal(revokeRes.status, 200);

        // Every concurrent reveal either succeeded cleanly before revocation (200) or was denied after revocation (403)
        for (const r of stormRevealResults) {
            assert.ok([200, 403].includes(r.status), `Storm reveal must be 200 or 403, got ${r.status}`);
        }

        // Every post-revoke reveal MUST immediately fail 403
        for (const fields of revealFieldChoices) {
            const postRev = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/reveal`, {
                cookie: memberA.cookie,
                body: { fields }
            });
            assert.equal(postRev.status, 403, `Post-revoke reveal (${fields.join(',')}) MUST fail 403, got ${postRev.status}`);
        }

        // Active session must have shut down gracefully without SIGKILL and saved fresh cookies
        const stormBrowserRec = h.browserLaunches[h.browserLaunches.length - 1];
        assert.equal(stormBrowserRec.sigkilled, false, 'Revocation shutdown MUST NOT SIGKILL browser');
        assert.ok(stormBrowserRec.gracefulStopCount >= 1, 'Revocation shutdown must invoke graceful browser.stop()');
        const pulledAfterRevoke = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc1.accountId, deviceId: acc1.deviceId });
        assert.equal(pulledAfterRevoke.goodCookieCount, 12, 'Revocation shutdown must preserve flushed cookies');
        assertZeroLeaks(h, 'Test 4d reveal+launch+revoke storm');
    } finally {
        await h.close();
    }
});

// ===========================================================================
// Test 5: Flat Cloud Release, Server RPC Gating (vault_proxy_probe / vault_proxy_rotate / WireGuard fail-closed), & UI Static Contract
// ===========================================================================
test('5. Flat cloud release isolation, server.mjs vault_proxy_probe & vault_proxy_rotate SSRF/redirect/WireGuard fail-closed contract, contract mirror parity, and UI static contract', async () => {
    // 5a. Contract mirror parity
    assert.deepEqual(
        Object.keys(cloudContract).sort(),
        Object.keys(desktopContract).sort(),
        'ops/cloud-server and fingerprint/desktop account-vault-contract.mjs must have identical exports'
    );
    assert.deepEqual(cloudContract.VAULT_ERROR_CODES, desktopContract.VAULT_ERROR_CODES);
    assert.deepEqual(cloudContract.VAULT_GRANT_PERMS, desktopContract.VAULT_GRANT_PERMS);
    assert.deepEqual(cloudContract.VAULT_WORKSPACE_REVEAL_FIELDS, desktopContract.VAULT_WORKSPACE_REVEAL_FIELDS);
    assert.deepEqual(cloudContract.VAULT_PROXY_OVERRIDE_TYPES, desktopContract.VAULT_PROXY_OVERRIDE_TYPES);
    assert.deepEqual(cloudContract.VAULT_SUPPORTED_CLOUD_PROXY_TYPES, desktopContract.VAULT_SUPPORTED_CLOUD_PROXY_TYPES);
    assert.deepEqual([...cloudContract.VAULT_SUPPORTED_CLOUD_PROXY_TYPES], ['socks5', 'http', 'https']);
    assert.equal(cloudContract.VAULT_ERROR_CODES.NO_ROTATE_URL, 'vault_no_rotate_url');
    assert.equal(cloudContract.VAULT_ERROR_CODES.PROXY_ROTATE_FAILED, 'vault_proxy_rotate_failed');
    assert.equal(cloudContract.VAULT_ERROR_CODES.SSRF_BLOCKED, 'vault_ssrf_blocked');
    assert.equal(cloudContract.VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED, 'vault_wireguard_unsupported');
    assert.equal(typeof cloudContract.redactUrlForAudit, 'function');
    assert.equal(typeof desktopContract.redactUrlForAudit, 'function');
    assert.equal(
        cloudContract.redactUrlForAudit('https://u:p@rotate.example.com/hook?secret=ABC'),
        desktopContract.redactUrlForAudit('https://u:p@rotate.example.com/hook?secret=ABC')
    );
    assert.ok(VAULT_GRANT_PERMS.includes('reveal_credentials'));
    assert.deepEqual(
        [...VAULT_WORKSPACE_REVEAL_FIELDS],
        ['password', 'totp_secret', 'totp_code', 'otpauth_uri', 'refresh_token', 'recovery_phone']
    );

    // 5b. Flat cloud release isolation (isolated /tmp dir without ../../farm)
    const flatRoot = makeTempDir('cfx-flat-v4-');
    const cloudDir = path.join(flatRoot, 'cloud-server');
    fs.mkdirSync(cloudDir, { recursive: true });
    for (const file of ['vault-stream-runner.mjs', 'stream-manager.mjs', 'account-vault-contract.mjs']) {
        fs.copyFileSync(
            path.join(REPO_ROOT, 'ops', 'cloud-server', file),
            path.join(cloudDir, file)
        );
    }
    assert.equal(fs.existsSync(path.resolve(cloudDir, '../../farm')), false);

    const modUrl = `${pathToFileURL(path.join(cloudDir, 'vault-stream-runner.mjs')).href}?t=${Date.now()}`;
    const imported = await import(modUrl);
    assert.equal(typeof imported.createVaultStreamRunner, 'function');
    assert.equal(typeof imported.resolveLockedViewportFromSpec, 'function');

    const flatRunner = imported.createVaultStreamRunner({
        vaultStore: {},
        sessionWorkRoot: path.join(flatRoot, 'sessions'),
        heartbeatIntervalMs: 0,
        reaperIntervalMs: 0,
        probeProxyImpl: async (p) => ({ ok: true, ip: p.host, country: 'US' }),
        rotateProxyImpl: async (u) => ({ ok: true, status: 200, rotatedAt: new Date().toISOString(), urlEcho: u })
    });
    assert.equal(typeof flatRunner.probeProxy, 'function', 'Flat runner must expose probeProxy()');
    assert.equal(typeof flatRunner.rotateProxy, 'function', 'Flat runner must expose rotateProxy()');
    assert.equal(typeof flatRunner.isAccountBusy, 'function', 'Flat runner must expose isAccountBusy()');
    assert.equal(flatRunner.isAccountBusy('non-existent'), false);
    const probeOut = await flatRunner.probeProxy({ type: 'socks5', host: '203.0.113.10', port: 1080 });
    assert.equal(probeOut.ok, true);
    const rotOut = await flatRunner.rotateProxy('https://rotate.example.com/hook?k=1');
    assert.equal(rotOut.ok, true);
    // Flat runner MUST fail closed on wireguard in probeProxy
    await assert.rejects(
        () => flatRunner.probeProxy({ type: 'wireguard', wireguardConfig: makeValidWireguardConfig() }),
        (err) => (err?.status === 422 || err?.statusCode === 422) && err?.code === VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED,
        'Flat runner probeProxy must fail closed on wireguard with 422 vault_wireguard_unsupported'
    );
    await flatRunner.shutdownAll();

    // 5c. Studio backend server.mjs internal RPC gating for vault_proxy_probe, vault_proxy_rotate, WireGuard fail-closed, & geoip: false
    const prevNodeEnv = process.env.NODE_ENV;
    const prevTestMode = process.env.CAMOUFOX_TEST_MODE;
    const prevXdg = process.env.XDG_STATE_HOME;
    const isolatedStateHome = makeTempDir('cfx-server-proxy-rpc-');
    process.env.NODE_ENV = 'test';
    process.env.CAMOUFOX_TEST_MODE = '1';
    process.env.XDG_STATE_HOME = isolatedStateHome;

    const { __serverTestHooks } = await import(pathToFileURL(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs')).href);
    const {
        INTERNAL_VAULT_RPC_METHODS,
        handleRpc,
        handleVaultSessionRpc,
        stopAllEphemeralVaultSessions,
        setVaultProfileFactoryForTests
    } = __serverTestHooks;

    assert.ok(INTERNAL_VAULT_RPC_METHODS.has('vault_proxy_probe'), 'INTERNAL_VAULT_RPC_METHODS must include vault_proxy_probe');
    assert.ok(INTERNAL_VAULT_RPC_METHODS.has('vault_proxy_rotate'), 'INTERNAL_VAULT_RPC_METHODS must include vault_proxy_rotate');

    const createdProfiles = [];
    const prevFactory = setVaultProfileFactoryForTests((deviceId, launchOptions, meta) => {
        const rec = { deviceId, launchOptions, meta, running: false };
        createdProfiles.push(rec);
        return {
            storageStatePath: meta.storageStatePath,
            isRunning: () => rec.running,
            async start() { rec.running = true; },
            async saveStorageState() {},
            async stop() { rec.running = false; }
        };
    });

    // Spin up ephemeral local HTTP server on 127.0.0.1 to verify redirect-block (302), 500 error, and 200 ok in vault_proxy_rotate
    let mockRotateHits = 0;
    const mockRotateServer = http.createServer((req, res) => {
        mockRotateHits += 1;
        if (req.url?.startsWith('/redirect')) {
            res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
            res.end('redirecting');
            return;
        }
        if (req.url?.startsWith('/fail500')) {
            res.writeHead(500, { 'Content-Type': 'text/plain' });
            res.end('upstream boom');
            return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ rotated: true }));
    });
    await new Promise((resolve) => mockRotateServer.listen(0, '127.0.0.1', resolve));
    const mockRotatePort = mockRotateServer.address().port;

    try {
        // desktopPage MUST be rejected with 403 internal_rpc_only for vault_proxy_probe & vault_proxy_rotate
        await assert.rejects(
            () => handleRpc('vault_proxy_probe', { proxy: { type: 'socks5', host: '203.0.113.10', port: 1080 } }, true, {}),
            (err) => err?.status === 403 && err?.code === 'internal_rpc_only',
            'vault_proxy_probe must reject desktopPage with 403 internal_rpc_only'
        );
        await assert.rejects(
            () => handleRpc('vault_proxy_rotate', { ipRotationUrl: 'https://rotate.example.com/hook' }, true, {}),
            (err) => err?.status === 403 && err?.code === 'internal_rpc_only',
            'vault_proxy_rotate must reject desktopPage with 403 internal_rpc_only'
        );

        // vault_proxy_rotate empty URL -> 400 vault_no_rotate_url
        await assert.rejects(
            () => handleVaultSessionRpc('vault_proxy_rotate', { ipRotationUrl: '' }),
            (err) => (err?.status === 400 || err?.statusCode === 400) && err?.code === VAULT_ERROR_CODES.NO_ROTATE_URL,
            'vault_proxy_rotate with empty URL must fail 400 vault_no_rotate_url'
        );

        // vault_proxy_rotate strict SSRF checks (loopback, RFC1918, link-local, non-http) -> 403 vault_ssrf_blocked
        for (const badUrl of [
            `http://127.0.0.1:${mockRotatePort}/ok`,
            'http://localhost:8080/rotate',
            'http://10.0.0.1/rotate',
            'http://192.168.1.1/rotate',
            'http://169.254.169.254/latest/meta-data/',
            'file:///etc/passwd'
        ]) {
            await assert.rejects(
                () => handleVaultSessionRpc('vault_proxy_rotate', { ipRotationUrl: badUrl, allowPrivateHosts: false }),
                (err) => (err?.status === 403 || err?.statusCode === 403) && err?.code === VAULT_ERROR_CODES.SSRF_BLOCKED,
                `vault_proxy_rotate SSRF URL "${badUrl}" must fail closed 403 vault_ssrf_blocked`
            );
        }
        assert.equal(mockRotateHits, 0, 'SSRF-blocked loopback URL MUST NOT reach local HTTP server');

        // vault_proxy_rotate 3xx redirect MUST be blocked with 403 vault_ssrf_blocked even when allowPrivateHosts: true!
        await assert.rejects(
            () => handleVaultSessionRpc('vault_proxy_rotate', {
                ipRotationUrl: `http://127.0.0.1:${mockRotatePort}/redirect?token=SECRET_TOK_1`,
                allowPrivateHosts: true
            }),
            (err) => (err?.status === 403 || err?.statusCode === 403) && err?.code === VAULT_ERROR_CODES.SSRF_BLOCKED,
            'vault_proxy_rotate must block 3xx redirect with 403 vault_ssrf_blocked'
        );

        // vault_proxy_rotate HTTP 500 -> { ok: false, status: 500, code: 'vault_proxy_rotate_failed' }
        const rot500 = await handleVaultSessionRpc('vault_proxy_rotate', {
            ipRotationUrl: `http://127.0.0.1:${mockRotatePort}/fail500?token=SECRET_TOK_2`,
            allowPrivateHosts: true
        });
        assert.equal(rot500.ok, false);
        assert.equal(rot500.status, 500);
        assert.equal(rot500.code, VAULT_ERROR_CODES.PROXY_ROTATE_FAILED);
        assertTextContainsNoSecrets(rot500, ['SECRET_TOK_2'], 'vault_proxy_rotate 500 result');

        // vault_proxy_rotate HTTP 200 -> { ok: true, status: 200, rotatedAt }
        const rot200 = await handleVaultSessionRpc('vault_proxy_rotate', {
            ipRotationUrl: `http://127.0.0.1:${mockRotatePort}/ok?token=SECRET_TOK_3`,
            allowPrivateHosts: true
        });
        assert.equal(rot200.ok, true);
        assert.equal(rot200.status, 200);
        assert.ok(typeof rot200.rotatedAt === 'string' && rot200.rotatedAt.length > 0);
        assertTextContainsNoSecrets(rot200, ['SECRET_TOK_3'], 'vault_proxy_rotate 200 result');

        // server.mjs WireGuard fail-closed in BOTH vault_proxy_probe and vault_session_launch
        const wgProxyObj = {
            type: 'wireguard',
            wireguardConfig: makeValidWireguardConfig('203.0.113.77:51820', SAMPLE_WG_PRIVATE_KEY)
        };
        let wgProbeRejected = false;
        try {
            const wgProbeRes = await handleVaultSessionRpc('vault_proxy_probe', { proxy: wgProxyObj });
            assert.equal(wgProbeRes.ok, false, 'vault_proxy_probe on wireguard must fail closed');
            assert.ok(
                ['vault_wireguard_unsupported', 'wireguard_bridge_unavailable', 'wireguard_unsupported'].includes(wgProbeRes.code)
                    || /wireguard/i.test(String(wgProbeRes.error || '')),
                `Unexpected wireguard probe result: ${JSON.stringify(wgProbeRes)}`
            );
            wgProbeRejected = true;
        } catch (err) {
            assert.ok(
                ['vault_wireguard_unsupported', 'wireguard_bridge_unavailable', 'wireguard_unsupported'].includes(err?.code),
                `Unexpected wireguard probe error: ${err?.code} ${err?.message}`
            );
            assert.ok([422, 400, 501].includes(err?.status ?? err?.statusCode ?? 422));
            wgProbeRejected = true;
        }
        assert.equal(wgProbeRejected, true, 'vault_proxy_probe must reject wireguard');

        const spec = makeSampleProfileSpecV2({
            deviceId: 'acct-geo000001',
            timezoneId: 'America/New_York',
            locale: 'en-US',
            country: 'US',
            proxy: null
        });
        await assert.rejects(
            () => handleVaultSessionRpc('vault_session_launch', {
                sessionId: 'vs-wg-reject-1',
                accountId: 'acc-wg-1',
                deviceId: 'acct-geo000001',
                email: 'wg.reject@example.test',
                display: ':56',
                profileSpec: spec,
                storageState: makeGoogleStorageState(5, 'WG_', Date.now()),
                proxy: wgProxyObj,
                width: 1366,
                height: 768
            }),
            (err) => ['vault_wireguard_unsupported', 'wireguard_bridge_unavailable', 'wireguard_unsupported'].includes(err?.code),
            'vault_session_launch must fail closed on wireguard without launching browser'
        );
        assert.equal(createdProfiles.length, 0, 'WireGuard launch rejection MUST NOT construct/start a browser profile');

        // vault_session_launch MUST disable geoip auto-mutation so ProfileSpecV2 timezone/locale/geolocation stay frozen
        await handleVaultSessionRpc('vault_session_launch', {
            sessionId: 'vs-geo-freeze-1',
            accountId: 'acc-geo-1',
            deviceId: 'acct-geo000001',
            email: 'geo.freeze@example.test',
            display: ':55',
            profileSpec: spec,
            storageState: makeGoogleStorageState(5, 'GEO_', Date.now()),
            proxy: { type: 'socks5', host: '203.0.113.50', port: 1080, username: 'u', password: 'p' },
            width: 1366,
            height: 768
        });
        assert.equal(createdProfiles.length, 1);
        assert.equal(createdProfiles[0].launchOptions.geoip, false, 'vault_session_launch MUST set geoip: false so proxy override cannot mutate ProfileSpecV2');
        await handleVaultSessionRpc('vault_session_stop', { sessionId: 'vs-geo-freeze-1' });
    } finally {
        await new Promise((resolve) => mockRotateServer.close(resolve));
        await stopAllEphemeralVaultSessions();
        setVaultProfileFactoryForTests(prevFactory);
        if (prevNodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prevNodeEnv;
        if (prevTestMode === undefined) delete process.env.CAMOUFOX_TEST_MODE; else process.env.CAMOUFOX_TEST_MODE = prevTestMode;
        if (prevXdg === undefined) delete process.env.XDG_STATE_HOME; else process.env.XDG_STATE_HOME = prevXdg;
    }

    // 5d. Static checks on ops/cloud-server/public/index.html
    const indexHtml = fs.readFileSync(path.join(REPO_ROOT, 'ops', 'cloud-server', 'public', 'index.html'), 'utf8');
    const indexScripts = [...indexHtml.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
    assert.ok(indexScripts.length >= 1, 'index.html must contain inline script');
    indexScripts.forEach((m, idx) => {
        if (!m[1].trim()) return;
        assert.doesNotThrow(
            () => new vm.Script(m[1], { filename: `index.html#script-${idx}` }),
            `index.html inline script #${idx} must parse cleanly`
        );
    });

    // Reveal controls & API wiring
    assert.match(indexHtml, /\/api\/workspaces\/accounts\/\$\{encodeURIComponent\([^)]+\)\}\/reveal/, 'index.html must wire /api/workspaces/accounts/:id/reveal');
    for (const revealField of ['password', 'totp_code', 'totp_secret', 'otpauth_uri', 'refresh_token', 'recovery_phone']) {
        assert.ok(indexHtml.includes(revealField), `index.html must support reveal field "${revealField}"`);
    }
    for (const badgeField of ['hasPassword', 'hasTotp', 'hasRefreshToken', 'hasRecoveryPhone']) {
        assert.ok(indexHtml.includes(badgeField), `index.html must read safe availability flag "${badgeField}"`);
    }

    // Proxy override editor form & endpoints + shared subaccount IP check / diagnose / QR endpoints
    assert.match(indexHtml, /\/api\/workspaces\/accounts\/\$\{encodeURIComponent\([^)]+\)\}\/proxy\/test/, 'index.html must wire /proxy/test');
    assert.match(indexHtml, /\/api\/workspaces\/accounts\/\$\{encodeURIComponent\([^)]+\)\}\/proxy\/rotate/, 'index.html must wire Client Edition /proxy/rotate');
    assert.match(indexHtml, /\/api\/workspaces\/accounts\/\$\{encodeURIComponent\([^)]+\)\}\/proxy/, 'index.html must wire /proxy PUT & DELETE');
    assert.match(indexHtml, /\/api\/workspaces\/accounts\/\$\{encodeURIComponent\([^)]+\)\}\/check-proxy/, 'index.html must wire subaccount /check-proxy');
    assert.match(indexHtml, /\/api\/workspaces\/accounts\/\$\{encodeURIComponent\([^)]+\)\}\/diagnose-proxy/, 'index.html must wire subaccount /diagnose-proxy');
    assert.match(indexHtml, /\/api\/workspaces\/accounts\/\$\{encodeURIComponent\([^)]+\)\}\/proxy-qr/, 'index.html must wire subaccount /proxy-qr');
    assert.ok(indexHtml.includes('openSharedNetReportModal'), 'index.html must share openSharedNetReportModal across profiles, proxies, and vault subaccounts');
    for (const token of ['socks5', 'http', 'https', 'wireguard', 'ipRotationUrl', 'ipCheckUrl', 'keepExistingPassword', 'lastRotatedAt']) {
        assert.ok(indexHtml.includes(token), `index.html proxy editor must include "${token}"`);
    }

    // WireGuard <option value="wireguard"> MUST be disabled; SOCKS5/HTTP/HTTPS options MUST remain enabled
    const wgOptionMatch = indexHtml.match(/<option\b[^>]*\bvalue=["']wireguard["'][^>]*>/i);
    assert.ok(wgOptionMatch, 'index.html must include <option value="wireguard">');
    assert.match(wgOptionMatch[0], /\bdisabled\b/i, `WireGuard option MUST have disabled attribute, got: ${wgOptionMatch[0]}`);
    for (const enabledType of ['socks5', 'http', 'https']) {
        const optMatch = indexHtml.match(new RegExp(`<option\\b[^>]*\\bvalue=["']${enabledType}["'][^>]*>`, 'i'));
        assert.ok(optMatch, `index.html must include <option value="${enabledType}">`);
        assert.equal(/\bdisabled\b/i.test(optMatch[0]), false, `Option "${enabledType}" MUST remain enabled, got: ${optMatch[0]}`);
    }

    // Both Client Edition & Admin UI MUST include「轮换 IP」buttons wired to /proxy/rotate
    assert.ok(indexHtml.includes('轮换 IP'), 'index.html must include「轮换 IP」button label');
    assert.match(indexHtml, /\/api\/admin\/account-grants\/\$\{encodeURIComponent\([^)]+\)\}\/proxy\/rotate/, 'index.html admin grant modal must wire POST /api/admin/account-grants/:grantId/proxy/rotate');

    // Admin grant controls (allowProxyGeoMismatch + clear proxy endpoint)
    assert.ok(indexHtml.includes('allowProxyGeoMismatch'), 'index.html admin grant modal must support allowProxyGeoMismatch');
    assert.match(indexHtml, /\/api\/admin\/account-grants\/\$\{encodeURIComponent\([^)]+\)\}\/proxy/, 'index.html admin grant modal must wire DELETE /api/admin/account-grants/:grantId/proxy');

    // Running-state lock hint / guard
    assert.ok(
        indexHtml.includes('vault_session_running') || indexHtml.includes('运行中不可修改代理'),
        'index.html must surface running-state proxy edit lock'
    );

    // Zero secret persistence in localStorage/sessionStorage
    assert.equal(
        /(?:localStorage|sessionStorage)\.setItem\([^)]*(?:password|totp|refresh_token|recovery_phone|wireguard|reveal)/i.test(indexHtml),
        false,
        'index.html MUST NEVER persist revealed secrets or proxy credentials in localStorage/sessionStorage'
    );

    // Verify initial list rendering does NOT read plaintext secret properties off list items
    const renderVaultIdx = indexHtml.indexOf('function renderVaultWorkspaces');
    assert.ok(renderVaultIdx >= 0, 'index.html must define renderVaultWorkspaces');
    const renderVaultSlice = indexHtml.slice(renderVaultIdx, renderVaultIdx + 12000);
    for (const forbiddenItemProp of ['item.password', 'item.totpSecret', 'item.otpauthUri', 'item.refreshToken', 'item.recoveryPhone', 'item.proxyPassword', 'a.password', 'a.totpSecret', 'a.otpauthUri', 'a.refreshToken', 'a.recoveryPhone', 'a.proxyPassword']) {
        assert.equal(
            renderVaultSlice.includes(forbiddenItemProp),
            false,
            `renderVaultWorkspaces MUST NOT read plaintext secret property "${forbiddenItemProp}" from list item`
        );
    }

    // 5e. Static checks on Desktop Studio Admin UI (api.ts & AccountsView.tsx)
    const apiTs = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'src', 'api.ts'), 'utf8');
    assert.ok(apiTs.includes('accountGrantsRotateProxy'), 'api.ts must expose accountGrantsRotateProxy');
    assert.ok(apiTs.includes('account_grants_rotate_proxy'), 'api.ts must invoke account_grants_rotate_proxy RPC');
    assert.ok(apiTs.includes('lastRotatedAt'), 'api.ts AccountGrantProxyOverrideMeta must include lastRotatedAt');

    const accountsViewTsx = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'src', 'components', 'AccountsView.tsx'), 'utf8');
    assert.ok(accountsViewTsx.includes('accountGrantsRotateProxy'), 'AccountsView.tsx must call api.accountGrantsRotateProxy');
    assert.ok(accountsViewTsx.includes('轮换 IP'), 'AccountsView.tsx must render「轮换 IP」button');
});

// ===========================================================================
// Test 6: Manual IP Rotation E2E (Member + Admin + Next Launch New IP + Failure Modes + SSRF + Running Guard + Geo Drift + Isolation)
// ===========================================================================
test('6. Manual IP Rotation: success + re-probe + next launch locks new exit-ip (never auto-rotated), admin rotate, failure modes (400/403/409/502), geo drift, and ACL isolation', async () => {
    let releaseStartGate = null;
    let startGatePromise = null;
    let onStartEntered = null;
    let startEnteredPromise = null;

    const h = await createCredProxyTestHarness({
        disableDirectEgress: true,
        allowPrivateProxyHosts: false,
        resolveExitProxy: () => ({ proxy: null, exitSn: 'SN_OFFLINE_ROT', exitIp: null }),
        beforeBrowserLaunch: async () => {
            if (onStartEntered) {
                onStartEntered();
                onStartEntered = null;
            }
            if (startGatePromise) {
                await startGatePromise;
            }
        }
    });

    try {
        const memberA = await h.createMember('Member A Rotate');
        const memberB = await h.createMember('Member B Rotate');
        const memberExp = await h.createMember('Member C Expired Rotate');

        const acc1 = await h.seedVaultAccount({
            email: 'rotate.one@example.test',
            deviceId: 'acct-rot000001',
            exitSn: 'SN_OFFLINE_ROT_1',
            exitIp: null,
            exitCountry: 'US',
            exitCity: 'New York',
            proxy: null,
            loginCookieCount: 9
        });
        const acc2 = await h.seedVaultAccount({
            email: 'rotate.two@example.test',
            deviceId: 'acct-rot000002',
            exitSn: 'SN_OFFLINE_ROT_2',
            exitIp: null,
            exitCountry: 'US',
            exitCity: 'New York',
            proxy: null,
            loginCookieCount: 9
        });

        // Grant Account 1 & 2 to Member A; Account 1 to Member B (no override); Account 2 to Member Exp (short expiry)
        const gA = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberA.id, accountIds: [acc1.accountId, acc2.accountId] }
        });
        assert.equal(gA.status, 200, `grant A failed: ${gA.text}`);
        const grantA1Id = gA.json.grants.find((g) => g.accountId === acc1.accountId).id;
        const grantA2Id = gA.json.grants.find((g) => g.accountId === acc2.accountId).id;

        const gB = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberB.id, accountIds: [acc1.accountId] }
        });
        assert.equal(gB.status, 200);
        const grantB1Id = gB.json.grants[0].id;

        const rotateTokenSecret = 'ROTATE_SUPER_SECRET_TOKEN_987654';
        const proxyPasswordSecret = 'ROTATE_PROXY_PW_SECRET_445566';
        const rotateUrlWithSecret = `https://rotate.example.com/change-ip?token=${rotateTokenSecret}&slot=1`;
        const allRotSecrets = [rotateTokenSecret, proxyPasswordSecret];

        // -------------------------------------------------------------------
        // 6a. Member A saves SOCKS5 override with ipRotationUrl -> initial probe 198.51.100.10 (US)
        // -------------------------------------------------------------------
        let currentExitIp = '198.51.100.10';
        let currentExitCountry = 'US';
        let currentExitCity = 'New York';
        h.probeRules.set('socks5://203.0.113.10:1080', () => ({
            ok: true,
            ip: currentExitIp,
            country: currentExitCountry,
            city: currentExitCity,
            region: currentExitCountry === 'US' ? 'NY' : 'HE',
            timezone: currentExitCountry === 'US' ? 'America/New_York' : 'Europe/Berlin',
            org: currentExitCountry === 'US' ? 'US Residential ISP' : 'DE Fiber',
            latencyMs: 28,
            checkedAt: h.clock.now().toISOString(),
            error: null
        }));

        const saveA1 = await h.api('PUT', `/api/workspaces/accounts/${acc1.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: {
                type: 'socks5',
                host: '203.0.113.10',
                port: 1080,
                username: 'rot_user_a',
                password: proxyPasswordSecret,
                ipRotationUrl: rotateUrlWithSecret,
                label: 'US Rotating Socks5'
            }
        });
        assert.equal(saveA1.status, 200, `PUT /proxy failed: ${saveA1.text}`);
        assert.equal(saveA1.json.proxyOverride.lastProbe.ip, '198.51.100.10');
        assert.equal(h.rotateCalls.length, 0, 'Saving proxy override MUST NOT auto-call ipRotationUrl');

        // Snapshot raw encrypted blob before rotation to verify rotation NEVER alters or wipes encrypted secret!
        const rawBeforeRot = cloneValue(h.pgSim.getState().account_grants.find((g) => g.id === grantA1Id));
        assert.ok(Buffer.isBuffer(rawBeforeRot.proxy_override_enc));

        // 6b. Member A triggers manual POST /api/workspaces/accounts/:id/proxy/rotate -> IP rotates to 198.51.100.22 (US)
        h.rotateRules.set(rotateUrlWithSecret, () => {
            currentExitIp = '198.51.100.22';
            currentExitCity = 'Newark';
            return { ok: true, status: 200, rotatedAt: h.clock.now().toISOString(), error: null };
        });

        h.clock.advanceMs(5000);
        const rotResA = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/rotate`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(rotResA.status, 200, `Member POST /proxy/rotate failed: ${rotResA.text}`);
        assert.match(String(rotResA.headers.get('cache-control') || ''), /no-store/i, 'POST /proxy/rotate must set Cache-Control: no-store');
        assert.equal(rotResA.json.ok, true);
        assert.equal(rotResA.json.rotated, true);
        assert.equal(rotResA.json.previousIp, '198.51.100.10');
        assert.equal(rotResA.json.probe?.ip, '198.51.100.22');
        assert.equal(rotResA.json.probe?.country, 'US');
        assert.equal(rotResA.json.geoCompatible, true);
        assert.equal(rotResA.json.proxyOverride?.lastProbe?.ip, '198.51.100.22');
        assert.ok(typeof rotResA.json.proxyOverride?.lastRotatedAt === 'string' && rotResA.json.proxyOverride.lastRotatedAt.length > 0);
        assert.equal(h.rotateCalls.length, 1, 'Manual rotate must call ipRotationUrl exactly ONCE');
        assert.equal(h.rotateCalls[0], rotateUrlWithSecret);

        // Encrypted buffer & kek_version MUST be unchanged
        const rawAfterRot = h.pgSim.getState().account_grants.find((g) => g.id === grantA1Id);
        assert.deepEqual(rawAfterRot.proxy_override_enc, rawBeforeRot.proxy_override_enc, 'Rotation MUST NOT modify proxy_override_enc');
        assert.equal(rawAfterRot.proxy_override_kek_version, rawBeforeRot.proxy_override_kek_version);

        // GET /api/workspaces/accounts immediately reflects updated lastProbe.ip & lastRotatedAt
        const listAfterRot = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        assert.equal(listAfterRot.status, 200);
        const itemA1 = listAfterRot.json.items.find((i) => i.accountId === acc1.accountId);
        assert.equal(itemA1.proxyOverride?.lastProbe?.ip, '198.51.100.22');
        assert.equal(itemA1.proxyOverride?.lastRotatedAt, rotResA.json.proxyOverride.lastRotatedAt);

        // Dual Audit logs: Vault grant.proxy_override.rotate + Gateway workspace.proxy_override.rotate, ZERO secrets!
        const vaultRotAudits = h.pgSim.getState().audit_logs.filter((a) => a.action === 'grant.proxy_override.rotate');
        assert.equal(vaultRotAudits.length, 1, 'Vault audit_logs must record grant.proxy_override.rotate');
        assert.equal(vaultRotAudits[0].detail_json.previousIp, '198.51.100.10');
        assert.equal(vaultRotAudits[0].detail_json.newIp, '198.51.100.22');
        assertTextContainsNoSecrets(vaultRotAudits, allRotSecrets, 'Vault grant.proxy_override.rotate audit');

        const gwMemberRotAudits = h.gateway.cloudDb.listAudit({ limit: 200 }).filter((a) => a.action === 'workspace.proxy_override.rotate');
        assert.equal(gwMemberRotAudits.length, 1, 'Gateway audit_logs must record workspace.proxy_override.rotate');
        assertTextContainsNoSecrets(gwMemberRotAudits, allRotSecrets, 'Gateway workspace.proxy_override.rotate audit');
        assertTextContainsNoSecrets(rotResA.text, [proxyPasswordSecret], 'Member rotate response must not leak proxy password');

        // 6c. Subsequent POST /launch uses rotated IP (locks exit-ip:198.51.100.22) and NEVER auto-calls rotateProxyImpl!
        const launchAfterRot = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchAfterRot.status, 200, `Launch after rotate failed: ${launchAfterRot.text}`);
        assert.equal(h.rotateCalls.length, 1, 'POST /launch MUST NEVER auto-invoke rotateProxyImpl');

        const activeResKeysAfterRot = h.pgSim.getState().resource_leases
            .filter((r) => Date.parse(r.expires_at) > h.clock.nowMs)
            .map((r) => r.resource_key);
        assert.ok(activeResKeysAfterRot.includes('exit-ip:198.51.100.22'), `Expected exit-ip:198.51.100.22, got ${JSON.stringify(activeResKeysAfterRot)}`);
        assert.equal(activeResKeysAfterRot.includes('exit-ip:198.51.100.10'), false, 'MUST NOT lock stale pre-rotation IP');

        const stopAfterRot = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/stop`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(stopAfterRot.status, 200);
        assertZeroLeaks(h, 'Test 6c post-rotation launch stop');

        // -------------------------------------------------------------------
        // 6d. Admin Manual Rotation (POST /api/admin/account-grants/:grantId/proxy/rotate)
        // -------------------------------------------------------------------
        h.rotateRules.set(rotateUrlWithSecret, () => {
            currentExitIp = '198.51.100.33';
            currentExitCity = 'Boston';
            return { ok: true, status: 200, rotatedAt: h.clock.now().toISOString(), error: null };
        });
        h.clock.advanceMs(5000);
        const adminRotRes = await h.api('POST', `/api/admin/account-grants/${grantA1Id}/proxy/rotate`, {
            cookie: h.adminAuth.cookie,
            body: {}
        });
        assert.equal(adminRotRes.status, 200, `Admin POST /proxy/rotate failed: ${adminRotRes.text}`);
        assert.match(String(adminRotRes.headers.get('cache-control') || ''), /no-store/i);
        assert.equal(adminRotRes.json.previousIp, '198.51.100.22');
        assert.equal(adminRotRes.json.probe?.ip, '198.51.100.33');
        assert.equal(adminRotRes.json.proxyOverride?.lastProbe?.ip, '198.51.100.33');
        assert.ok(adminRotRes.json.proxyOverride?.lastRotatedAt);
        assert.equal(h.rotateCalls.length, 2);

        // Verify Admin GET /api/admin/account-grants reflects updated IP & lastRotatedAt with ZERO secrets
        const adminGrantsList = await h.api('GET', `/api/admin/account-grants?userId=${encodeURIComponent(memberA.id)}`);
        assert.equal(adminGrantsList.status, 200);
        const adminGrantA1 = adminGrantsList.json.grants.find((g) => g.id === grantA1Id);
        assert.equal(adminGrantA1.proxyOverride?.lastProbe?.ip, '198.51.100.33');
        assert.equal(adminGrantA1.proxyOverride?.lastRotatedAt, adminRotRes.json.proxyOverride.lastRotatedAt);
        assertTextContainsNoSecrets(adminGrantsList.text, [proxyPasswordSecret], 'Admin grants list after rotate');

        const gwAdminRotAudits = h.gateway.cloudDb.listAudit({ limit: 200 }).filter((a) => a.action === 'vault.account_grant.proxy_rotate');
        assert.equal(gwAdminRotAudits.length, 1, 'Gateway audit_logs must record vault.account_grant.proxy_rotate');
        assertTextContainsNoSecrets(gwAdminRotAudits, allRotSecrets, 'Gateway admin rotate audit');
        assertTextContainsNoSecrets(h.pgSim.getState().audit_logs, allRotSecrets, 'Vault audit_logs after admin rotate');

        // Admin rotate missing grantId -> 404
        const adminRotMissing = await h.api('POST', `/api/admin/account-grants/${crypto.randomUUID()}/proxy/rotate`, {
            cookie: h.adminAuth.cookie,
            body: {}
        });
        assert.equal(adminRotMissing.status, 404, `Missing grantId admin rotate must return 404, got ${adminRotMissing.status}`);

        // -------------------------------------------------------------------
        // 6e. Failure Modes: no rotate URL (400), HTTP 500 & network error (502), SSRF & 3xx redirect (403)
        // -------------------------------------------------------------------
        // No proxy override at all (acc2 for Member A) -> 400 vault_no_rotate_url
        const noOverrideRot = await h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/proxy/rotate`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(noOverrideRot.status, 400, `No proxy override rotate must be 400, got ${noOverrideRot.status}: ${noOverrideRot.text}`);
        assert.equal(noOverrideRot.json?.code, VAULT_ERROR_CODES.NO_ROTATE_URL);

        const adminNoOverrideRot = await h.api('POST', `/api/admin/account-grants/${grantA2Id}/proxy/rotate`, {
            cookie: h.adminAuth.cookie,
            body: {}
        });
        assert.equal(adminNoOverrideRot.status, 400);
        assert.equal(adminNoOverrideRot.json?.code, VAULT_ERROR_CODES.NO_ROTATE_URL);

        // Proxy override WITHOUT ipRotationUrl -> 400 vault_no_rotate_url
        h.probeRules.set('http://203.0.113.12:8080', { ok: true, ip: '198.51.100.40', country: 'US', city: 'Chicago' });
        assert.equal((await h.api('PUT', `/api/workspaces/accounts/${acc2.accountId}/proxy`, {
            cookie: memberA.cookie,
            body: { type: 'http', host: '203.0.113.12', port: 8080, username: 'u', password: 'pw' }
        })).status, 200);
        const noUrlRot = await h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/proxy/rotate`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(noUrlRot.status, 400, `Missing ipRotationUrl must return 400, got ${noUrlRot.status}: ${noUrlRot.text}`);
        assert.equal(noUrlRot.json?.code, VAULT_ERROR_CODES.NO_ROTATE_URL);

        // Rotation URL returns HTTP 500 -> 502 vault_proxy_rotate_failed (audited, does NOT wipe encrypted password!)
        h.rotateRules.set(rotateUrlWithSecret, () => ({
            ok: false,
            status: 500,
            code: VAULT_ERROR_CODES.PROXY_ROTATE_FAILED,
            error: 'IP 轮换接口返回 HTTP 500',
            rotatedAt: h.clock.now().toISOString()
        }));
        const rot500Res = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/rotate`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(rot500Res.status, 502, `HTTP 500 rotation must return 502, got ${rot500Res.status}: ${rot500Res.text}`);
        assert.equal(rot500Res.json?.code, VAULT_ERROR_CODES.PROXY_ROTATE_FAILED);
        assertTextContainsNoSecrets(rot500Res.text, allRotSecrets, '502 rotate error response');

        // Rotation URL throws network/timeout error -> 502 vault_proxy_rotate_failed
        h.rotateRules.set(rotateUrlWithSecret, async () => {
            const err = new Error('ETIMEDOUT rotation endpoint');
            err.code = 'ETIMEDOUT';
            throw err;
        });
        const rotTimeoutRes = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/rotate`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(rotTimeoutRes.status, 502, `Network timeout rotation must return 502, got ${rotTimeoutRes.status}: ${rotTimeoutRes.text}`);
        assert.equal(rotTimeoutRes.json?.code, VAULT_ERROR_CODES.PROXY_ROTATE_FAILED);
        assertTextContainsNoSecrets(rotTimeoutRes.text, allRotSecrets, '502 timeout error response');

        // Encrypted password MUST still be completely intact after failed rotations
        const decAfterFailures = await h.vaultStore.getGrantProxyOverrideDecrypted({
            userId: memberA.id,
            accountId: acc1.accountId
        });
        assert.equal(decAfterFailures.proxy.password, proxyPasswordSecret, 'Failed rotations MUST NOT wipe encrypted proxy password');

        // Rotation URL 3xx redirect / SSRF returned by rotateProxyImpl -> 403 vault_ssrf_blocked
        h.rotateRules.set(rotateUrlWithSecret, async () => {
            const err = new Error('IP 轮换 URL 返回了重定向，云端严格模式已拦截以防 SSRF');
            err.status = 403;
            err.code = VAULT_ERROR_CODES.SSRF_BLOCKED;
            throw err;
        });
        const rotRedirectRes = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/rotate`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(rotRedirectRes.status, 403, `Redirect SSRF rotation must return 403, got ${rotRedirectRes.status}: ${rotRedirectRes.text}`);
        assert.equal(rotRedirectRes.json?.code, VAULT_ERROR_CODES.SSRF_BLOCKED);

        // Pre-call Gateway SSRF check: even if a legacy DB row has a private ipRotationUrl (loopback/RFC1918/link-local),
        // Gateway blocks with 403 vault_ssrf_blocked BEFORE invoking rotateProxyImpl!
        const privateUrlSecret = 'http://169.254.169.254/latest/meta-data/?token=PRIVATE_LEAK_TOKEN_99';
        await h.vaultStore.setGrantProxyOverride({
            userId: memberB.id,
            accountId: acc1.accountId,
            proxyConfig: {
                type: 'socks5',
                host: '203.0.113.15',
                port: 1080,
                username: 'b_user',
                password: 'B_SECRET_PW',
                ipRotationUrl: privateUrlSecret
            },
            probeResult: { ok: true, ip: '198.51.100.55', country: 'US' },
            allowPrivateHosts: true,
            actor: 'legacy-seed'
        });
        const callsBeforeSsrf = h.rotateCalls.length;
        const rotSsrfGateway = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/rotate`, {
            cookie: memberB.cookie,
            body: {}
        });
        assert.equal(rotSsrfGateway.status, 403, `Gateway pre-call SSRF check must return 403, got ${rotSsrfGateway.status}: ${rotSsrfGateway.text}`);
        assert.equal(rotSsrfGateway.json?.code, VAULT_ERROR_CODES.SSRF_BLOCKED);
        assert.equal(h.rotateCalls.length, callsBeforeSsrf, 'Gateway SSRF block must occur BEFORE calling rotateProxyImpl');
        assertTextContainsNoSecrets(rotSsrfGateway.text, ['PRIVATE_LEAK_TOKEN_99', 'B_SECRET_PW'], 'Gateway SSRF error response');
        assertTextContainsNoSecrets(h.gateway.cloudDb.listAudit({ limit: 200 }), [...allRotSecrets, 'PRIVATE_LEAK_TOKEN_99', 'B_SECRET_PW'], 'Gateway audit_logs zero secrets');

        // -------------------------------------------------------------------
        // 6f. Running & Starting Session Guard (BOTH Member & Admin -> 409 vault_session_running; succeeds after graceful stop!)
        // -------------------------------------------------------------------
        h.rotateRules.set(rotateUrlWithSecret, () => {
            currentExitIp = '198.51.100.44';
            return { ok: true, status: 200, rotatedAt: h.clock.now().toISOString(), error: null };
        });
        startEnteredPromise = new Promise((r) => { onStartEntered = r; });
        startGatePromise = new Promise((r) => { releaseStartGate = r; });

        const launchGuardPromise = h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        await startEnteredPromise;

        const rotCountBeforeRunning = h.rotateCalls.length;
        // STARTING state: both Member & Admin rotate return 409 vault_session_running
        const memRotStarting = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/rotate`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(memRotStarting.status, 409, `Starting member rotate must be 409, got ${memRotStarting.status}`);
        assert.equal(memRotStarting.json?.code, VAULT_ERROR_CODES.SESSION_RUNNING);

        const admRotStarting = await h.api('POST', `/api/admin/account-grants/${grantA1Id}/proxy/rotate`, {
            cookie: h.adminAuth.cookie,
            body: {}
        });
        assert.equal(admRotStarting.status, 409, `Starting admin rotate must be 409, got ${admRotStarting.status}`);
        assert.equal(admRotStarting.json?.code, VAULT_ERROR_CODES.SESSION_RUNNING);

        // Release start gate -> RUNNING state
        releaseStartGate();
        startGatePromise = null;
        const launchGuardRes = await launchGuardPromise;
        assert.equal(launchGuardRes.status, 200);

        const memRotRunning = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/rotate`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(memRotRunning.status, 409, `Running member rotate must be 409, got ${memRotRunning.status}`);
        assert.equal(memRotRunning.json?.code, VAULT_ERROR_CODES.SESSION_RUNNING);

        const admRotRunning = await h.api('POST', `/api/admin/account-grants/${grantA1Id}/proxy/rotate`, {
            cookie: h.adminAuth.cookie,
            body: {}
        });
        assert.equal(admRotRunning.status, 409, `Running admin rotate must be 409, got ${admRotRunning.status}`);
        assert.equal(admRotRunning.json?.code, VAULT_ERROR_CODES.SESSION_RUNNING);
        assert.equal(h.rotateCalls.length, rotCountBeforeRunning, 'Blocked running/starting rotates MUST NOT call rotateProxyImpl');

        // Graceful stop preserves cookies -> rotation now succeeds!
        h.nextCookiesOnStop.set(acc1.accountId, () => makeGoogleStorageState(13, 'ROT_GRACEFUL_STOP_', h.clock.nowMs));
        const stopGuardRes = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/stop`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(stopGuardRes.status, 200);
        const pulledAfterStop = await h.vaultStore.pullDeviceBundle({ accountIdOrEmail: acc1.accountId, deviceId: acc1.deviceId });
        assert.equal(pulledAfterStop.goodCookieCount, 13, 'Graceful stop before rotation must preserve cookies');
        assertZeroLeaks(h, 'Test 6f graceful stop before rotate');

        const rotAfterStop = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/rotate`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(rotAfterStop.status, 200, `Rotation after graceful stop must succeed, got ${rotAfterStop.status}: ${rotAfterStop.text}`);
        assert.equal(rotAfterStop.json.probe?.ip, '198.51.100.44');

        // -------------------------------------------------------------------
        // 6g. Cross-Member & Authorization Isolation (403 / 410)
        // -------------------------------------------------------------------
        // Member B attempting to rotate Member A's unassigned Account 2 -> 403
        const crossMemRot = await h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/proxy/rotate`, {
            cookie: memberB.cookie,
            body: {}
        });
        assert.equal(crossMemRot.status, 403, `Cross-member rotate must return 403, got ${crossMemRot.status}`);

        // Member attempting Admin rotate endpoint -> 403
        const memberHitAdminRot = await h.api('POST', `/api/admin/account-grants/${grantA1Id}/proxy/rotate`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(memberHitAdminRot.status, 403, `Member calling admin rotate endpoint must return 403, got ${memberHitAdminRot.status}`);

        // Revoked grant attempting rotate -> 403
        const delGB1 = await h.api('DELETE', `/api/admin/account-grants/${grantB1Id}`);
        assert.equal(delGB1.status, 200);
        const revokedRot = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/rotate`, {
            cookie: memberB.cookie,
            body: {}
        });
        assert.equal(revokedRot.status, 403, `Revoked grant rotate must return 403, got ${revokedRot.status}`);

        // Expired grant attempting rotate -> 410
        const expIso = new Date(h.clock.nowMs + 30_000).toISOString();
        const gExp = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberExp.id, accountIds: [acc2.accountId], expiresAt: expIso }
        });
        assert.equal(gExp.status, 200);
        h.clock.advanceMs(60_000);
        const expiredRot = await h.api('POST', `/api/workspaces/accounts/${acc2.accountId}/proxy/rotate`, {
            cookie: memberExp.cookie,
            body: {}
        });
        assert.equal(expiredRot.status, 410, `Expired grant rotate must return 410, got ${expiredRot.status}`);

        // -------------------------------------------------------------------
        // 6h. Post-Rotation Cross-Country Geo Drift -> geoCompatible: false, lastProbe updated, next launch fails 409!
        // -------------------------------------------------------------------
        h.rotateRules.set(rotateUrlWithSecret, () => {
            currentExitIp = '198.51.100.77';
            currentExitCountry = 'DE';
            currentExitCity = 'Frankfurt';
            return { ok: true, status: 200, rotatedAt: h.clock.now().toISOString(), error: null };
        });
        const rotDriftRes = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/rotate`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(rotDriftRes.status, 200, `Geo-drifted rotate must return 200 with geoCompatible=false, got ${rotDriftRes.status}: ${rotDriftRes.text}`);
        assert.equal(rotDriftRes.json.geoCompatible, false, 'Post-rotation cross-country drift must report geoCompatible=false');
        assert.equal(rotDriftRes.json.expectedCountry, 'US');
        assert.equal(rotDriftRes.json.probe?.ip, '198.51.100.77');
        assert.equal(rotDriftRes.json.probe?.country, 'DE');
        assert.equal(rotDriftRes.json.proxyOverride?.lastProbe?.ip, '198.51.100.77');
        assert.equal(rotDriftRes.json.proxyOverride?.lastProbe?.country, 'DE');

        // GET /api/workspaces/accounts reflects real drifted country/IP
        const listAfterDrift = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        const itemDrift = listAfterDrift.json.items.find((i) => i.accountId === acc1.accountId);
        assert.equal(itemDrift.proxyOverride?.lastProbe?.country, 'DE');
        assert.equal(itemDrift.proxyOverride?.lastProbe?.ip, '198.51.100.77');

        // Next launch MUST fail closed with 409 vault_proxy_geo_mismatch and ZERO leaks!
        const launchDriftFail = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/launch`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(launchDriftFail.status, 409, `Next launch after cross-country drift must fail closed 409, got ${launchDriftFail.status}: ${launchDriftFail.text}`);
        assert.equal(launchDriftFail.json?.code, VAULT_ERROR_CODES.PROXY_GEO_MISMATCH);
        assertZeroLeaks(h, 'Test 6h post-rotation geo-drift launch fail-closed');

        // -------------------------------------------------------------------
        // 6i. Subaccount Shared IP Detection: check-proxy, diagnose-proxy, proxy/test(includeReputation), proxy-qr & lastProbe.reputation persistence
        // -------------------------------------------------------------------
        h.probeRules.delete('socks5://203.0.113.10:1080');
        const testWithRep = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/proxy/test`, {
            cookie: memberA.cookie,
            body: {
                type: 'socks5',
                host: '203.0.113.10',
                port: 1080,
                keepExistingPassword: true,
                includeReputation: true
            }
        });
        assert.equal(testWithRep.status, 200, `proxy/test with includeReputation failed: ${testWithRep.text}`);
        assert.equal(testWithRep.json?.reputation?.overallScore, 96);
        assert.equal(testWithRep.json?.reputation?.recommendation, 'adopt');

        const chkRes = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/check-proxy`, {
            cookie: memberA.cookie,
            body: {}
        });
        assert.equal(chkRes.status, 200, `Vault subaccount check-proxy failed: ${chkRes.text}`);
        assert.equal(chkRes.json?.result?.ok, true);
        assert.equal(chkRes.json?.result?.reputation?.overallScore, 96);
        assert.equal(chkRes.json?.proxyOverride?.lastProbe?.reputation?.overallScore, 96);
        assertTextContainsNoSecrets(chkRes.text, [proxyPasswordSecret], 'Vault subaccount check-proxy response');

        const diagRes = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/diagnose-proxy`, {
            cookie: memberA.cookie,
            body: { force: true }
        });
        assert.equal(diagRes.status, 200, `Vault subaccount diagnose-proxy failed: ${diagRes.text}`);
        assert.equal(diagRes.json?.report?.ok, true);
        assert.equal(diagRes.json?.report?.reputation?.recommendation, 'adopt');
        assert.ok(diagRes.json?.report?.reputation?.providers?.ippure);
        assertTextContainsNoSecrets(diagRes.text, [proxyPasswordSecret], 'Vault subaccount diagnose-proxy response');

        // Re-grant acc1 to Member B (WITHOUT custom proxy override) -> NEVER sees Member A's rotation token or password, and proxy-qr returns 404
        const reGrantB = await h.api('POST', '/api/admin/account-grants', {
            body: { userId: memberB.id, accountIds: [acc1.accountId] }
        });
        assert.equal(reGrantB.status, 200);
        const chkMemberB = await h.api('POST', `/api/workspaces/accounts/${acc1.accountId}/check-proxy`, {
            cookie: memberB.cookie,
            body: {}
        });
        assertTextContainsNoSecrets(chkMemberB.text, allRotSecrets, 'Cross-member check-proxy isolation');

        // Persisted reputation is returned on subsequent GET /api/workspaces/accounts
        const listWithRep = await h.api('GET', '/api/workspaces/accounts', { cookie: memberA.cookie });
        const itemWithRep = listWithRep.json.items.find((i) => i.accountId === acc1.accountId);
        assert.equal(itemWithRep?.proxyOverride?.lastProbe?.reputation?.overallScore, 96);

        // Unauthorized memberExp (not granted acc1) MUST receive 403 on check-proxy / diagnose-proxy / proxy-qr
        for (const [mth, ep] of [
            ['POST', 'check-proxy'],
            ['POST', 'diagnose-proxy'],
            ['GET', 'proxy-qr']
        ]) {
            const unauth = await h.api(mth, `/api/workspaces/accounts/${acc1.accountId}/${ep}`, {
                cookie: memberExp.cookie,
                ...(mth === 'POST' ? { body: {} } : {})
            });
            assert.equal(unauth.status, 403, `Unauthorized memberExp ${ep} must return 403, got ${unauth.status}`);
        }

        // Member B (granted acc1 WITHOUT custom proxy override) gets 404 on proxy-qr (default exit is server-managed)
        const qrNoOverride = await h.api('GET', `/api/workspaces/accounts/${acc1.accountId}/proxy-qr`, {
            cookie: memberB.cookie
        });
        assert.equal(qrNoOverride.status, 404);

        const qrRes = await h.api('GET', `/api/workspaces/accounts/${acc1.accountId}/proxy-qr`, {
            cookie: memberA.cookie
        });
        assert.equal(qrRes.status, 200, `Authorized memberA proxy-qr failed: ${qrRes.text}`);
        assert.equal(qrRes.json?.proxy?.host, '203.0.113.10');
        assert.equal(qrRes.json?.proxy?.port, 1080);

        // Shared proxy-qr.mjs reputation HTML helpers render cleanly and escape untrusted strings
        const sharedQrMod = await import('../fingerprint/shared/proxy-qr.mjs');
        const pillHtml = sharedQrMod.renderIpReputationPillHtml(chkRes.json.result.reputation, {
            action: 'open-vault-net-report',
            idAttr: 'data-account-id',
            idValue: acc1.accountId
        });
        assert.match(pillHtml, /data-action="open-vault-net-report"/);
        assert.match(pillHtml, /✓ 96/);
        const reportHtml = sharedQrMod.renderIpNetReportBodyHtml({
            report: diagRes.json.report,
            isZh: true
        });
        assert.match(reportHtml, /IPPure/);
        assert.match(reportHtml, /96 \/ 100/);
    } finally {
        await h.close();
    }
});
