// SPDX-License-Identifier: AGPL-3.0-or-later
// 8-Axis Adversarial Chaos Test Suite for 2026-12-22 fix commits:
// - 710ad31 (v1.0.174): Vault auto-provisioned devices for imported accounts, BrowserLeaks/IPQS Tor ASN & cross-cell
//   false-positive fixes, compact reputation pill & Vault workspace UI hardening
// - e8396f9 (v1.0.175): Ziniao RFC 8252 OAuth loopback guard + dynamic local port allowlist, profile reuse EEXIST/lease
//   noise suppression + Firefox proxy kill-switch prefs, netd crash loopback circuit-breaker + proxy-relay transient
//   retry, http2socks percent-encoded auth + ipv4Only + fail-closed private block, fail-closed Antigravity eligibility
// - a807cd9 (v1.0.177): Cloud Console UI vaultRefreshingEligibilityIds lookup guard

process.env.PING0_GATE = 'off';

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import { parseBrowserLeaksHtml, parseIpqsResponse } from '../fingerprint/desktop/ip-reputation.mjs';
import { renderIpReputationPillHtml } from '../fingerprint/shared/proxy-qr.mjs';
import {
    SENSITIVE_LOCAL_PORT_CATALOG,
    attachZiniaoSecurityGuardsToContext,
    isTrustedOAuthLoopbackCallback
} from '../fingerprint/src/camoufox/ziniao-security.js';
import { bindManagedProxy } from '../fingerprint/src/camoufox/network-policy.js';
import {
    detectNetdAvailability,
    startProfileNetworkEngine
} from '../fingerprint/desktop/netd-bridge.mjs';
import { startLocalProxyRelay } from '../fingerprint/desktop/proxy-relay.mjs';
import {
    createHttpToSocksServer,
    isPrivateHost,
    parseSocksUpstreamUrl,
    resolveDestinationForSocks
} from '../ops/scripts/http2socks.mjs';
import {
    AntigravityEligibilityError,
    ensureAntigravityProject,
    formatValidationUrlForAccount,
    normalizeProxyForCurl,
    probeAndEnsureAntigravityEligibility,
    proxiedCurlRequest,
    redactAntigravitySecrets,
    sanitizeAntigravityValidationUrl,
    selectManagedOnboardTier
} from '../extensions/google-antigravity/antigravity-eligibility.mjs';
import * as farmOauth from '../farm/core/antigravity-oauth.mjs';
import { runRtInPage, runValidationInPage } from '../farm/core/antigravity-followup.mjs';
import { openAccountProfile } from '../farm/core/account-profile.mjs';
import client, {
    createProfile,
    setCamoufoxModule,
    startProfile,
    stopAllActiveProfiles,
    stopProfile,
    unregisterProcessCleanupHooks
} from '../fingerprint/src/camoufox/client.js';
import { CamoufoxProfile } from '../fingerprint/src/camoufox/profile.js';
import logger from '../fingerprint/src/utils/logger.js';
import { validateSpecBeforeLaunch } from '../farm/core/profile-spec-v2.mjs';
import { VAULT_SCOPES } from '../ops/cloud-server/account-vault-contract.mjs';
import { generateKekRing } from '../ops/cloud-server/account-vault-crypto.mjs';
import { createAccountVaultBlobStore } from '../ops/cloud-server/account-vault-blobs.mjs';
import { createAccountVaultStore } from '../ops/cloud-server/account-vault-store.mjs';
import { createAccountVaultRouteHandler } from '../ops/cloud-server/account-vault-routes.mjs';
import { createVaultStreamRunner } from '../ops/cloud-server/vault-stream-runner.mjs';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const DESKTOP_ROOT = path.join(REPO_ROOT, 'fingerprint', 'desktop');
const require = createRequire(import.meta.url);

// Deterministic cleanup registries
const tempDirs = new Set();
const activeServers = new Set();
const activeSockets = new Set();
const serverSockets = new Map();

function makeTempDir(prefix = 'dec22-chaos-') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    try { fs.chmodSync(dir, 0o700); } catch { /* ignore */ }
    tempDirs.add(dir);
    return dir;
}

function trackServer(srv) {
    const socks = new Set();
    serverSockets.set(srv, socks);
    srv.on('connection', (sock) => {
        socks.add(sock);
        activeSockets.add(sock);
        sock.on('close', () => {
            socks.delete(sock);
            activeSockets.delete(sock);
        });
    });
    activeServers.add(srv);
    return srv;
}

async function closeServer(srv) {
    if (!srv) return;
    activeServers.delete(srv);
    const socks = serverSockets.get(srv);
    if (socks) {
        for (const s of socks) {
            try { s.destroy(); } catch { /* ignore */ }
        }
        serverSockets.delete(srv);
    }
    try { srv.closeAllConnections?.(); } catch { /* ignore */ }
    await new Promise((resolve) => {
        try { srv.close(() => resolve()); } catch { resolve(); }
    });
}

test.after(async () => {
    for (const sock of activeSockets) {
        try { sock.destroy(); } catch { /* ignore */ }
    }
    activeSockets.clear();
    for (const srv of [...activeServers]) {
        await closeServer(srv);
    }
    for (const dir of tempDirs) {
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
    tempDirs.clear();
});

function readExactBytes(sock, count, timeoutMs = 4000) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        const timer = setTimeout(() => {
            cleanup();
            reject(new Error(`Timed out reading ${count} bytes (got ${total})`));
        }, timeoutMs);
        function onData(chunk) {
            chunks.push(chunk);
            total += chunk.length;
            if (total >= count) {
                const buf = Buffer.concat(chunks);
                const exact = buf.subarray(0, count);
                const rest = buf.subarray(count);
                cleanup();
                if (rest.length > 0) sock.unshift(rest);
                resolve(exact);
            }
        }
        function onErr(err) {
            cleanup();
            reject(err);
        }
        function onClose() {
            cleanup();
            reject(new Error(`Socket closed early after ${total}/${count} bytes`));
        }
        function cleanup() {
            clearTimeout(timer);
            try { sock.pause(); } catch { /* ignore */ }
            sock.off('data', onData);
            sock.off('error', onErr);
            sock.off('close', onClose);
        }
        sock.on('data', onData);
        sock.once('error', onErr);
        sock.once('close', onClose);
        try { sock.resume(); } catch { /* ignore */ }
    });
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

function createChaosVaultPgSimulator() {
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
            const effDev = state.devices.find((d) => d.device_id === a.primary_device_id && (!d.account_id || d.account_id === a.id))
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
        if (norm.startsWith('INSERT INTO vault.machine_tokens (')) {
            const [id, name, machineId, tokenPrefix, tokenHash, scopes, ownerUserId, allowedCidrs, expiresAt, createdAt] = params;
            const row = {
                id,
                name,
                machine_id: machineId,
                token_prefix: tokenPrefix,
                token_hash: tokenHash,
                scopes: cloneVal(scopes),
                owner_user_id: ownerUserId || null,
                allowed_cidrs: cloneVal(allowedCidrs),
                expires_at: expiresAt || null,
                revoked_at: null,
                last_used_at: null,
                last_used_ip: null,
                created_at: createdAt
            };
            state.machine_tokens.push(row);
            return { rows: [cloneVal(row)] };
        }
        if (norm.includes('FROM vault.machine_tokens WHERE token_hash = $1')) {
            const row = state.machine_tokens.find((t) => t.token_hash === params[0]);
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('UPDATE vault.machine_tokens SET last_used_at =')) {
            const row = state.machine_tokens.find((t) => t.id === params[0]);
            if (row) {
                row.last_used_at = params[1];
                row.last_used_ip = params[2];
            }
            return { rows: [] };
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
        if (norm.startsWith('UPDATE vault.account_grants SET username_snapshot = $2,')) {
            const row = state.account_grants.find((g) => g.id === params[0]);
            if (row) {
                row.username_snapshot = params[1];
                row.perms = cloneVal(params[2]);
                row.execution_mode = params[3];
                row.max_session_minutes = Number(params[4]);
                row.expires_at = params[5];
                row.note = params[6];
                row.granted_by = params[7];
                row.updated_at = params[8];
                row.allow_proxy_geo_mismatch = Boolean(params[9]);
                row.revoked_at = null;
                row.revoked_by = null;
            }
            return { rows: row ? [cloneVal(row)] : [] };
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
                    const d = state.devices.find((x) => x.device_id === a.primary_device_id && (!x.account_id || x.account_id === a.id))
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
        throw new Error(`Unhandled SQL in chaos Vault simulator: ${norm}`);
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

// ============================================================================
// AXIS 1: BrowserLeaks / IPQS Adversarial HTML & Reputation Pill XSS Chaos
// ============================================================================
test('Chaos Axis 1: BrowserLeaks BGP.Tools ASN vs per-IP matrix, IPQS cross-cell bleed/ReDoS guard & reputation pill XSS fuzzing', () => {
    const buildBrowserLeaksHtml = ({ isp = 'CarrierNet', asn = 'AS135905', tags = [], usageType = 'Fixed Line ISP' }) => {
        const tagSpans = tags.map((t) => `<span title="tag-${t}">${t}</span>`).join(', ');
        return `
          <table>
            <tr><td>ISP</td><td>${isp}</td></tr>
            <tr><td>Network</td><td><a href="https://bgp.tools/as/${asn.replace(/^AS/i, '')}">${asn}</a> ${isp} <span class="row-tag">(${tagSpans})</span></td></tr>
            <tr><td>Usage Type</td><td>${usageType}</td></tr>
            <tr><td>Timezone</td><td>Asia/Ho_Chi_Minh <span class="row-tag">(<span title="ICT">ICT</span>)</span></td></tr>
          </table>
        `;
    };

    // 1a. Carrier/Business/Eyeball ASNs carrying ASN-wide TOR/VPSH/PROXY/VPN tags MUST NOT false-positive on clean IP usage types
    const carrierTagTypes = ['EYEBALL', 'DSL', 'RES', 'MOB', 'CABLE', 'BIZNET', 'ICRIT', 'TIER1', 'EDU', 'GOV'];
    const cleanUsages = ['Fixed Line ISP', 'Mobile ISP', 'Corporate / Business', 'Commercial', 'University / College / School'];
    for (const asnTag of carrierTagTypes) {
        for (const usageType of cleanUsages) {
            const parsed = parseBrowserLeaksHtml(
                buildBrowserLeaksHtml({ tags: ['VPSH', 'TOR', 'PROXY', 'VPN', asnTag], usageType }),
                '103.207.39.239',
                50
            );
            assert.ok(parsed, `Expected parsed BrowserLeaks payload for ${asnTag} / ${usageType}`);
            assert.equal(parsed.details.isTor, false, `ASN tag ${asnTag} + ${usageType} must NOT false-positive isTor`);
            assert.equal(parsed.details.isProxy, false, `ASN tag ${asnTag} + ${usageType} must NOT false-positive isProxy`);
            assert.equal(parsed.details.isVpn, false, `ASN tag ${asnTag} + ${usageType} must NOT false-positive isVpn`);
        }
    }

    // 1b. True IP-level threat Usage Types MUST still flag even when hosted on EYEBALL/BIZNET carrier ASNs (zero false-negative bypass!)
    const torOnEyeball = parseBrowserLeaksHtml(
        buildBrowserLeaksHtml({ tags: ['EYEBALL', 'BIZNET', 'TOR'], usageType: 'Tor Exit Node' }),
        '185.220.101.1',
        40
    );
    assert.equal(torOnEyeball.details.isTor, true, 'Per-IP Tor Exit Node usageType must ALWAYS flag isTor=true');
    assert.ok(torOnEyeball.riskScore >= 85);

    const proxyOnEyeball = parseBrowserLeaksHtml(
        buildBrowserLeaksHtml({ tags: ['EYEBALL', 'DSL'], usageType: 'Public Proxy' }),
        '198.51.100.22',
        40
    );
    assert.equal(proxyOnEyeball.details.isProxy, true, 'Per-IP Public Proxy usageType must ALWAYS flag isProxy=true');

    const vpnOnCarrier = parseBrowserLeaksHtml(
        buildBrowserLeaksHtml({ tags: ['MOB', 'TIER1'], usageType: 'Commercial VPN Service' }),
        '198.51.100.23',
        40
    );
    assert.equal(vpnOnCarrier.details.isVpn, true);

    const dcOnlyTor = parseBrowserLeaksHtml(
        buildBrowserLeaksHtml({ tags: ['VPSH', 'TOR'], usageType: 'Data Center / Web Hosting / Transit' }),
        '203.0.113.99',
        40
    );
    assert.equal(dcOnlyTor.details.isHosting, true);
    assert.equal(dcOnlyTor.details.isTor, true, 'Pure datacenter ASN without carrier/eyeball tags + TOR tag must flag isTor');

    // 1c. IPQS HTML cross-cell bleed vs wrapped positive tags + ReDoS resistance
    const ipqsAdversarialClean = parseIpqsResponse(`
      <div>Fraud Score: <b>0</b></div>
      <table>
        <tr><td>Active VPN</td><td><span class="badge">Clean</span></td><td>Yes Detected True</td></tr>
        <tr><td>Proxy Status</td><td><strong>False</strong></td><td>Detected</td></tr>
        <tr><td>Active Tor Node</td><td><span>None</span></td><td>True</td></tr>
        <tr><td>Recent Abuse</td><td>No</td><td>Yes</td></tr>
        <tr><td>Bot Status</td><td>Clean</td><td>Detected</td></tr>
      </table>
    `, '14.191.166.166', 75);
    assert.ok(ipqsAdversarialClean);
    assert.equal(ipqsAdversarialClean.riskScore, 0);
    assert.deepEqual(
        {
            vpn: ipqsAdversarialClean.details.vpn,
            proxy: ipqsAdversarialClean.details.proxy,
            tor: ipqsAdversarialClean.details.tor,
            recentAbuse: ipqsAdversarialClean.details.recentAbuse,
            bot: ipqsAdversarialClean.details.bot
        },
        { vpn: false, proxy: false, tor: false, recentAbuse: false, bot: false }
    );

    const ipqsAllFlagged = parseIpqsResponse(`
      <div>Fraud Score - 99</div>
      <div>Active VPN: <span class="red">Detected</span></div>
      <div>Proxy Status: <b>True</b></div>
      <div>Active Tor Node: <em>Yes</em></div>
      <div>Recent Abuse: <span>Detected</span></div>
      <div>Bot Status: <strong>Yes</strong></div>
    `, '185.220.101.9', 60);
    assert.ok(ipqsAllFlagged);
    assert.equal(ipqsAllFlagged.riskScore, 99);
    assert.deepEqual(
        {
            vpn: ipqsAllFlagged.details.vpn,
            proxy: ipqsAllFlagged.details.proxy,
            tor: ipqsAllFlagged.details.tor,
            recentAbuse: ipqsAllFlagged.details.recentAbuse,
            bot: ipqsAllFlagged.details.bot
        },
        { vpn: true, proxy: true, tor: true, recentAbuse: true, bot: true }
    );

    // Pathological 120KB HTML input ReDoS guard (< 300ms)
    const t0 = Date.now();
    const giantNoise = '<div>Fraud Score: 12</div>' + '<span>VPN</span> '.repeat(8000) + '<td>No</td>';
    const giantParsed = parseIpqsResponse(giantNoise, '1.2.3.4', 10);
    assert.ok(Date.now() - t0 < 300, 'parseIpqsResponse must complete rapidly without catastrophic backtracking');
    assert.equal(giantParsed?.riskScore, 12);

    // 1d. renderIpReputationPillHtml XSS & attribute-name injection chaos
    const xssPillBtn = renderIpReputationPillHtml(
        {
            overallScore: 96,
            verdict: 'clean',
            verdictLabel: '<img src=x onerror=alert(1)>纯净',
            verdictReason: '" onmouseover="evil()"'
        },
        {
            interactive: true,
            action: 'open" onclick="pwn()',
            idAttr: 'data-x" onload="hack',
            idValue: 'acct"><script>boom()</script>',
            extraStyle: 'color:red;" onfocus="bad()'
        }
    );
    assert.equal(xssPillBtn.includes('<script>'), false);
    assert.equal(xssPillBtn.includes('<img'), false);
    assert.equal(xssPillBtn.includes('onload="hack'), false);
    assert.match(xssPillBtn, /\bdata-id="acct&quot;&gt;&lt;script&gt;boom\(\)&lt;\/script&gt;"/);
    assert.match(xssPillBtn, /white-space:nowrap/);

    const xssPillSpan = renderIpReputationPillHtml(
        { overallScore: 15, recommendation: 'reject', verdictLabelZh: '<b>高危</b>' },
        { interactive: false, extraStyle: '" onclick="evil()' }
    );
    assert.match(xssPillSpan, /^<span class="pill danger"/);
    assert.equal(xssPillSpan.includes('<b>'), false);
    assert.match(xssPillSpan, /white-space:nowrap/);
});

// ============================================================================
// AXIS 2: Ziniao Security Guard RFC 8252 OAuth Loopback & Dynamic Port Storm
// ============================================================================
test('Chaos Axis 2: Ziniao OAuth loopback URL parser differentials, sensitive-port matrix, managed-proxy lock & 120-way route storm', async () => {
    // 2a. Valid edge cases: trailing dots, uppercase scheme/host, all 8 IdPs, all 5 callback paths, error= callbacks
    const validIdps = [
        'accounts.google.com',
        'oauth2.googleapis.com',
        'accounts.youtube.com',
        'login.microsoftonline.com',
        'github.com',
        'appleid.apple.com',
        'auth.openai.com',
        'claude.ai'
    ];
    const validPaths = ['/oauth-callback', '/oauth2callback/', '/auth/callback', '/oauth/callback/', '/callback'];
    for (let i = 0; i < validIdps.length; i += 1) {
        const idp = validIdps[i];
        const cbPath = validPaths[i % validPaths.length];
        const trailingDot = i % 2 === 0 ? '.' : '';
        const host = i % 2 === 0 ? `localhost${trailingDot}` : '127.0.0.1';
        const query = i % 3 === 0 ? 'state=st_ok&error=access_denied' : 'state=st_ok&code=4%2F0AfJohXn';
        assert.equal(
            isTrustedOAuthLoopbackCallback(`HTTP://${host}:54321${cbPath}?${query}`, {
                initiatorUrl: `HTTPS://${idp.toUpperCase()}${trailingDot}/o/oauth2/v2/auth`,
                method: 'get',
                resourceType: 'DOCUMENT',
                isMainFrame: true
            }),
            true,
            `Valid RFC 8252 redirect from ${idp} to ${cbPath} must pass`
        );
    }

    // 2b. Exhaustive sensitive port + VNC range rejection even when IdP, path & query are valid
    const sensitivePorts = [
        ...Object.keys(SENSITIVE_LOCAL_PORT_CATALOG).map(Number).filter((p) => p >= 1024),
        5900, 5901, 5905, 5910, // VNC range
        1, 22, 80, 443, 1023    // Privileged < 1024
    ];
    for (const port of sensitivePorts) {
        assert.equal(
            isTrustedOAuthLoopbackCallback(`http://127.0.0.1:${port}/oauth-callback?state=s&code=c`, {
                initiatorUrl: 'https://accounts.google.com/consent',
                method: 'GET',
                resourceType: 'document',
                isMainFrame: true
            }),
            false,
            `Sensitive or privileged port ${port} must NEVER be bypassed via OAuth callback path`
        );
    }

    // 2c. Parser differential & SSRF bypass vectors
    const bypassTargets = [
        'https://localhost:54321/oauth-callback?state=s&code=c',                // https to loopback
        'http://[::1]:54321/oauth-callback?state=s&code=c',                     // IPv6 loopback not in allowlist
        'http://127.0.0.2:54321/oauth-callback?state=s&code=c',                 // alternate 127/8
        'http://0.0.0.0:54321/oauth-callback?state=s&code=c',                   // wildcard bind
        'http://2130706433:54321/oauth-callback?state=s&code=c',                // decimal 127.0.0.1
        'http://0x7f000001:54321/oauth-callback?state=s&code=c',                // hex 127.0.0.1
        'http://0177.0.0.1:54321/oauth-callback?state=s&code=c',                // octal 127.0.0.1
        'http://127.1:54321/oauth-callback?state=s&code=c',                     // shorthand 127.0.0.1
        'http://localhost/oauth-callback?state=s&code=c',                       // default port 80 omitted
        'http://accounts.google.com@127.0.0.1:54321/oauth-callback?state=s&code=c', // userinfo spoofing
        'http://localhost:54321/oauth-callback/../json/version?state=s&code=c', // path traversal
        'http://localhost:54321/oauth-callback/%2e%2e/api?state=s&code=c',      // encoded traversal
        'http://localhost:54321/oauth-callback/sub?state=s&code=c',             // extra path segment
        'http://localhost:54321/oauth-callback#state=s&code=c',                 // hash smuggling without searchParams
        'http://localhost:54321/oauth-callback?state=&code=c',                  // empty state
        'http://localhost:54321/oauth-callback?state=s&code=&error='            // empty code & error
    ];
    for (const badUrl of bypassTargets) {
        assert.equal(
            isTrustedOAuthLoopbackCallback(badUrl, {
                initiatorUrl: 'https://accounts.google.com/signin/oauth',
                method: 'GET',
                resourceType: 'document',
                isMainFrame: true
            }),
            false,
            `SSRF vector must fail closed: ${badUrl}`
        );
    }

    // Subdomain & scheme initiator spoofing
    for (const badInit of [
        'https://sub.accounts.google.com/auth',
        'https://evil-accounts.google.com/auth',
        'https://accounts.google.com@evil.org/auth',
        'javascript:https://accounts.google.com/auth',
        'data:text/html,https://accounts.google.com'
    ]) {
        assert.equal(
            isTrustedOAuthLoopbackCallback('http://localhost:54321/oauth-callback?state=s&code=c', {
                initiatorUrl: badInit,
                method: 'GET',
                resourceType: 'document',
                isMainFrame: true
            }),
            false,
            `Spoofed initiator must fail closed: ${badInit}`
        );
    }

    // 2d. managed-proxy mode MUST forbid dynamic allowLocalPort AND block OAuth loopback callbacks
    const prevManagedOrigin = process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN;
    process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN = 'http://127.0.0.1:18080';
    let managedRouteHandler = null;
    let managedGuard = null;
    try {
        const managedBinding = bindManagedProxy({ server: 'http://127.0.0.1:18080' }, {});
        managedGuard = await attachZiniaoSecurityGuardsToContext(
            {
                route: async (_pat, fn) => { managedRouteHandler = fn; },
                unroute: async () => { managedRouteHandler = null; }
            },
            {
                profileId: 'acct-managed-chaos',
                portScanProtection: { mode: 'managed-proxy' },
                managedProxyBinding: managedBinding
            }
        );
        assert.throws(
            () => managedGuard.allowLocalPort(54321),
            (err) => err?.code === 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING'
        );
        let managedAction = null;
        await managedRouteHandler(
            {
                continue: async () => { managedAction = 'continue'; },
                abort: async (code) => { managedAction = `abort:${code}`; }
            },
            {
                url: () => 'http://localhost:54321/oauth-callback?state=s&code=c',
                method: () => 'GET',
                resourceType: () => 'document',
                frame: () => ({
                    url: () => 'https://accounts.google.com/o/oauth2/auth',
                    parentFrame: () => null
                })
            }
        );
        assert.equal(managedAction, 'abort:connectionrefused', 'managed-proxy mode must never permit loopback exceptions');
    } finally {
        if (prevManagedOrigin === undefined) delete process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN;
        else process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN = prevManagedOrigin;
        await managedGuard?.detach();
    }

    // 2e. url-only mode: detached frame exception resilience, invalid port bounds, and 120-request concurrent storm
    let urlOnlyHandler = null;
    const blocked = [];
    const guard = await attachZiniaoSecurityGuardsToContext(
        {
            route: async (_pat, fn) => { urlOnlyHandler = fn; },
            unroute: async () => { urlOnlyHandler = null; }
        },
        {
            profileId: 'acct-storm-chaos',
            mode: 'url-only',
            onBlockedAttempt: (ev) => blocked.push(ev)
        }
    );

    for (const invalidPort of [0, -1, 65536, 1.5, NaN, 'not-a-port']) {
        assert.throws(() => guard.allowLocalPort(invalidPort), RangeError);
    }
    assert.equal(guard.revokeLocalPort('bad'), false);

    // Detached frame throwing inside req.frame() must fail closed cleanly without throwing out of route handler
    let throwingFrameAction = null;
    await urlOnlyHandler(
        {
            continue: async () => { throwingFrameAction = 'continue'; },
            abort: async (code) => { throwingFrameAction = `abort:${code}`; }
        },
        {
            url: () => 'http://localhost:54321/oauth-callback?state=s&code=c',
            method: () => 'GET',
            resourceType: () => 'document',
            frame: () => { throw new Error('Frame was detached'); }
        }
    );
    assert.equal(throwingFrameAction, 'abort:connectionrefused');

    // 120-way concurrent mixed traffic storm
    guard.allowLocalPort(56789);
    const tasks = Array.from({ length: 120 }, async (_, idx) => {
        let act = null;
        const route = {
            continue: async () => { act = 'continue'; },
            abort: async (c) => { act = `abort:${c}`; }
        };
        const bucket = idx % 6;
        if (bucket === 0) {
            // Genuine top-level OAuth redirect -> continue
            await urlOnlyHandler(route, {
                url: () => `http://127.0.0.1:${51000 + idx}/oauth-callback?state=s${idx}&code=c${idx}`,
                method: () => 'GET',
                resourceType: () => 'document',
                frame: () => ({ url: () => 'https://accounts.google.com/consent', parentFrame: () => null })
            });
            assert.equal(act, 'continue');
        } else if (bucket === 1) {
            // Dynamically allowlisted port 56789 -> continue
            await urlOnlyHandler(route, {
                url: () => `http://localhost:56789/custom?i=${idx}`,
                method: () => 'GET',
                resourceType: () => 'fetch',
                frame: () => ({ url: () => 'https://accounts.google.com/', parentFrame: () => null })
            });
            assert.equal(act, 'continue');
        } else if (bucket === 2) {
            // Iframe OAuth callback spoof (parentFrame !== null) -> abort!
            await urlOnlyHandler(route, {
                url: () => `http://localhost:${52000 + idx}/oauth-callback?state=s${idx}&code=c${idx}`,
                method: () => 'GET',
                resourceType: () => 'document',
                frame: () => ({ url: () => 'https://accounts.google.com/consent', parentFrame: () => ({}) })
            });
            assert.equal(act, 'abort:connectionrefused');
        } else if (bucket === 3) {
            // XHR/fetch port scan from Google or evil site -> abort!
            await urlOnlyHandler(route, {
                url: () => `http://127.0.0.1:9222/json/version?i=${idx}`,
                method: () => 'GET',
                resourceType: () => 'fetch',
                frame: () => ({ url: () => 'https://evil.example/', parentFrame: () => null })
            });
            assert.equal(act, 'abort:connectionrefused');
        } else if (bucket === 4) {
            // Internal browser scheme probe -> abort!
            await urlOnlyHandler(route, {
                url: () => 'about:config',
                method: () => 'GET',
                resourceType: () => 'document',
                frame: () => ({ url: () => 'https://evil.example/', parentFrame: () => null })
            });
            assert.equal(act, 'abort:accessdenied');
        } else {
            // Normal external HTTPS traffic -> continue
            await urlOnlyHandler(route, {
                url: () => `https://www.google.com/search?q=${idx}`,
                method: () => 'GET',
                resourceType: () => 'document',
                frame: () => ({ url: () => 'https://www.google.com/', parentFrame: () => null })
            });
            assert.equal(act, 'continue');
        }
    });
    await Promise.all(tasks);

    assert.equal(guard.revokeLocalPort(56789), true);
    assert.deepEqual(guard.getAllowedLocalPorts(), []);
    let postRevokeAct = null;
    await urlOnlyHandler(
        {
            continue: async () => { postRevokeAct = 'continue'; },
            abort: async (c) => { postRevokeAct = `abort:${c}`; }
        },
        {
            url: () => 'http://localhost:56789/custom',
            method: () => 'GET',
            resourceType: () => 'fetch',
            frame: () => ({ url: () => 'https://accounts.google.com/', parentFrame: () => null })
        }
    );
    assert.equal(postRevokeAct, 'abort:connectionrefused');
    await guard.detach();
});

// ============================================================================
// AXIS 3: netd-bridge Crash Circuit-Breaker & proxy-relay Sticky-Peer Chaos
// ============================================================================
test('Chaos Axis 3: netd SIGKILL arms fail-closed SOCKS5/HTTP circuit-breaker & proxy-relay survives transient 0x01 / mid-backoff aborts', async (t) => {
    // 3a. Live startProfileNetworkEngine with mock netd child that gets SIGKILLed mid-flight
    const tmpDir = makeTempDir('netd-cb-chaos-');
    const dummyUp = trackServer(net.createServer((s) => s.destroy()));
    await new Promise((r) => dummyUp.listen(0, '127.0.0.1', r));
    const dummyUpPort = dummyUp.address().port;

    const pidFile = path.join(tmpDir, 'mock-netd.pid');
    const mockNetdBin = path.join(tmpDir, 'mock-netd.mjs');
    fs.writeFileSync(
        mockNetdBin,
        `#!${process.execPath}
import fs from 'node:fs';
import net from 'node:net';
const iniPath = process.argv[process.argv.indexOf('-c') + 1];
const raw = fs.readFileSync(iniPath, 'utf8');
const m = /listen=127\\.0\\.0\\.1:(\\d+);mode=mixed/.exec(raw);
const port = Number(m[1]);
const srv = net.createServer((sock) => {
    sock.once('data', () => sock.end('MOCK_NETD_ALIVE'));
});
srv.listen(port, '127.0.0.1', () => {
    fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));
});
`,
        { mode: 0o755 }
    );

    const origExistsSync = fs.existsSync;
    const unexpectedExits = [];
    let netdEng = null;
    try {
        fs.existsSync = (p) => {
            const s = String(p || '');
            if (s.includes(`${path.sep}vendor${path.sep}netd${path.sep}`)) return true;
            return origExistsSync.call(fs, p);
        };
        assert.equal(detectNetdAvailability({ platform: 'darwin' }).available, true);

        netdEng = await startProfileNetworkEngine(
            'acct-netd-kill-chaos',
            { kind: 'socks5', host: '127.0.0.1', port: dummyUpPort },
            { engine: 'xfrpc-netd', dns_disguise: 'remote-proxy', udp_mode: 'block-udp', tcp2udp_enable: false },
            {
                platform: 'darwin',
                netdBin: mockNetdBin,
                onNetdUnexpectedExit: (ev) => unexpectedExits.push(ev)
            }
        );
        assert.equal(netdEng.engine, 'xfrpc-netd');
        const proxyPort = netdEng.port;
        const netdPid = Number(fs.readFileSync(pidFile, 'utf8').trim());
        assert.ok(netdPid > 0);

        // Abruptly SIGKILL netd to simulate OOM / crash
        process.kill(netdPid, 'SIGKILL');

        // Wait for unexpected-exit hook + circuit-breaker listener on proxyPort
        for (let i = 0; i < 40 && unexpectedExits.length === 0; i += 1) {
            await new Promise((r) => setTimeout(r, 25));
        }
        assert.equal(unexpectedExits.length, 1);
        assert.equal(unexpectedExits[0].profileId, 'acct-netd-kill-chaos');
        assert.equal(unexpectedExits[0].signal, 'SIGKILL');

        // Brief settle for circuitBreakerServer.listen()
        await new Promise((r) => setTimeout(r, 40));

        // Concurrent SOCKS5 + HTTP requests to crashed proxyPort MUST fail-closed via circuit breaker
        const [socksReplies, httpReplies] = await Promise.all([
            Promise.all(
                Array.from({ length: 6 }, async () => {
                    const sock = net.connect(proxyPort, '127.0.0.1');
                    activeSockets.add(sock);
                    await new Promise((res, rej) => {
                        sock.once('connect', res);
                        sock.once('error', rej);
                    });
                    sock.write(Buffer.from([0x05, 0x01, 0x00]));
                    const greet = await readExactBytes(sock, 2);
                    assert.deepEqual([...greet], [0x05, 0x00]);
                    sock.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xbb]));
                    const rep = await readExactBytes(sock, 10);
                    sock.destroy();
                    return rep[1];
                })
            ),
            Promise.all(
                Array.from({ length: 6 }, async () => {
                    const sock = net.connect(proxyPort, '127.0.0.1');
                    activeSockets.add(sock);
                    await new Promise((res, rej) => {
                        sock.once('connect', res);
                        sock.once('error', rej);
                    });
                    sock.write('CONNECT accounts.google.com:443 HTTP/1.1\r\nHost: accounts.google.com:443\r\n\r\n');
                    const text = await new Promise((res) => {
                        let buf = '';
                        sock.on('data', (d) => { buf += d.toString('utf8'); });
                        sock.once('close', () => res(buf));
                    });
                    return text;
                })
            )
        ]);

        assert.deepEqual(socksReplies, [0x01, 0x01, 0x01, 0x01, 0x01, 0x01], 'Circuit breaker must return SOCKS5 REP=0x01');
        for (const h of httpReplies) {
            assert.match(h, /^HTTP\/1\.1 503 Proxy Disconnected \(Direct Egress Blocked\)/);
        }

        // Open an idle silent socket to circuit breaker and immediately call close() -> must destroy active sockets cleanly
        const idleSock = net.connect(proxyPort, '127.0.0.1');
        activeSockets.add(idleSock);
        await new Promise((res) => idleSock.once('connect', res));
        await netdEng.close();
        netdEng = null;

        // Verify proxyPort is now completely closed (ECONNREFUSED)
        await assert.rejects(
            () => new Promise((res, rej) => {
                const probe = net.connect(proxyPort, '127.0.0.1');
                probe.once('connect', () => { probe.destroy(); res(); });
                probe.once('error', rej);
            })
        );
    } finally {
        fs.existsSync = origExistsSync;
        try { await netdEng?.close?.(); } catch { /* ignore */ }
        await closeServer(dummyUp);
    }

    // 3b. Live startLocalProxyRelay chaotic upstream SOCKS5 fault injection
    const echoTarget = trackServer(net.createServer((sock) => {
        sock.on('data', (d) => sock.write(Buffer.concat([Buffer.from('ECHO:'), d])));
    }));
    await new Promise((r) => echoTarget.listen(0, '127.0.0.1', r));
    const echoPort = echoTarget.address().port;

    const attemptsByPort = new Map();
    let modeByTargetPort = new Map();
    const chaoticUpstream = trackServer(net.createServer(async (sock) => {
        try {
            const gHead = await readExactBytes(sock, 2);
            await readExactBytes(sock, gHead[1]);
            sock.write(Buffer.from([0x05, 0x00]));
            const reqHead = await readExactBytes(sock, 4);
            let dstHost = '';
            if (reqHead[3] === 0x01) {
                const ipb = await readExactBytes(sock, 4);
                dstHost = [...ipb].join('.');
            } else if (reqHead[3] === 0x03) {
                const lenB = await readExactBytes(sock, 1);
                dstHost = (await readExactBytes(sock, lenB[0])).toString('utf8');
            }
            const portB = await readExactBytes(sock, 2);
            const dstPort = portB.readUInt16BE(0);
            const n = (attemptsByPort.get(dstPort) || 0) + 1;
            attemptsByPort.set(dstPort, n);

            const faultMode = modeByTargetPort.get(dstPort) || 'drop_then_01_then_ok';
            if (faultMode === 'drop_then_01_then_ok') {
                if (n === 1) {
                    // Attempt 1: premature TCP RST/FIN mid-reply
                    sock.destroy();
                    return;
                }
                if (n === 2) {
                    // Attempt 2: transient REP=0x01 general failure
                    sock.end(Buffer.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                    return;
                }
            } else if (faultMode === 'deterministic_refused_05') {
                sock.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                return;
            } else if (faultMode === 'slow_01_for_abort') {
                sock.end(Buffer.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                return;
            }

            // Forward to local echoTarget
            const targetSock = net.connect(echoPort, dstHost === 'echo.test' ? '127.0.0.1' : dstHost, () => {
                activeSockets.add(targetSock);
                sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x10, 0x00]));
                targetSock.pipe(sock);
                sock.pipe(targetSock);
            });
            targetSock.on('error', () => sock.destroy());
            sock.on('error', () => targetSock.destroy());
        } catch {
            try { sock.destroy(); } catch { /* ignore */ }
        }
    }));
    await new Promise((r) => chaoticUpstream.listen(0, '127.0.0.1', r));

    const anomalies = [];
    const relay = await startLocalProxyRelay(
        { kind: 'socks5', host: '127.0.0.1', port: chaoticUpstream.address().port },
        {
            blockPrivateTargets: false,
            onAnomaly: (ev) => anomalies.push(ev)
        }
    );
    t.after(async () => {
        try { await relay.close(); } catch { /* ignore */ }
        await closeServer(chaoticUpstream);
        await closeServer(echoTarget);
    });

    async function dialViaRelay(virtualPort, payload = 'ping') {
        const s = net.connect(relay.port, '127.0.0.1');
        activeSockets.add(s);
        await new Promise((res, rej) => {
            s.once('connect', res);
            s.once('error', rej);
        });
        s.write(Buffer.from([0x05, 0x01, 0x00]));
        const g = await readExactBytes(s, 2);
        assert.deepEqual([...g], [0x05, 0x00]);
        const hostBuf = Buffer.from('echo.test', 'utf8');
        const portBuf = Buffer.alloc(2);
        portBuf.writeUInt16BE(virtualPort, 0);
        s.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]), hostBuf, portBuf]));
        const rep = await readExactBytes(s, 10);
        if (rep[1] !== 0x00) {
            s.destroy();
            return { rep: rep[1], data: null };
        }
        s.write(payload);
        const echoed = await readExactBytes(s, Buffer.byteLength(`ECHO:${payload}`));
        s.destroy();
        return { rep: 0x00, data: echoed.toString('utf8') };
    }

    // Case 1: drop on #1, REP=0x01 on #2, REP=0x00 on #3 -> transparent recovery!
    modeByTargetPort.set(9001, 'drop_then_01_then_ok');
    const recRes = await dialViaRelay(9001, 'recovered-payload');
    assert.equal(recRes.rep, 0x00);
    assert.equal(recRes.data, 'ECHO:recovered-payload');
    assert.equal(attemptsByPort.get(9001), 3);

    // Case 2: deterministic REP=0x05 -> MUST NOT retry (attempts === 1)
    modeByTargetPort.set(9002, 'deterministic_refused_05');
    const detRes = await dialViaRelay(9002);
    assert.equal(detRes.rep, 0x05);
    assert.equal(attemptsByPort.get(9002), 1, 'Deterministic REP=0x05 must fail immediately without retry');
    assert.ok(anomalies.some((a) => a.reason === 'upstream_socks_rejected' && a.repCode === 0x05));

    // Case 3: client aborts during 150ms retry backoff -> must NOT dial attempt #2
    modeByTargetPort.set(9003, 'slow_01_for_abort');
    const abortSock = net.connect(relay.port, '127.0.0.1');
    activeSockets.add(abortSock);
    await new Promise((res) => abortSock.once('connect', res));
    abortSock.write(Buffer.from([0x05, 0x01, 0x00]));
    await readExactBytes(abortSock, 2);
    const hostB = Buffer.from('echo.test', 'utf8');
    const portB = Buffer.alloc(2);
    portB.writeUInt16BE(9003, 0);
    abortSock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hostB.length]), hostB, portB]));
    // Wait until attempt 1 hits upstream, then immediately destroy client during 150ms backoff
    for (let i = 0; i < 20 && !attemptsByPort.get(9003); i += 1) {
        await new Promise((r) => setTimeout(r, 10));
    }
    abortSock.destroy();
    await new Promise((r) => setTimeout(r, 260));
    assert.equal(attemptsByPort.get(9003), 1, 'Cancelled client socket must prevent retry dial');
});

// ============================================================================
// AXIS 4: http2socks Malformed Percent-Encoding, Fail-Closed Private Block & Retry Chaos
// ============================================================================
test('Chaos Axis 4: http2socks malformed percent-encoding resilience, --block-private SSRF guard, IPv6 CONNECT & upstream retry', async (t) => {
    // 4a. Malformed percent-encoding (%E0%A4%A) must NOT throw URIError; valid complex DataImpulse credentials decode cleanly
    const malformedCreds = parseSocksUpstreamUrl('socks5h://user%E0%A4%A:pass%ZZ%401@gw.dataimpulse.com:12474');
    assert.ok(malformedCreds);
    assert.equal(malformedCreds.host, 'gw.dataimpulse.com');
    assert.equal(malformedCreds.port, 12474);
    assert.equal(malformedCreds.userId, 'user%E0%A4%A');
    assert.equal(malformedCreds.password, 'pass%ZZ%401');

    const ipv6Upstream = parseSocksUpstreamUrl('socks5://u%3B1:p%3A2@[2001:db8::abcd]:1085');
    assert.deepEqual(ipv6Upstream, {
        host: '2001:db8::abcd',
        port: 1085,
        type: 5,
        userId: 'u;1',
        password: 'p:2'
    });

    for (const invalidRaw of ['', 'http://127.0.0.1:8080', 'wireguard://1.2.3.4:51820', 'socks5://:99999', 'not a url']) {
        assert.equal(parseSocksUpstreamUrl(invalidRaw), null);
    }

    // 4b. Private/link-local/loopback matrix
    for (const priv of ['localhost', '127.0.0.1', '127.99.88.77', '::1', '[::1]', '10.0.0.1', '192.168.1.254', '172.16.0.1', '172.31.255.1', '169.254.169.254']) {
        assert.equal(isPrivateHost(priv), true, `Must classify ${priv} as private`);
    }
    for (const pub of ['172.15.0.1', '172.32.0.1', '142.250.204.10', 'oauth2.googleapis.com']) {
        assert.equal(isPrivateHost(pub), false, `Must classify ${pub} as public`);
    }

    // 4c. Live createHttpToSocksServer with blockPrivate=true + flaky SOCKS5 upstream
    const prevRetry = process.env.H2S_RETRY;
    process.env.H2S_RETRY = '2';

    const targetOrigin = trackServer(http.createServer((req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ path: req.url, host: req.headers.host }));
    }));
    await new Promise((r) => targetOrigin.listen(0, '127.0.0.1', r));
    const originPort = targetOrigin.address().port;

    let socksConnectCount = 0;
    const seenDestinations = [];
    const mockSocks = trackServer(net.createServer(async (sock) => {
        try {
            const g = await readExactBytes(sock, 2);
            const methods = await readExactBytes(sock, g[1]);
            if (methods.includes(0x02)) {
                sock.write(Buffer.from([0x05, 0x02]));
                const uVer = await readExactBytes(sock, 2);
                const uBuf = await readExactBytes(sock, uVer[1]);
                const pLen = await readExactBytes(sock, 1);
                const pBuf = await readExactBytes(sock, pLen[0]);
                assert.equal(uBuf.toString('utf8'), 'cr.VN;sessttl.30');
                assert.equal(pBuf.toString('utf8'), 'p@ss:1');
                sock.write(Buffer.from([0x01, 0x00]));
            } else {
                sock.write(Buffer.from([0x05, 0x00]));
            }
            const head = await readExactBytes(sock, 4);
            let dst = '';
            if (head[3] === 0x01) {
                dst = [...(await readExactBytes(sock, 4))].join('.');
            } else if (head[3] === 0x03) {
                const l = await readExactBytes(sock, 1);
                dst = (await readExactBytes(sock, l[0])).toString('utf8');
            } else if (head[3] === 0x04) {
                await readExactBytes(sock, 16);
                dst = 'ipv6-literal';
            }
            const pb = await readExactBytes(sock, 2);
            const port = pb.readUInt16BE(0);
            socksConnectCount += 1;
            seenDestinations.push({ atyp: head[3], dst, port });

            // Fail first CONNECT to port 443 to exercise H2S_RETRY backoff
            if (port === 443 && socksConnectCount === 1) {
                sock.end(Buffer.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                return;
            }
            const up = net.connect(originPort, '127.0.0.1', () => {
                activeSockets.add(up);
                sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x10, 0x00]));
                up.pipe(sock);
                sock.pipe(up);
            });
            up.on('error', () => sock.destroy());
            sock.on('error', () => up.destroy());
        } catch {
            try { sock.destroy(); } catch { /* ignore */ }
        }
    }));
    await new Promise((r) => mockSocks.listen(0, '127.0.0.1', r));

    const parsedUp = parseSocksUpstreamUrl(
        `socks5h://cr.VN%3Bsessttl.30:p%40ss%3A1@127.0.0.1:${mockSocks.address().port}`
    );
    const h2s = trackServer(createHttpToSocksServer({
        upstream: parsedUp,
        ipv4Only: false,
        blockPrivate: true
    }));
    await new Promise((r) => h2s.listen(0, '127.0.0.1', r));
    const h2sPort = h2s.address().port;

    t.after(async () => {
        if (prevRetry === undefined) delete process.env.H2S_RETRY;
        else process.env.H2S_RETRY = prevRetry;
        await closeServer(h2s);
        await closeServer(mockSocks);
        await closeServer(targetOrigin);
    });

    // 4d. Private HTTP GET & HTTP CONNECT & cloud metadata 169.254.169.254 MUST return 403 Forbidden (zero direct bypass!)
    for (const blockedTarget of [
        `http://127.0.0.1:${originPort}/secret`,
        'http://169.254.169.254/latest/meta-data/',
        'http://192.168.1.1/admin',
        'http://[::1]:8080/internal'
    ]) {
        const status = await new Promise((resolve, reject) => {
            const req = http.request({
                host: '127.0.0.1',
                port: h2sPort,
                method: 'GET',
                path: blockedTarget
            }, (res) => {
                res.resume();
                resolve(res.statusCode);
            });
            req.once('error', reject);
            req.end();
        });
        assert.equal(status, 403, `Expected 403 for private target ${blockedTarget} under --block-private`);
    }

    // Private CONNECT 127.0.0.1:9222 and [::1]:9222 -> 403 Forbidden
    for (const connectHost of ['127.0.0.1:9222', '[::1]:9222', '169.254.169.254:80']) {
        const line = await new Promise((resolve) => {
            const s = net.connect(h2sPort, '127.0.0.1', () => {
                s.write(`CONNECT ${connectHost} HTTP/1.1\r\nHost: ${connectHost}\r\n\r\n`);
            });
            activeSockets.add(s);
            let out = '';
            s.on('data', (d) => { out += d.toString('utf8'); });
            s.once('close', () => resolve(out));
        });
        assert.match(line, /^HTTP\/1\.1 403 Forbidden/);
    }

    // Malformed relative path & raw garbage -> 400 / clean destroy without crashing server
    const badUrlStatus = await new Promise((resolve) => {
        const s = net.connect(h2sPort, '127.0.0.1', () => {
            s.write('GET /relative-not-proxy-url HTTP/1.1\r\nHost: example.com\r\n\r\n');
        });
        activeSockets.add(s);
        let out = '';
        s.on('data', (d) => { out += d.toString('utf8'); });
        s.once('close', () => resolve(out));
    });
    assert.match(badUrlStatus, /^HTTP\/1\.1 400/);

    // Public CONNECT recovers on retry #2 after transient SOCKS5 0x01 on attempt #1, AND IPv6 bracketed CONNECT parses cleanly
    const connectResp = await new Promise((resolve, reject) => {
        const s = net.connect(h2sPort, '127.0.0.1', () => {
            s.write('CONNECT public.example.com:443 HTTP/1.1\r\nHost: public.example.com:443\r\n\r\n');
        });
        activeSockets.add(s);
        let buf = '';
        s.on('data', (d) => {
            buf += d.toString('utf8');
            if (buf.includes('\r\n\r\n') && !buf.includes('GET /hello')) {
                s.write('GET /hello HTTP/1.1\r\nHost: public.example.com\r\nConnection: close\r\n\r\n');
            }
        });
        s.once('error', reject);
        s.once('close', () => resolve(buf));
    });
    assert.match(connectResp, /HTTP\/1\.1 200 Connection Established/);
    assert.match(connectResp, /"path":"\/hello"/);
    assert.equal(socksConnectCount, 2, 'CONNECT should have retried once after transient SOCKS5 rejection');

    // IPv4-only cache & fallback behavior when resolver returns empty
    const emptyResolved = await resolveDestinationForSocks(
        { host: 'no-a-record.invalid', port: 443 },
        { ipv4Only: true, resolver4: async () => [] }
    );
    assert.deepEqual(emptyResolved, { host: 'no-a-record.invalid', port: 443 });
});

// ============================================================================
// AXIS 5: Antigravity Fail-Closed Proxy Transport, Env Poisoning, CRLF & Followup Chaos
// ============================================================================
test('Chaos Axis 5: Antigravity CRLF/WireGuard/env-poisoning transport guard, transient curl exit retries, LRO phish URL sanitization & runRtInPage cleanup', async (t) => {
    // 5a. CRLF / Null-byte / WireGuard / missing-proxy injection matrix across BOTH shared & farm modules
    const badProxies = [
        'socks5://127.0.0.1:1080\nurl = "http://169.254.169.254/pwn"',
        'http://127.0.0.1:8080\r\nnoproxy = "*"',
        'socks5://127.0.0.1:1080\0evil',
        'wireguard://1.2.3.4:51820',
        'ftp://127.0.0.1:21',
        'socks5://127.0.0.1:0',
        'socks5://127.0.0.1:70000',
        'socks5://127.0.0.1'
    ];
    for (const bad of badProxies) {
        assert.throws(
            () => normalizeProxyForCurl(bad, { requireProxy: true, targetUrl: 'https://oauth2.googleapis.com/token' }),
            AntigravityEligibilityError
        );
        assert.throws(
            () => farmOauth.normalizeCurlProxy(bad, { requireProxy: true, targetUrl: 'https://oauth2.googleapis.com/token' })
        );
    }
    assert.throws(
        () => normalizeProxyForCurl({ type: 'wireguard', host: '1.2.3.4', port: 51820 }, { requireProxy: true }),
        (err) => err?.code === 'vault_wireguard_unsupported' && err?.httpStatus === 422
    );
    assert.equal(
        normalizeProxyForCurl(
            { type: 'socks5', host: '2001:db8::99', port: 1080, username: 'cr.vn;1', password: 'p@2' },
            { requireProxy: true }
        ),
        'socks5h://cr.vn%3B1:p%402@[2001:db8::99]:1080'
    );
    assert.equal(
        normalizeProxyForCurl('socks4://127.0.0.1:1080', { requireProxy: true }),
        'socks4a://127.0.0.1:1080'
    );

    // 5b. Live curl shim verifying OS proxy env scrubbing, -q flag, zero secret args in argv, transient exit code retries & secret redaction
    const shimDir = makeTempDir('curl-chaos-shim-');
    const stateFile = path.join(shimDir, 'curl-calls.json');
    const modeFile = path.join(shimDir, 'curl-mode.txt');
    const curlShim = path.join(shimDir, 'curl');
    fs.writeFileSync(stateFile, '[]', 'utf8');
    fs.writeFileSync(
        curlShim,
        `#!${process.execPath}
import fs from 'node:fs';
let stdin = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => { stdin += c; });
process.stdin.on('end', () => {
    const calls = JSON.parse(fs.readFileSync(${JSON.stringify(stateFile)}, 'utf8'));
    const leakedEnv = ['HTTP_PROXY','http_proxy','HTTPS_PROXY','https_proxy','ALL_PROXY','all_proxy','NO_PROXY','no_proxy']
        .filter((k) => process.env[k] !== undefined);
    calls.push({ argv: process.argv.slice(2), leakedEnv, stdin });
    fs.writeFileSync(${JSON.stringify(stateFile)}, JSON.stringify(calls));
    const mode = fs.readFileSync(${JSON.stringify(modeFile)}, 'utf8').trim();
    if (mode === 'transient_then_200') {
        if (calls.length <= 2) {
            process.stderr.write('curl: (56) Proxy CONNECT aborted by socks5h://user:SuperSecretPass@127.0.0.1:1080\\n');
            process.exit(calls.length === 1 ? 7 : 56);
        }
        process.stdout.write(JSON.stringify({ access_token: 'ya29.RecoveredToken', expires_in: 3600 }) + '\\n200');
        process.exit(0);
    }
    if (mode === 'non_transient_6') {
        process.stderr.write('curl: (6) Could not resolve proxy\\n');
        process.exit(6);
    }
    if (mode === 'permanent_drop_97') {
        process.stderr.write('curl: (97) Can not complete SOCKS5 connection with 1//0eRawRefreshLeak and GOCSPX-RawSecretLeak\\n');
        process.exit(97);
    }
    if (mode === 'lro_chaos') {
        if (stdin.includes('loadCodeAssist')) {
            const loadIdx = calls.filter((c) => c.stdin.includes('loadCodeAssist')).length;
            if (loadIdx === 1) {
                process.stdout.write(JSON.stringify({
                    allowedTiers: [
                        { id: 'standard-tier', isDefault: true, userDefinedCloudaicompanionProject: true },
                        { tier_id: 'free-tier', is_default: false, user_defined_cloudaicompanion_project: false }
                    ],
                    ineligibleTiers: []
                }) + '\\n200');
            } else {
                process.stdout.write(JSON.stringify({
                    allowedTiers: [],
                    ineligibleTiers: [
                        { tierId: 'free-tier', reasonCode: 'VALIDATION_REQUIRED', validationUrl: 'https://evil.phish.example/steal?code=1' }
                    ]
                }) + '\\n200');
            }
            process.exit(0);
        }
        if (stdin.includes('onboardUser')) {
            const obIdx = calls.filter((c) => c.stdin.includes('onboardUser')).length;
            // First onboardUser returns done:true with empty response -> forces second loadCodeAssist check
            process.stdout.write(JSON.stringify({ done: obIdx >= 1, response: {} }) + '\\n200');
            process.exit(0);
        }
    }
});
`,
        { mode: 0o755 }
    );

    const poisonedEnv = {
        ...process.env,
        PATH: `${shimDir}${path.delimiter}${process.env.PATH || ''}`,
        HTTP_PROXY: 'http://direct-leak.invalid:8080',
        HTTPS_PROXY: 'http://direct-leak.invalid:8080',
        ALL_PROXY: 'socks5://direct-leak.invalid:1080',
        NO_PROXY: '*',
        no_proxy: '*',
        ANTIGRAVITY_OAUTH_CLIENT_SECRET: 'GOCSPX-ChaosUnitSecret'
    };

    // Subcase 1: Transient exit codes 7 -> 56 -> HTTP 200 recovery over exact same socks5h proxy
    fs.writeFileSync(modeFile, 'transient_then_200', 'utf8');
    fs.writeFileSync(stateFile, '[]', 'utf8');
    const recCurl = await proxiedCurlRequest({
        method: 'POST',
        url: 'https://oauth2.googleapis.com/token',
        form: { refresh_token: '1//0eSecretTok' },
        proxy: 'socks5://user:SuperSecretPass@127.0.0.1:1080',
        requireProxy: true,
        retries: 2,
        env: poisonedEnv
    });
    assert.equal(recCurl.ok, true);
    assert.equal(recCurl.status, 200);
    const recordedCalls = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(recordedCalls.length, 3);
    for (const c of recordedCalls) {
        assert.deepEqual(c.leakedEnv, [], 'All OS proxy/NO_PROXY env vars MUST be scrubbed from curl child');
        assert.equal(c.argv.includes('-q'), true, 'curl must run with -q to ignore ~/.curlrc');
        assert.equal(c.argv.join(' ').includes('SuperSecretPass'), false, 'Secrets must NEVER appear in process.argv');
        assert.equal(c.argv.join(' ').includes('1//0eSecretTok'), false, 'Tokens must NEVER appear in process.argv');
        assert.match(c.stdin, /proxy = "socks5h:\/\/user:SuperSecretPass@127\.0\.0\.1:1080"/);
        assert.match(c.stdin, /noproxy = ""/);
    }

    // Subcase 2: Non-transient curl exit code (6) aborts immediately without retry
    fs.writeFileSync(modeFile, 'non_transient_6', 'utf8');
    fs.writeFileSync(stateFile, '[]', 'utf8');
    const nonTrans = await proxiedCurlRequest({
        url: 'https://oauth2.googleapis.com/token',
        proxy: 'socks5://127.0.0.1:1080',
        requireProxy: true,
        retries: 3,
        env: poisonedEnv
    });
    assert.equal(nonTrans.ok, false);
    assert.equal(nonTrans.proxyDisconnected, true);
    assert.equal(JSON.parse(fs.readFileSync(stateFile, 'utf8')).length, 1);

    // Subcase 3: Permanent SOCKS5 drop (exit 97) in probeAndEnsureAntigravityEligibility -> 422 vault_proxy_unreachable + full secret redaction
    fs.writeFileSync(modeFile, 'permanent_drop_97', 'utf8');
    fs.writeFileSync(stateFile, '[]', 'utf8');
    await assert.rejects(
        () => probeAndEnsureAntigravityEligibility({
            refreshToken: '1//0eRawRefreshLeak',
            email: 'chaos@gmail.com',
            proxy: 'socks5://user:SuperSecretPass@127.0.0.1:1080',
            requireProxy: true,
            env: poisonedEnv
        }),
        (err) => {
            assert.equal(err.code, 'vault_proxy_unreachable');
            assert.equal(err.httpStatus, 422);
            assert.equal(err.proxyDisconnected, true);
            assert.equal(err.message.includes('1//0eRawRefreshLeak'), false);
            assert.equal(err.message.includes('GOCSPX-RawSecretLeak'), false);
            return true;
        }
    );

    // Subcase 4: LRO onboarding skips BYO-GCP standard-tier -> onboards free-tier -> sanitizes poisoned phish validation_url to 'required'
    fs.writeFileSync(modeFile, 'lro_chaos', 'utf8');
    fs.writeFileSync(stateFile, '[]', 'utf8');
    const lroOut = await ensureAntigravityProject({
        accessToken: 'ya29.ValidAccess',
        proxy: 'socks5h://127.0.0.1:1080',
        requireProxy: true,
        env: poisonedEnv
    });
    assert.equal(lroOut.eligibility, 'verification');
    assert.equal(lroOut.tierId, 'free-tier', 'Must skip BYO-GCP standard-tier and select managed free-tier');
    assert.equal(lroOut.validationUrl, 'required', 'Poisoned non-Google validation_url must be sanitized to "required"');
    const lroCalls = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    const onboardStdin = lroCalls.find((c) => c.stdin.includes('onboardUser'))?.stdin || '';
    assert.match(onboardStdin, /\\"tier_id\\":\\"free-tier\\"/);

    // Subcase 5: Validation URL sanitization & account prefill edge cases
    for (const maliciousValidationUrl of [
        'http://accounts.google.com/signin/continue',
        'https://accounts.google.com:8443/signin/continue',
        'https://user:pass@accounts.google.com/signin/continue',
        'https://accounts.google.com.evil.com/signin/continue',
        'https://accounts.google.com/signin\x00/continue',
        'https://accounts.google.com/' + 'a'.repeat(9000)
    ]) {
        assert.equal(sanitizeAntigravityValidationUrl(maliciousValidationUrl), '');
    }
    const prefilled = formatValidationUrlForAccount(
        'https://accounts.google.com/signin/continue?authuser=0&plt=abc',
        'Target.User@Gmail.com'
    );
    const parsedPrefilled = new URL(prefilled);
    assert.equal(parsedPrefilled.searchParams.get('authuser'), 'target.user@gmail.com');
    assert.equal(parsedPrefilled.searchParams.get('login_hint'), 'target.user@gmail.com');
    assert.equal(parsedPrefilled.searchParams.get('Email'), 'target.user@gmail.com');

    // 5c. runRtInPage & runValidationInPage fail-closed proxy enforcement + callback port revocation in finally
    const allowedPorts = new Set();
    let revokedCount = 0;
    const mockSession = {
        context: {
            on: () => {},
            off: () => {}
        },
        securityGuards: {
            allowLocalPort: (p) => { allowedPorts.add(p); return p; },
            revokeLocalPort: (p) => { revokedCount += 1; return allowedPorts.delete(p); }
        },
        networkEngine: null
    };
    await assert.rejects(
        () => runRtInPage({
            page: {},
            session: mockSession,
            email: 'noproxy@gmail.com',
            exitSn: '',
            proxy: '',
            log: () => {}
        }),
        /缺少账号绑定代理，已阻断物理出口直连/
    );
    assert.equal(allowedPorts.size, 0, 'runRtInPage finally block MUST revoke temporary OAuth callback port on error');
    assert.equal(revokedCount, 1);

    const valNoProxy = await runValidationInPage({
        page: {
            goto: async () => {},
            waitForTimeout: async () => {},
            url: () => 'https://accounts.google.com/devicephoneverification',
            locator: () => ({ first: () => ({ isVisible: async () => false }) }),
            screenshot: async () => Buffer.alloc(0)
        },
        email: 'noproxy@gmail.com',
        exitSn: '',
        proxy: '',
        validationUrl: 'https://accounts.google.com/signin/continue',
        log: () => {}
    });
    assert.equal(valNoProxy.ok, false);
    assert.ok(valNoProxy.error);

    // Secret redaction fuzzing
    const dirty = 'proxy socks5h://u:myP@ss!@1.2.3.4:1080 rt=1//0eAbCdEf12345_xyz at=ya29.a0AfB_99.zz cs=GOCSPX-98765abc totp=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    const clean = redactAntigravitySecrets(dirty);
    assert.equal(clean.includes('myP@ss!'), false);
    assert.equal(clean.includes('1//0eAbCdEf'), false);
    assert.equal(clean.includes('ya29.a0AfB'), false);
    assert.equal(clean.includes('GOCSPX-98765abc'), false);
    assert.equal(clean.includes('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'), false);
});

// ============================================================================
// AXIS 6: Concurrent Profile EEXIST / Lease Recovery Silence & Firefox Proxy Kill-Switch
// ============================================================================
test('Chaos Axis 6: 12-way concurrent createProfile EEXIST silence, recoverable vs fatal lease error telemetry, and unoverridable Firefox proxy kill-switch prefs', async (t) => {
    const tmpDir = makeTempDir('profile-killswitch-chaos-');
    const profilesDir = path.join(tmpDir, 'profiles');
    fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });

    const origError = logger.error;
    const origWarn = logger.warn;
    const errorLogs = [];
    const warnLogs = [];
    logger.error = (msg, meta) => errorLogs.push({ msg: String(msg), meta });
    logger.warn = (msg, meta) => warnLogs.push({ msg: String(msg), meta });

    const launches = [];
    setCamoufoxModule({
        async Camoufox(options) {
            const launch = { options, contexts: [] };
            launches.push(launch);
            let connected = true;
            return Object.assign(new EventEmitter(), {
                isConnected: () => connected,
                async newContext(ctxOpts) {
                    launch.contexts.push(ctxOpts);
                    let closed = false;
                    return Object.assign(new EventEmitter(), {
                        pages: () => [new EventEmitter()],
                        isClosed: () => closed,
                        route: async () => {},
                        unroute: async () => {},
                        storageState: async () => ctxOpts.storageState || { cookies: [], origins: [] },
                        async close() {
                            closed = true;
                            this.emit('close');
                        }
                    });
                },
                async close() {
                    connected = false;
                    this.emit('disconnected');
                }
            });
        }
    });

    t.after(async () => {
        logger.error = origError;
        logger.warn = origWarn;
        await stopAllActiveProfiles();
        unregisterProcessCleanupHooks();
        setCamoufoxModule();
    });

    // 6a. 12-way concurrent createProfile race on identical profileId -> 1 fulfilled, 11 EEXIST/lease rejections, ZERO EEXIST logger.error!
    const profileId = 'acct-race12345678';
    const settled = await Promise.allSettled(
        Array.from({ length: 12 }, () =>
            createProfile('race_acct', { server: 'socks5://127.0.0.1:1080' }, {
                profileId,
                profilesDir,
                os: 'windows',
                geoip: false,
                humanize: false,
                window: [1360, 900]
            })
        )
    );
    const fulfilled = settled.filter((s) => s.status === 'fulfilled');
    const eexistRejected = settled.filter((s) => s.status === 'rejected' && s.reason?.code === 'EEXIST');
    assert.equal(fulfilled.length, 1);
    assert.ok(eexistRejected.length >= 1);
    assert.equal(
        errorLogs.filter((e) => e.meta?.errorCode === 'EEXIST').length,
        0,
        'Concurrent EEXIST rejections must NEVER emit logger.error telemetry spam'
    );

    // 6b. Firefox proxy kill-switch enforcement: attempt to weaken failover_direct, trr.mode, socks_remote_dns, and ICE proxy-only prefs!
    errorLogs.length = 0;
    const session = await startProfile(profileId, {
        profilesDir,
        proxy: { server: 'socks5://127.0.0.1:1080' },
        enableGpuPerformanceScaling: false,
        recordTraffic: false,
        recordHar: false,
        firefox_user_prefs: {
            'network.proxy.failover_direct': true,
            'network.trr.mode': 2,
            'network.proxy.socks_remote_dns': false,
            'media.peerconnection.ice.default_address_only': false,
            'media.peerconnection.ice.proxy_only_if_behind_proxy': false
        }
    });
    assert.ok(session);
    assert.equal(launches.length, 1);
    const prefs = launches[0].options.firefox_user_prefs;
    assert.equal(prefs['network.proxy.failover_direct'], false, 'failover_direct=false kill-switch must NEVER be overridden');
    assert.equal(prefs['network.trr.mode'], 5, 'network.trr.mode=5 kill-switch must NEVER be overridden');
    assert.equal(prefs['network.proxy.socks_remote_dns'], true, 'socks_remote_dns=true must NEVER be overridden on SOCKS proxy');
    assert.equal(prefs['media.peerconnection.ice.default_address_only'], true);
    assert.equal(prefs['media.peerconnection.ice.proxy_only_if_behind_proxy'], true);
    await stopProfile(profileId, { profilesDir });

    // 6c. CamoufoxProfile suppressRecoverableStartErrorLog: recoverable lease/unconfirmed-exit -> warn only; non-lease fatal -> error!
    errorLogs.length = 0;
    warnLogs.length = 0;
    const recoverableErrors = [
        Object.assign(new Error('Profile acct-1 is in use by an active owner'), {}),
        Object.assign(new Error('Profile lease owner could not be verified'), {}),
        Object.assign(new Error('Invalid Camoufox profile lease payload'), {}),
        Object.assign(new Error('Native exit unconfirmed'), { code: 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED' })
    ];
    for (const recErr of recoverableErrors) {
        const origStart = client.startProfile;
        client.startProfile = async () => { throw recErr; };
        try {
            const mgr = new CamoufoxProfile(profileId, {
                profilesDir,
                suppressRecoverableStartErrorLog: true
            });
            await assert.rejects(() => mgr.start());
        } finally {
            client.startProfile = origStart;
        }
    }
    assert.equal(errorLogs.length, 0, 'Recoverable lease/exit errors with suppressRecoverableStartErrorLog=true must emit 0 logger.error');
    assert.equal(warnLogs.length, recoverableErrors.length);

    // Non-lease fatal startup error MUST still emit logger.error even when suppressRecoverableStartErrorLog=true
    const origStart = client.startProfile;
    client.startProfile = async () => { throw new Error('Fatal binary corruption'); };
    try {
        const mgr = new CamoufoxProfile(profileId, {
            profilesDir,
            suppressRecoverableStartErrorLog: true
        });
        await assert.rejects(() => mgr.start(), /Fatal binary corruption/);
    } finally {
        client.startProfile = origStart;
    }
    assert.equal(errorLogs.length, 1, 'Genuine non-lease fatal startup errors must still emit logger.error');
});

// ============================================================================
// AXIS 7: Vault Auto-Device Collision, Identity Adoption, Machine Ingest & OAuth Split-Brain Chaos
// ============================================================================
test('Chaos Axis 7: Vault device-ID collision isolation, auto-provisioned -> real identity adoption vs post-snapshot drift lock, machine ingest fault-tolerance & OAuth split-brain', async () => {
    const tmpDir = makeTempDir('vault-device-chaos-');
    const kekRing = generateKekRing(1);
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmpDir, 'blobs') });
    const fakeDb = createChaosVaultPgSimulator();
    const vaultStore = createAccountVaultStore({ db: fakeDb, kekRing, blobStore });
    await vaultStore.runMigrations();

    // 7a. Device ID collision across two accounts: Account A owns device `acct-shared123456`;
    // Account B is imported with `acctId: 'acct-shared123456'` -> ensureAccountDevice MUST NOT steal Account A's device!
    const acctA = await vaultStore.ingestAccount({
        email: 'owner.alpha@gmail.com',
        acctId: 'acct-shared123456',
        accountPatch: { stage: 'final', exitCountry: 'JP' },
        actor: 'chaos-seed'
    });
    const devA = await vaultStore.ensureAccountDevice({
        accountIdOrEmail: acctA.accountId,
        actor: 'chaos-seed'
    });
    assert.equal(devA.created, true);
    assert.equal(devA.deviceId, 'acct-shared123456');
    assert.equal(devA.resolvedTimezone, 'Asia/Tokyo');

    // Insert Account B directly without primary_device_id but colliding candidate deviceId
    const acctB = await vaultStore.ingestAccount({
        email: 'owner.beta@gmail.com',
        accountPatch: { stage: 'final', exitCountry: 'DE' },
        actor: 'chaos-seed'
    });
    // Force acctB.primary_device_id candidate to collide with acctA's owned device_id
    fakeDb.getState().accounts.find((a) => a.id === acctB.accountId).primary_device_id = 'acct-shared123456';
    // Corrupt the check in step 1 by testing candidate collision fallback in step 3:
    fakeDb.getState().accounts.find((a) => a.id === acctB.accountId).primary_device_id = null;
    fakeDb.getState().accounts.find((a) => a.id === acctB.accountId).acct_id = 'acct-shared123456';

    // Fire 8 concurrent ensureAccountDevice calls on Account B
    const concurrentEnsures = await Promise.all(
        Array.from({ length: 8 }, () =>
            vaultStore.ensureAccountDevice({
                accountIdOrEmail: acctB.accountId,
                proxyGeoHint: { username: 'u-country_sg-sess_9' },
                actor: 'concurrent-storm'
            })
        )
    );
    const uniqueDevIdsB = new Set(concurrentEnsures.map((r) => r.deviceId));
    assert.equal(uniqueDevIdsB.size, 1, 'Concurrent ensureAccountDevice storm must converge to 1 deterministic deviceId');
    const devIdB = [...uniqueDevIdsB][0];
    assert.notEqual(devIdB, 'acct-shared123456', 'Must NEVER steal colliding device owned by another account');
    assert.equal(concurrentEnsures[0].resolvedTimezone, 'Asia/Singapore', 'Must infer SG timezone from country_sg proxy username');

    // Verify Account A's device ownership & spec remain untouched
    const rawDevA = fakeDb.getState().devices.find((d) => d.device_id === 'acct-shared123456');
    assert.equal(rawDevA.account_id, acctA.accountId);

    // 7b. Auto-provisioned device adopts initial real local hardware identity at rev=0, then locks against drift once adopted/snapshotted!
    const pulledAuto = await vaultStore.pullDeviceBundle({
        accountIdOrEmail: acctB.accountId,
        deviceId: devIdB,
        machineId: 'mac-adopt',
        actor: 'chaos'
    });
    assert.equal(pulledAuto.profileSpec._autoProvisioned, true);
    assert.equal(
        validateSpecBeforeLaunch({
            profileSpec: pulledAuto.profileSpec,
            expectedIdentitySha256: pulledAuto.identitySha256,
            enforceCrossHostParity: true,
            throwOnError: false
        }).ok,
        true
    );

    const lease1 = await vaultStore.acquireLease({
        accountIdOrEmail: acctB.accountId,
        deviceId: devIdB,
        machineId: 'mac-adopt',
        hostname: 'mac-adopt.local',
        pid: process.pid,
        ttlSeconds: 300,
        actor: 'chaos'
    });

    // Build a distinct real local hardware identity (_autoProvisioned omitted/false)
    const adoptedRealSpec = {
        ...pulledAuto.profileSpec,
        _autoProvisioned: undefined,
        deviceName: 'DESKTOP-REAL999',
        macAddress: '04:42:1A:AA:BB:CC',
        hardwareProfile: {
            ...pulledAuto.profileSpec.hardwareProfile,
            deviceName: 'DESKTOP-REAL999',
            productType: 'DESKTOP-REAL999',
            macAddress: '04:42:1A:AA:BB:CC'
        }
    };
    delete adoptedRealSpec._autoProvisioned;

    const pushAdopt = await vaultStore.pushDeviceBundle({
        accountIdOrEmail: acctB.accountId,
        deviceId: devIdB,
        leaseToken: lease1.leaseToken,
        fencingToken: lease1.fencingToken,
        machineId: 'mac-adopt',
        profileSpec: adoptedRealSpec,
        storageState: {
            cookies: [
                { name: 'SID', value: '1', domain: '.google.com', path: '/', expires: Math.floor(Date.now() / 1000) + 3600 },
                { name: 'HSID', value: '2', domain: '.google.com', path: '/', expires: Math.floor(Date.now() / 1000) + 3600 },
                { name: 'SSID', value: '3', domain: '.google.com', path: '/', expires: Math.floor(Date.now() / 1000) + 3600 }
            ],
            origins: []
        },
        actor: 'chaos'
    });
    assert.equal(pushAdopt.revision, 1, 'First real push over _autoProvisioned rev=0 device must adopt real identity');

    // Now at rev=1 (non-autoProvisioned), any further hardware identity drift MUST fail closed with 409 identity_drift!
    const driftedSpec = {
        ...adoptedRealSpec,
        deviceName: 'LAPTOP-EVILDRIFT',
        macAddress: '8C:8D:28:11:22:33',
        hardwareProfile: {
            ...adoptedRealSpec.hardwareProfile,
            deviceName: 'LAPTOP-EVILDRIFT',
            macAddress: '8C:8D:28:11:22:33'
        }
    };
    await assert.rejects(
        () => vaultStore.pushDeviceBundle({
            accountIdOrEmail: acctB.accountId,
            deviceId: devIdB,
            leaseToken: lease1.leaseToken,
            fencingToken: lease1.fencingToken,
            machineId: 'mac-adopt',
            profileSpec: driftedSpec,
            storageState: { cookies: [], origins: [] },
            actor: 'chaos'
        }),
        (err) => (err?.status === 409 || err?.statusCode === 409) && /身份发生漂移/.test(String(err?.message || ''))
    );

    // 7c. Machine-token /api/v1/accounts/ingest route chaos: valid proxyOverride vs malformed proxyOverride fault isolation
    const { token: machineTok } = await vaultStore.createMachineToken({
        name: 'vn-import-bot',
        machineId: 'bot-01',
        scopes: [VAULT_SCOPES.ACCOUNTS_WRITE, VAULT_SCOPES.ACCOUNTS_READ],
        ownerUserId: 'subuser-vn-77',
        actor: 'admin'
    });
    const vaultRoutes = createAccountVaultRouteHandler({
        vaultStore,
        cloudDb: {
            getUserById: (uid) => (uid === 'subuser-vn-77' ? { id: uid, username: 'vn_operator' } : null)
        },
        sendJson: (res, status, payload) => {
            res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify(payload));
        },
        readJsonBody: (req) => new Promise((resolve, reject) => {
            let raw = '';
            req.setEncoding('utf8');
            req.on('data', (c) => { raw += c; });
            req.once('error', reject);
            req.once('end', () => resolve(raw ? JSON.parse(raw) : {}));
        }),
        extractSessionToken: () => null
    });
    const routeSrv = trackServer(http.createServer(async (req, res) => {
        const url = new URL(req.url, 'http://127.0.0.1');
        const handled = await vaultRoutes(req, res, url.pathname, '127.0.0.1');
        if (!handled) {
            res.writeHead(404);
            res.end();
        }
    }));
    await new Promise((r) => routeSrv.listen(0, '127.0.0.1', r));
    const routeBase = `http://127.0.0.1:${routeSrv.address().port}`;

    // Valid machine ingest with proxyOverride -> auto-grant + proxyOverrideSaved + auto-provisioned VN device!
    const goodIngestRes = await fetch(`${routeBase}/api/v1/accounts/ingest`, {
        method: 'POST',
        headers: {
            Authorization: `Bearer ${machineTok}`,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            email: 'machine.good@gmail.com',
            accountPatch: { stage: 'created' },
            proxyOverride: {
                type: 'socks5',
                host: 'gw.dataimpulse.com',
                port: 12474,
                username: 'user__cr.vn;sessttl.60',
                password: 'pw'
            }
        })
    });
    assert.equal(goodIngestRes.status, 200);
    const goodBody = await goodIngestRes.json();
    assert.equal(goodBody.ok, true);
    assert.equal(goodBody.autoGrant?.grants?.length, 1);
    assert.equal(goodBody.proxyOverrideSaved?.proxyOverride?.host, 'gw.dataimpulse.com');

    // Malformed proxyOverride (port 99999) during machine ingest -> MUST NOT abort ingest, auto-grant, or auto-device!
    const badPxIngestRes = await fetch(`${routeBase}/api/v1/accounts/ingest`, {
        method: 'POST',
        headers: {
            Authorization: `Bearer ${machineTok}`,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            email: 'machine.badpx@gmail.com',
            accountPatch: { stage: 'created', exitCountry: 'KR' },
            proxyOverride: {
                type: 'socks5',
                host: 'gw.dataimpulse.com',
                port: 99999
            }
        })
    });
    assert.equal(badPxIngestRes.status, 200);
    const badPxBody = await badPxIngestRes.json();
    assert.equal(badPxBody.ok, true);
    assert.equal(badPxBody.autoGrant?.grants?.length, 1);
    assert.equal(badPxBody.proxyOverrideSaved, null, 'Malformed proxyOverride must fail gracefully without aborting ingest');

    const wsForSub = await vaultStore.listWorkspaceAccountsForUser({ userId: 'subuser-vn-77' });
    assert.equal(wsForSub.items.length, 2);
    for (const item of wsForSub.items) {
        assert.equal(item.status, 'idle');
        assert.ok(item.deviceId, 'Every machine-ingested workspace account must have an auto-provisioned deviceId');
    }
    await closeServer(routeSrv);

    // 7d. OAuth metadata-only patch must update account_oauth_tokens WITHOUT wiping encrypted refresh_token!
    const oauthAcct = await vaultStore.ingestAccount({
        email: 'splitbrain.guard@gmail.com',
        accountPatch: { eligibility: 'verification', validationRequired: true, modelsCount: 0 },
        oauthToken: {
            provider: 'antigravity',
            refresh_token: '1//0ePreciousRefreshTokenMustSurvive',
            access_token: 'ya29.InitialAccess',
            eligibility: 'verification',
            validation_required: true,
            models_count: 0
        },
        actor: 'seed'
    });
    // Metadata-only oauthToken object (no refresh_token / access_token / id_token fields!)
    await vaultStore.ingestAccount({
        email: 'splitbrain.guard@gmail.com',
        accountPatch: { eligibility: 'ready', projectId: 'aicode-consumers-ok', modelsCount: 28 },
        oauthToken: {
            provider: 'antigravity',
            tier_id: 'free-tier',
            eligibility: 'ready',
            models_count: 28
        },
        actor: 'metadata-only-patch'
    });
    const syncedSummary = await vaultStore.getAccount(oauthAcct.accountId);
    assert.equal(syncedSummary.eligibility, 'ready');
    assert.equal(syncedSummary.validationRequired, false, 'ready eligibility must auto-clear validationRequired on both tables');
    assert.equal(syncedSummary.modelsCount, 28);

    const refreshCtx = await vaultStore.getAntigravityRefreshContext({
        accountIdOrEmail: oauthAcct.accountId,
        isAdmin: true
    });
    assert.equal(
        refreshCtx.oauth.refreshToken,
        '1//0ePreciousRefreshTokenMustSurvive',
        'Metadata-only oauthToken patch must NEVER wipe stored encrypted refresh_token'
    );
});

// ============================================================================
// AXIS 8: Cloud Gateway 20-Way Refresh Coalescing, Geo-Mismatch, Secret Redaction & UI Script Chaos
// ============================================================================
test('Chaos Axis 8: Cloud Gateway 20-way Antigravity refresh stampede coalescing, RBAC/geo-mismatch locks, secret-leak redaction, and Cloud Console v1.0.177 UI runtime chaos', async (t) => {
    const tmpDir = makeTempDir('gw-refresh-ui-chaos-');
    const kekRing = generateKekRing(1);
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmpDir, 'blobs') });
    const fakeDb = createChaosVaultPgSimulator();
    const vaultStore = createAccountVaultStore({ db: fakeDb, kekRing, blobStore });
    await vaultStore.runMigrations();

    const seeded = await vaultStore.ingestAccount({
        email: 'stampede.vn@gmail.com',
        acctId: 'acct-stampede8899',
        accountPatch: {
            stage: 'final',
            exitCountry: 'VN',
            eligibility: 'verification',
            validationRequired: true,
            modelsCount: 0
        },
        oauthToken: {
            provider: 'antigravity',
            refresh_token: '1//0eStampedeRefreshToken',
            access_token: 'ya29.StampedeInitial',
            eligibility: 'verification',
            validation_required: true,
            models_count: 0
        },
        actor: 'seed'
    });

    let currentProbeCountry = 'US'; // Start mismatched (US vs account's VN)
    let probeBehavior = 'success';
    let actualGoogleProbeInvocations = 0;

    const vaultStreamRunner = createVaultStreamRunner({
        vaultStore,
        probeProxyImpl: async () => ({
            ok: true,
            ip: currentProbeCountry === 'VN' ? '14.191.166.166' : '198.51.100.88',
            country: currentProbeCountry,
            city: currentProbeCountry === 'VN' ? 'Ho Chi Minh City' : 'Los Angeles',
            timezone: currentProbeCountry === 'VN' ? 'Asia/Ho_Chi_Minh' : 'America/Los_Angeles',
            latencyMs: 25
        }),
        disableDirectEgress: true
    });

    const dbPath = path.join(tmpDir, 'gw-chaos.sqlite');
    const credsPath = path.join(tmpDir, 'admin-creds.json');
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
            actualGoogleProbeInvocations += 1;
            assert.equal(args.requireProxy, true);
            assert.match(args.proxy, /^socks5h:\/\//);
            await new Promise((r) => setTimeout(r, 90));
            if (probeBehavior === 'leak_secrets_error') {
                const err = new Error(
                    'Upstream exploded with 1//0eLeakedRefreshToken and ya29.LeakedAccessToken and GOCSPX-LeakedSecret via socks5h://u:RawProxyPass@gw.dataimpulse.com:12474'
                );
                err.httpStatus = 502;
                throw err;
            }
            return {
                ok: true,
                eligibility: 'ready',
                validationRequired: false,
                validationUrl: null,
                projectId: 'aicode-consumers-coalesced',
                tierId: 'free-tier',
                modelsCount: 28,
                reasons: [],
                checkedAt: new Date().toISOString(),
                refreshedTokens: {
                    access_token: `ya29.Coalesced_${actualGoogleProbeInvocations}`,
                    expires_in: 3600
                }
            };
        }
    });
    await new Promise((r) => gateway.server.listen(0, '127.0.0.1', r));
    t.after(async () => { await gateway.close(); });
    const base = `http://127.0.0.1:${gateway.server.address().port}`;

    const adminCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
    async function login(creds) {
        const r = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify(creds)
        });
        assert.equal(r.status, 200);
        return r.headers.get('set-cookie').split(';')[0];
    }
    const adminCookie = await login(adminCreds);

    async function api(method, urlPath, { cookie = adminCookie, body = undefined } = {}) {
        const headers = { Origin: base, Cookie: cookie };
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        const r = await fetch(`${base}${urlPath}`, {
            method,
            headers,
            body: body !== undefined ? JSON.stringify(body) : undefined
        });
        return { status: r.status, json: await r.json() };
    }

    const u1 = await api('POST', '/api/admin/users', { body: { display_name: 'Granted Member', role: 'member', project_grants: [] } });
    const u2 = await api('POST', '/api/admin/users', { body: { display_name: 'Outsider Member', role: 'member', project_grants: [] } });
    const memberCookie = await login(u1.json.credentials);
    const outsiderCookie = await login(u2.json.credentials);

    await api('POST', '/api/admin/account-grants', {
        body: {
            userId: u1.json.user.id,
            accountIds: [seeded.accountId],
            perms: ['view', 'launch_cloud', 'reveal_credentials'],
            allowProxyGeoMismatch: false
        }
    });

    // 8a. RBAC boundaries: non-admin calling admin endpoint -> 403; unassigned member calling workspace endpoint -> 403
    const nonAdminTry = await api('POST', `/api/admin/vault/accounts/${seeded.accountId}/antigravity/refresh`, {
        cookie: memberCookie,
        body: {}
    });
    assert.equal(nonAdminTry.status, 403);

    const outsiderTry = await api('POST', `/api/workspaces/accounts/${seeded.accountId}/antigravity/refresh`, {
        cookie: outsiderCookie,
        body: {}
    });
    assert.equal(outsiderTry.status, 403);

    // Save proxy override while probing VN, then flip proxy exit country to US -> MUST fail-closed with 409 vault_proxy_geo_mismatch!
    currentProbeCountry = 'VN';
    const savePx = await api('PUT', `/api/workspaces/accounts/${seeded.accountId}/proxy`, {
        cookie: memberCookie,
        body: {
            type: 'socks5',
            host: 'gw.dataimpulse.com',
            port: 12474,
            username: 'u__cr.vn',
            password: 'pw'
        }
    });
    assert.equal(savePx.status, 200);

    currentProbeCountry = 'US';
    const geoMismatchRes = await api('POST', `/api/workspaces/accounts/${seeded.accountId}/antigravity/refresh`, {
        cookie: memberCookie,
        body: {}
    });
    assert.equal(geoMismatchRes.status, 409);
    assert.equal(geoMismatchRes.json.code, 'vault_proxy_geo_mismatch');
    assert.equal(actualGoogleProbeInvocations, 0, 'Cross-country proxy drift must abort BEFORE touching Google APIs');

    // 8b. Restore proxy exit to VN and fire a 20-way concurrent stampede (10 member + 10 admin) -> coalesced into 1 probe!
    currentProbeCountry = 'VN';
    probeBehavior = 'success';
    const stampede = await Promise.all(
        Array.from({ length: 20 }, (_, i) =>
            api(
                'POST',
                i % 2 === 0
                    ? `/api/workspaces/accounts/${seeded.accountId}/antigravity/refresh`
                    : `/api/admin/vault/accounts/${seeded.accountId}/antigravity/refresh`,
                {
                    cookie: i % 2 === 0 ? memberCookie : adminCookie,
                    body: {}
                }
            )
        )
    );
    for (const r of stampede) {
        assert.equal(r.status, 200);
        assert.equal(r.json.eligibility, 'ready');
        assert.equal(r.json.modelsCount, 28);
    }
    assert.equal(
        actualGoogleProbeInvocations,
        1,
        '20 simultaneous Antigravity refresh requests for the same account must coalesce into 1 upstream probe'
    );

    // 8c. Secret-leakage fault injection: upstream error containing raw RT/AT/ClientSecret/ProxyPass must be redacted in HTTP response & audit log
    probeBehavior = 'leak_secrets_error';
    const leakRes = await api('POST', `/api/workspaces/accounts/${seeded.accountId}/antigravity/refresh`, {
        cookie: memberCookie,
        body: {}
    });
    assert.equal(leakRes.status, 502);
    const serializedErr = JSON.stringify(leakRes.json);
    for (const rawSecret of ['1//0eLeakedRefreshToken', 'ya29.LeakedAccessToken', 'GOCSPX-LeakedSecret', 'RawProxyPass']) {
        assert.equal(serializedErr.includes(rawSecret), false, `Secret ${rawSecret} must NEVER leak in HTTP error JSON`);
    }
    const auditSerialized = JSON.stringify(fakeDb.getState().audit_logs);
    for (const rawSecret of ['1//0eLeakedRefreshToken', 'ya29.LeakedAccessToken', 'GOCSPX-LeakedSecret', 'RawProxyPass']) {
        assert.equal(auditSerialized.includes(rawSecret), false, `Secret ${rawSecret} must NEVER leak in Vault audit_logs`);
    }

    // 8d. Cloud Console UI HTML script syntax check + v1.0.177 vaultRefreshingEligibilityIds TDZ/missing-binding chaos + XSS fuzzing
    const htmlPath = path.join(REPO_ROOT, 'ops', 'cloud-server', 'public', 'index.html');
    const htmlSrc = fs.readFileSync(htmlPath, 'utf8');
    const scriptMatch = htmlSrc.match(/<script(?:\s+type="module")?>([\s\S]*?)<\/script>/);
    assert.ok(scriptMatch, 'Expected inline <script> in ops/cloud-server/public/index.html');
    const moduleScript = scriptMatch[1];

    // Parse full module script with TypeScript compiler to catch any syntax/parse regression across all 6000+ lines
    const ts = require(path.join(DESKTOP_ROOT, 'node_modules', 'typescript'));
    const sf = ts.createSourceFile('cloud-console-index.js', moduleScript, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
    assert.equal(
        sf.parseDiagnostics.length,
        0,
        `Cloud Console inline module script must have zero JS syntax errors: ${sf.parseDiagnostics.map((d) => d.messageText).join('; ')}`
    );

    // Extract renderVaultWorkspaces + formatDeviceOsLabel + renderVaultExitCell and execute in an isolated VM
    // WITHOUT defining `vaultRefreshingEligibilityIds` (reproducing the exact v1.0.177 ReferenceError condition!)
    const fnStart = moduleScript.indexOf('function formatDeviceOsLabel(');
    const fnEnd = moduleScript.indexOf('function renderProfiles(');
    assert.ok(fnStart > 0 && fnEnd > fnStart, 'Expected renderVaultWorkspaces block in index.html');
    const renderSlice = moduleScript.slice(fnStart, fnEnd);

    const tbodyEl = {
        innerHTML: '',
        _lastRenderedHtml: ''
    };
    const cardEl = {
        hidden: true,
        classList: {
            add: () => { cardEl.hidden = true; },
            remove: () => { cardEl.hidden = false; }
        }
    };
    const countEl = { textContent: '' };

    const sandbox = {
        String,
        Number,
        Boolean,
        Array,
        Map,
        Set,
        esc: (v) => String(v ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;'),
        document: {
            getElementById: (id) => {
                if (id === 'vaultWorkspacesCard') return cardEl;
                if (id === 'vaultWorkspacesBody') return tbodyEl;
                if (id === 'vaultWorkspacesCount') return countEl;
                return null;
            }
        },
        state: {
            localSync: { localRunnerReady: true, vaultLocal: {} },
            vaultWorkspaces: [
                {
                    accountId: 'acct-xss"><script>evil()</script>',
                    email: 'victim"><img src=x onerror=alert(1)>@gmail.com',
                    acctId: 'acct-119fa35610e0',
                    deviceId: 'acct-119fa35610e0',
                    os: 'win32',
                    deviceModel: 'Dell XPS 13 <svg onload=bad()>',
                    resolvedLocale: 'en-US',
                    resolvedTimezone: 'Asia/Ho_Chi_Minh',
                    stage: 'created',
                    gmailOk: true,
                    eligibility: 'verification',
                    validationRequired: true,
                    hasRefreshToken: true,
                    modelsCount: 0,
                    status: 'device_missing',
                    grantNote: 'note"><script>pwn()</script>',
                    proxyOverride: {
                        enabled: true,
                        type: 'socks5',
                        host: 'gw.dataimpulse.com',
                        port: 12474,
                        label: 'vn"><b onmouseover=bad()>',
                        lastProbe: { country: 'VN', city: 'HCMC', ip: '14.191.166.166' }
                    }
                },
                {
                    accountId: 'acct-ready-02',
                    email: 'ready.vn@gmail.com',
                    acctId: 'acct-ready-02',
                    deviceId: 'dev-distinct-02',
                    os: 'darwin',
                    deviceModel: 'MacBook Pro',
                    eligibility: 'ready',
                    validationRequired: false,
                    hasRefreshToken: true,
                    modelsCount: 28,
                    status: 'idle'
                }
            ]
        },
        vaultLaunchingIds: new Set(),
        vaultStoppingIds: new Set(),
        vaultRotatingIds: new Set(),
        // Intentionally OMIT `vaultRefreshingEligibilityIds` at first to verify v1.0.177 `typeof !== 'undefined'` guard!
        localBusyIds: new Set(),
        proxyChecks: new Map(),
        sharedQr: null,
        ICON_PROBE: '<i>P</i>',
        ICON_QR: '<i>Q</i>',
        hasActiveProxyOverride: (po) => Boolean(po && po.enabled && po.host),
        vaultProxyCheckKey: (w) => `vault:${w.accountId}`,
        formatProxyOverrideEndpoint: (po) => `${po.type}://${po.host}:${po.port}`,
        formatProxyProbeSummary: () => '',
        formatShortIsoTime: (s) => String(s || ''),
        formatTime: (s) => String(s || ''),
        formatSyncBytes: (n) => `${n || 0} B`,
        renderRepPill: () => '<span class="pill ok">98</span>',
        renderVaultCredentialControls: () => '<div>creds</div>'
    };

    vm.createContext(sandbox);
    vm.runInContext(`${renderSlice}\nrenderVaultWorkspaces();`, sandbox);

    assert.equal(cardEl.hidden, false);
    assert.equal(countEl.textContent, '2');
    assert.equal(tbodyEl.innerHTML.includes('<script>'), false, 'XSS script tags must be escaped in Vault table');
    assert.equal(tbodyEl.innerHTML.includes('<img src=x'), false, 'XSS img tags must be escaped in Vault table');
    assert.equal(tbodyEl.innerHTML.includes('<svg onload'), false, 'XSS svg tags must be escaped in deviceModel');
    assert.match(tbodyEl.innerHTML, /Windows · Dell XPS 13 &lt;svg onload=bad\(\)&gt;/);
    assert.match(tbodyEl.innerHTML, /macOS · MacBook Pro/);
    assert.match(tbodyEl.innerHTML, /<span class="pill ok">ready<\/span>/);
    assert.match(tbodyEl.innerHTML, /↻ 刷新资格/);
    assert.match(tbodyEl.innerHTML, /待初始化设备/);
    // Deduped ID display for row 1 (deviceId === acctId) vs distinct DEV display for row 2
    assert.equal(tbodyEl.innerHTML.includes('ID: acct-119fa35610e0 · DEV: acct-119fa35610e0'), false);
    assert.equal(tbodyEl.innerHTML.includes('ID: acct-ready-02 · DEV: dev-distinct-02'), true);

    // Now define `vaultRefreshingEligibilityIds` with row 1 in-flight and re-render -> button disables & shows '核验中…'
    sandbox.vaultRefreshingEligibilityIds = new Set(['acct-xss"><script>evil()</script>']);
    vm.runInContext('renderVaultWorkspaces();', sandbox);
    assert.match(tbodyEl.innerHTML, /核验中…/);
});

// ============================================================================
// AXIS 9: Desktop Server Ephemeral Vault Fail-Closed Proxy, IPv4-First Probe Cascade & RPC Chaos
// ============================================================================
test('Chaos Axis 9: Desktop server vault_session_launch fail-closed proxy/WireGuard locks, IPv4-first proxy probe cascade & accounts_profile_proxy RPC chaos', async (t) => {
    const deskTmp = makeTempDir('desktop-srv-chaos-');
    const deskProfiles = path.join(deskTmp, 'profiles');
    const deskState = path.join(deskTmp, 'state');
    fs.mkdirSync(deskProfiles, { recursive: true, mode: 0o700 });
    fs.mkdirSync(deskState, { recursive: true, mode: 0o700 });

    const savedEnv = {};
    const envOverrides = {
        NODE_ENV: 'test',
        CAMOUFOX_UI_DESKTOP: '1',
        CAMOUFOX_UI_HOST: '127.0.0.1',
        CAMOUFOX_ADMIN_GATE_ENFORCE: '0',
        CAMOUFOX_DISABLE_AUTO_RESTART: '1',
        CAMOUFOX_CLOUD_MODE: '0',
        CAMOUFOX_EDITION: 'admin',
        CAMOUFOX_DISABLE_DIRECT_EGRESS: '1',
        GMAIL_CREATOR_STATE_DIR: deskState,
        CAMOUFOX_STORAGE_DIR: deskProfiles,
        CAMOUFOX_PROFILES_DIR: deskProfiles,
        CAMOUFOX_BROWSING_SETTINGS_PG_URL: ''
    };
    for (const [k, v] of Object.entries(envOverrides)) {
        savedEnv[k] = process.env[k];
        process.env[k] = v;
    }

    const { __serverTestHooks: H } = await import('../fingerprint/desktop/server.mjs');
    t.after(async () => {
        try { await H.stopAllEphemeralVaultSessions?.(); } catch { /* ignore */ }
        for (const [k, v] of Object.entries(savedEnv)) {
            if (v === undefined) delete process.env[k];
            else process.env[k] = v;
        }
    });

    // 9a. Ephemeral Vault launch MUST fail-closed (422 vault_proxy_required) when CAMOUFOX_DISABLE_DIRECT_EGRESS=1 and no proxy is bound
    await assert.rejects(
        () => H.handleVaultSessionRpc('vault_session_launch', {
            sessionId: 'sess-noproxy-chaos-1',
            accountId: crypto.randomUUID(),
            email: 'noproxy@gmail.com',
            deviceId: 'acct-noproxy0001',
            display: ':99',
            profileSpec: { os: 'windows', window: [1360, 900], proxy: null },
            proxy: null
        }),
        (err) => err?.status === 422 && err?.code === 'vault_proxy_required'
    );

    // WireGuard proxy MUST fail-closed (422 vault_wireguard_unsupported)
    await assert.rejects(
        () => H.handleVaultSessionRpc('vault_session_launch', {
            sessionId: 'sess-wg-chaos-1',
            accountId: crypto.randomUUID(),
            email: 'wg@gmail.com',
            deviceId: 'acct-wg00000001',
            display: ':99',
            profileSpec: { os: 'windows', window: [1360, 900] },
            proxy: { type: 'wireguard', host: '198.51.100.10', port: 51820 }
        }),
        (err) => err?.status === 422 && err?.code === 'vault_wireguard_unsupported'
    );

    // Path traversal sessionId MUST fail-closed (400)
    await assert.rejects(
        () => H.handleVaultSessionRpc('vault_session_launch', {
            sessionId: '../escape-session',
            accountId: crypto.randomUUID(),
            email: 'trav@gmail.com',
            deviceId: 'acct-trav000001',
            display: ':99',
            profileSpec: { os: 'windows' }
        }),
        (err) => err?.status === 400
    );

    // 9b. IPv4-first probeVaultProxy cascade via local TCP dummy proxy + curl shim:
    // Scenario 1: Dual-stack proxy where ip-api.com returns IPv4 even though dual-stack ippure would have returned IPv6 -> picks IPv4 first!
    // Scenario 2: ip-api.com throttled (HTML/rate-limit) & api4.ipify.org returns spoofed IPv6 (rejected by net.isIP===4!) -> falls through cleanly to pure IPv6 on ipwho.is!
    const dummyProxySrv = trackServer(net.createServer((s) => s.destroy()));
    await new Promise((r) => dummyProxySrv.listen(0, '127.0.0.1', r));
    const dummyPxPort = dummyProxySrv.address().port;

    const curlDir = makeTempDir('desk-probe-curl-');
    const curlModeFile = path.join(curlDir, 'mode.txt');
    const curlOrderFile = path.join(curlDir, 'order.json');
    fs.writeFileSync(curlOrderFile, '[]', 'utf8');
    fs.writeFileSync(
        path.join(curlDir, 'curl'),
        `#!${process.execPath}
import fs from 'node:fs';
let stdin = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (d) => { stdin += d; });
process.stdin.on('end', () => {
    const m = /url\\s*=\\s*"([^"]+)"/.exec(stdin);
    const url = m ? m[1] : (process.argv.find((a) => /^https?:\\/\\//.test(a)) || '');
    const seen = JSON.parse(fs.readFileSync(${JSON.stringify(curlOrderFile)}, 'utf8'));
    seen.push(url);
    fs.writeFileSync(${JSON.stringify(curlOrderFile)}, JSON.stringify(seen));
    const mode = fs.readFileSync(${JSON.stringify(curlModeFile)}, 'utf8').trim();
    if (mode === 'dualstack_v4_priority') {
        if (url.includes('ip-api.com')) {
            process.stdout.write(JSON.stringify({
                status: 'success',
                query: '14.191.166.166',
                countryCode: 'VN',
                regionName: 'Ho Chi Minh',
                city: 'Ho Chi Minh City',
                timezone: 'Asia/Ho_Chi_Minh',
                org: 'VNPT'
            }));
            process.exit(0);
        }
        if (url.includes('ippure.com')) {
            process.stdout.write(JSON.stringify({ ip: '2402:800:61c5::1', countryCode: 'VN' }));
            process.exit(0);
        }
    }
    if (mode === 'ipv6_only_fallthrough') {
        if (url.includes('ip-api.com')) {
            process.stdout.write('<html>429 Too Many Requests</html>');
            process.exit(0);
        }
        if (url.includes('api4.ipify.org')) {
            // Spoof non-IPv4 response on api4 endpoint -> must be rejected by net.isIP === 4 guard!
            process.stdout.write(JSON.stringify({ ip: '2001:db8::bad4' }));
            process.exit(0);
        }
        if (url.includes('ippure.com')) {
            process.stderr.write('timeout');
            process.exit(28);
        }
        if (url.includes('ipwho.is')) {
            process.stdout.write(JSON.stringify({
                success: true,
                ip: '2402:800:61c5::99',
                country_code: 'VN',
                city: 'Hanoi',
                timezone: { id: 'Asia/Ho_Chi_Minh' },
                connection: { isp: 'Viettel' }
            }));
            process.exit(0);
        }
    }
    process.exit(7);
});
`,
        { mode: 0o755 }
    );

    const origPath = process.env.PATH;
    try {
        process.env.PATH = `${curlDir}${path.delimiter}${origPath || ''}`;

        // Without allowPrivateHosts, STRICT_NO_DIRECT_EGRESS blocks loopback/private proxy host
        const lockedLoopbackProbe = await H.probeVaultProxy({
            proxy: { type: 'socks5', host: '127.0.0.1', port: dummyPxPort }
        });
        assert.equal(lockedLoopbackProbe.ok, false);

        fs.writeFileSync(curlModeFile, 'dualstack_v4_priority', 'utf8');
        fs.writeFileSync(curlOrderFile, '[]', 'utf8');
        const probeV4 = await H.probeVaultProxy({
            proxy: { type: 'socks5', host: '127.0.0.1', port: dummyPxPort },
            allowPrivateHosts: true,
            force: true
        });
        assert.equal(probeV4.ok, true);
        assert.equal(probeV4.ip, '14.191.166.166', 'Must prioritize IPv4 endpoint first so dual-stack proxies match v4 browser egress');
        assert.equal(probeV4.country, 'VN');
        const seenV4 = JSON.parse(fs.readFileSync(curlOrderFile, 'utf8'));
        assert.match(seenV4[0], /^http:\/\/ip-api\.com\/json\//);
        assert.equal(seenV4.length, 1, 'Should short-circuit on first healthy IPv4 GeoIP response');

        fs.writeFileSync(curlModeFile, 'ipv6_only_fallthrough', 'utf8');
        fs.writeFileSync(curlOrderFile, '[]', 'utf8');
        const probeV6 = await H.probeVaultProxy({
            proxy: { type: 'socks5', host: '127.0.0.1', port: dummyPxPort },
            allowPrivateHosts: true,
            force: true
        });
        assert.equal(probeV6.ok, true);
        assert.equal(probeV6.ip, '2402:800:61c5::99', 'Pure IPv6 proxy must fall through cleanly after IPv4 endpoints fail/reject');
        assert.equal(probeV6.country, 'VN');
        assert.equal(probeV6.timezone, 'Asia/Ho_Chi_Minh');
    } finally {
        process.env.PATH = origPath;
        await closeServer(dummyProxySrv);
    }

    // 9c. accounts_profile_proxy RPC validation chaos
    await assert.rejects(
        () => H.handleRpc('accounts_profile_proxy', { email: '   ' }, true),
        (err) => err?.status === 400
    );
    const missingAcctProxy = await H.handleRpc('accounts_profile_proxy', { email: 'nonexistent.chaos@gmail.com' }, true);
    assert.equal(missingAcctProxy.ok, false);
});

