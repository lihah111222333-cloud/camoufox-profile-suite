// SPDX-License-Identifier: AGPL-3.0-or-later
// Unified Account Vault session wrapper for Mac <-> tp5 CLI/ops scripts & runners.
// Handles server-mode detection, remote lease acquire/heartbeat/release,
// bundle pull + integrity/identity verification + atomic materialization,
// post-run drift check, and write-first Outbox snapshot upload.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
    createAccountVaultClient,
    loadVaultClientConfig,
    materializeDeviceBundle,
    packLocalDeviceForUpload,
    readLocalDeviceVaultMeta
} from '../../fingerprint/src/transport/account-vault-client.mjs';
import { VAULT_ERROR_CODES } from '../../fingerprint/shared/contracts/account-vault-contract.mjs';
import { resolveAccountProfilesDir, resolveVaultClientStateDir } from './state-dir.mjs';
import { assertNoIdentityDrift, computeIdentitySha256 } from './profile-spec-v2.mjs';
import { pushOrEnqueueDeviceSnapshot, redactVaultOutboxError } from './vault-outbox.mjs';

function normalizeEmail(raw) {
    return String(raw || '').trim().toLowerCase();
}

function stableProfileIdForAccount(key) {
    const h = crypto.createHash('sha1').update(String(key || '')).digest('hex').slice(0, 12);
    return `acct-${h}`;
}

function readJsonSafe(filePath) {
    if (!filePath || !fs.existsSync(filePath)) return null;
    try {
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
        return null;
    }
}

function parseVaultAccountFromEnv(env = process.env) {
    const raw = env && typeof env.CAMOUFOX_VAULT_ACCOUNT_JSON === 'string'
        ? env.CAMOUFOX_VAULT_ACCOUNT_JSON.trim()
        : '';
    if (!raw) return null;
    try {
        const parsed = JSON.parse(raw);
        return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
    } catch {
        return null;
    }
}

function isNotFoundError(err) {
    if (!err) return false;
    const status = Number(err.status ?? err.statusCode ?? 0);
    const code = String(err.code || '').trim();
    return status === 404 || code === VAULT_ERROR_CODES.NOT_FOUND || code === 'vault_not_found';
}

function isLeaseRevokedError(err) {
    if (!err) return false;
    const status = Number(err.status ?? err.statusCode ?? 0);
    const code = String(err.code || '').trim();
    if (code === VAULT_ERROR_CODES.LEASE_REVOKED || code === 'vault_lease_revoked' || code === 'lease_revoked') {
        return true;
    }
    if (status === 401 || status === 404 || status === 410) return true;
    if (status === 409) return true;
    return false;
}

function readVaultConfigReadOnly(stateDir) {
    if (!stateDir) return null;
    const cfgPath = path.join(path.resolve(String(stateDir)), 'vault-client.json');
    const raw = readJsonSafe(cfgPath);
    if (!raw) return null;
    const mode = String(raw.mode || '').trim().toLowerCase();
    const serverUrl = String(raw.serverUrl || '').trim();
    return { mode, serverUrl, raw };
}

export function isVaultServerMode({ stateDir = null, env = process.env } = {}) {
    const effStateDir = stateDir ? path.resolve(String(stateDir)) : resolveVaultClientStateDir(env);
    const cfg = readVaultConfigReadOnly(effStateDir);
    if (cfg && cfg.mode === 'server' && cfg.serverUrl) {
        return true;
    }
    const envMode = String(env?.CAMOUFOX_VAULT_MODE || '').trim().toLowerCase();
    const envUrl = String(env?.CAMOUFOX_VAULT_SERVER_URL || '').trim();
    if (envMode === 'server' && envUrl) {
        return true;
    }
    return false;
}

export function loadVaultClientIfConfigured({ stateDir = null, env = process.env } = {}) {
    const effStateDir = stateDir ? path.resolve(String(stateDir)) : resolveVaultClientStateDir(env);
    if (!isVaultServerMode({ stateDir: effStateDir, env })) {
        return null;
    }
    const cfg = loadVaultClientConfig(effStateDir);
    if (cfg.mode !== 'server' && String(env?.CAMOUFOX_VAULT_MODE || '').trim().toLowerCase() !== 'server') {
        return null;
    }
    const client = createAccountVaultClient({ stateDir: effStateDir });
    return client && client.isConfigured() ? client : null;
}

async function resolveRemoteAccount(client, email) {
    if (!client || !email) return null;
    if (typeof client.getAccount === 'function') {
        try {
            const res = await client.getAccount(email);
            if (!res) return null;
            if (res.account && typeof res.account === 'object') return res.account;
            if (res.email || res.id) return res;
            return null;
        } catch (err) {
            if (isNotFoundError(err)) return null;
            throw err;
        }
    }
    if (typeof client.listAccounts === 'function') {
        const snap = await client.listAccounts({ search: email });
        const items = Array.isArray(snap?.items) ? snap.items : [];
        return items.find((item) => normalizeEmail(item?.email) === email) || null;
    }
    return null;
}

function updateLocalVaultMetaAfterSync(profileDir, deviceId, res, packed) {
    if (!profileDir || !fs.existsSync(profileDir)) return;
    const metaPath = path.join(profileDir, '.vault-meta.json');
    const prev = readLocalDeviceVaultMeta(profileDir) || {};
    const next = {
        ...prev,
        deviceId,
        revision: res?.revision ?? prev.revision ?? null,
        etag: res?.etag ?? prev.etag ?? null,
        specSha256: res?.specSha256 ?? packed?.specSha256 ?? prev.specSha256 ?? null,
        identitySha256: res?.identitySha256 ?? packed?.identitySha256 ?? prev.identitySha256 ?? null,
        specSchemaVersion: res?.specSchemaVersion ?? packed?.specSchemaVersion ?? prev.specSchemaVersion ?? null,
        camoufoxVersion: res?.camoufoxVersion ?? packed?.camoufoxVersion ?? prev.camoufoxVersion ?? null,
        snapshotSha256: res?.snapshotSha256 ?? prev.snapshotSha256 ?? null,
        syncedAt: new Date().toISOString()
    };
    const tmpPath = path.join(profileDir, `.vault-meta.json.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`);
    try {
        fs.writeFileSync(tmpPath, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
        try { fs.chmodSync(tmpPath, 0o600); } catch { /* ignore */ }
        fs.renameSync(tmpPath, metaPath);
        try { fs.chmodSync(metaPath, 0o600); } catch { /* ignore */ }
    } catch {
        // best-effort metadata refresh
    } finally {
        if (fs.existsSync(tmpPath)) {
            try { fs.rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
        }
    }
}

/**
 * Run an account operation inside a Vault-managed session when in server mode
 * (and not already guarded externally by account-ops-runner / account-session-keeper).
 */
export async function withVaultAccountSession(rawOpts = {}, fn) {
    if (typeof fn !== 'function') {
        throw new TypeError('withVaultAccountSession requires a callback function');
    }

    const {
        email = '',
        actor = 'runner',
        deviceId = null,
        stateDir = null,
        profilesDir = null,
        allowIdentityMigration = false,
        skipLeaseIfGuarded = true,
        ttlSec = 180,
        heartbeatMs = 30_000,
        log = console.log,
        vaultClient = null,
        onLeaseRevoked = null
    } = rawOpts && typeof rawOpts === 'object' ? rawOpts : {};

    const cleanEmail = normalizeEmail(email);
    const effStateDir = stateDir ? path.resolve(String(stateDir)) : resolveVaultClientStateDir();
    const effProfilesDir = profilesDir ? path.resolve(String(profilesDir)) : resolveAccountProfilesDir();
    const envAccount = parseVaultAccountFromEnv(process.env);
    const externallyGuarded = Boolean(
        skipLeaseIfGuarded && String(process.env.CAMOUFOX_VAULT_LEASE_GUARD_FILE || '').trim()
    );

    const activeClient = externallyGuarded
        ? null
        : (vaultClient || loadVaultClientIfConfigured({ stateDir: effStateDir }));

    // Local mode OR externally guarded by account-ops-runner/keeper: do not double-lease
    if (!activeClient) {
        const localDeviceId = String(
            deviceId
            || envAccount?.primary_device_id
            || envAccount?.device?.primaryNativeProfileId
            || (cleanEmail ? stableProfileIdForAccount(cleanEmail) : '')
        ).trim() || null;
        const localProfileDir = localDeviceId ? path.join(effProfilesDir, localDeviceId) : null;
        const localMeta = localProfileDir ? readLocalDeviceVaultMeta(localProfileDir) : null;
        const localSpec = localProfileDir ? readJsonSafe(path.join(localProfileDir, 'profile.json')) : null;
        const expectedIdentitySha256 = envAccount?.identitySha256
            || localMeta?.identitySha256
            || (localSpec ? computeIdentitySha256(localSpec) : null)
            || null;

        return fn({
            account: envAccount,
            bundle: null,
            deviceId: localDeviceId,
            profileDir: localProfileDir,
            lease: null,
            vaultClient: null,
            serverMode: false,
            expectedIdentitySha256
        });
    }

    // 1. Resolve account metadata from Vault (brand-new account -> null cleanly)
    const account = await resolveRemoteAccount(activeClient, cleanEmail);
    const accountId = account?.id || cleanEmail;
    let resolvedDeviceId = String(
        deviceId
        || account?.device?.primaryNativeProfileId
        || account?.primary_device_id
        || (cleanEmail ? stableProfileIdForAccount(cleanEmail) : '')
    ).trim();

    // 2. Acquire remote lease
    let lease = null;
    const candidateLeaseToken = crypto.randomBytes(24).toString('hex');
    if (typeof activeClient.acquireLease === 'function') {
        try {
            const acquired = await activeClient.acquireLease({
                accountIdOrEmail: accountId,
                accountId,
                email: cleanEmail,
                deviceId: resolvedDeviceId,
                ttlSec,
                actor,
                holderPid: process.pid,
                pid: process.pid,
                machineId: activeClient.machineId,
                hostname: os.hostname(),
                leaseToken: candidateLeaseToken
            });
            if (acquired) {
                resolvedDeviceId = String(acquired.deviceId || resolvedDeviceId).trim();
                lease = {
                    accountId: acquired.accountId || accountId,
                    deviceId: resolvedDeviceId,
                    leaseToken: acquired.leaseToken || candidateLeaseToken,
                    fencingToken: acquired.fencingToken,
                    expiresAt: acquired.expiresAt || null
                };
            }
        } catch (leaseErr) {
            // Brand-new account creation: account does not exist in Vault yet
            if (!account && isNotFoundError(leaseErr)) {
                lease = null;
            } else {
                throw leaseErr;
            }
        }
    }

    const profileDir = resolvedDeviceId ? path.join(effProfilesDir, resolvedDeviceId) : null;
    let bundle = null;
    let baseRevision = null;
    let expectedIdentitySha256 = null;
    let revoked = false;
    let heartbeatTimer = null;

    const releaseLeaseBestEffort = async () => {
        if (!lease || revoked || typeof activeClient.releaseLease !== 'function') return;
        try {
            await activeClient.releaseLease(lease.accountId, {
                leaseToken: lease.leaseToken,
                fencingToken: lease.fencingToken,
                machineId: activeClient.machineId
            });
        } catch (relErr) {
            log?.(`[vault-session] release lease warning (${resolvedDeviceId}): ${redactVaultOutboxError(relErr?.message || relErr)}`);
        }
    };

    // 3. Pull device bundle, verify integrity + identitySha256, materialize atomically
    if (resolvedDeviceId && typeof activeClient.pullDeviceBundle === 'function') {
        const localMeta = profileDir ? readLocalDeviceVaultMeta(profileDir) : null;
        try {
            const pulled = await activeClient.pullDeviceBundle(resolvedDeviceId, {
                ifNoneMatch: localMeta?.etag || null,
                accountIdOrEmail: lease?.accountId || accountId
            });
            bundle = pulled;
            if (pulled && !pulled.notModified) {
                const mat = materializeDeviceBundle({
                    profilesDir: effProfilesDir,
                    deviceId: resolvedDeviceId,
                    bundle: pulled
                });
                expectedIdentitySha256 = mat.identitySha256 || pulled.identitySha256 || null;
                baseRevision = mat.revision ?? pulled.revision ?? null;
            } else {
                expectedIdentitySha256 = pulled?.identitySha256 || localMeta?.identitySha256 || null;
                baseRevision = pulled?.revision ?? localMeta?.revision ?? null;
            }
        } catch (pullErr) {
            if (isNotFoundError(pullErr)) {
                bundle = null;
                baseRevision = 0;
            } else {
                await releaseLeaseBestEffort();
                throw pullErr;
            }
        }
    }

    if (!expectedIdentitySha256 && profileDir) {
        const localMeta = readLocalDeviceVaultMeta(profileDir);
        const localSpec = readJsonSafe(path.join(profileDir, 'profile.json'));
        expectedIdentitySha256 = localMeta?.identitySha256
            || (localSpec ? computeIdentitySha256(localSpec) : null)
            || null;
    }

    // 4. Start .unref() heartbeat timer (never SIGKILL on revocation!)
    if (lease && typeof activeClient.heartbeatLease === 'function' && Number(heartbeatMs) > 0) {
        let beatInFlight = false;
        heartbeatTimer = setInterval(async () => {
            if (revoked || beatInFlight) return;
            beatInFlight = true;
            try {
                const hbRes = await activeClient.heartbeatLease(lease.accountId, {
                    leaseToken: lease.leaseToken,
                    fencingToken: lease.fencingToken,
                    pid: process.pid,
                    machineId: activeClient.machineId,
                    ttlSec
                });
                if (hbRes?.expiresAt) {
                    lease.expiresAt = hbRes.expiresAt;
                }
            } catch (hbErr) {
                if (isLeaseRevokedError(hbErr)) {
                    revoked = true;
                    if (heartbeatTimer) {
                        clearInterval(heartbeatTimer);
                        heartbeatTimer = null;
                    }
                    log?.(`[vault-session] remote lease revoked for ${resolvedDeviceId}: ${redactVaultOutboxError(hbErr?.message || hbErr)}`);
                    try {
                        onLeaseRevoked?.(hbErr);
                    } catch {
                        // callback errors must not crash timer
                    }
                } else {
                    log?.(`[vault-session] lease heartbeat transient error (${resolvedDeviceId}): ${redactVaultOutboxError(hbErr?.message || hbErr)}`);
                }
            } finally {
                beatInFlight = false;
            }
        }, Math.max(50, Number(heartbeatMs)));
        heartbeatTimer.unref?.();
    }

    let fnSucceeded = false;
    let postRunError = null;
    try {
        const result = await fn({
            account,
            bundle,
            deviceId: resolvedDeviceId || null,
            profileDir,
            lease,
            vaultClient: activeClient,
            serverMode: true,
            expectedIdentitySha256
        });
        fnSucceeded = true;
        return result;
    } finally {
        if (heartbeatTimer) {
            clearInterval(heartbeatTimer);
            heartbeatTimer = null;
        }

        try {
            if (!revoked && resolvedDeviceId && profileDir && fs.existsSync(profileDir)) {
                const profileJsonPath = path.join(profileDir, 'profile.json');
                const storageStatePath = path.join(profileDir, 'storage-state.json');
                const hasDeviceFiles = fs.existsSync(profileJsonPath) || fs.existsSync(storageStatePath);

                if (hasDeviceFiles) {
                    // Verify post-run profile.json has no immutable identity drift before uploading
                    if (expectedIdentitySha256 && fs.existsSync(profileJsonPath)) {
                        const postSpec = readJsonSafe(profileJsonPath);
                        assertNoIdentityDrift(expectedIdentitySha256, postSpec, { allowIdentityMigration });
                    }

                    const packed = packLocalDeviceForUpload(profileDir);
                    const pushRes = await pushOrEnqueueDeviceSnapshot(
                        {
                            deviceId: resolvedDeviceId,
                            accountIdOrEmail: lease?.accountId || accountId || cleanEmail,
                            email: cleanEmail,
                            profileDir,
                            profileSpec: packed.profileSpec,
                            storageState: packed.storageState,
                            goodStorageState: packed.goodStorageState,
                            storageMode: 'snapshot',
                            identitySha256: packed.identitySha256,
                            specSchemaVersion: packed.specSchemaVersion,
                            camoufoxVersion: packed.camoufoxVersion,
                            leaseToken: lease?.leaseToken,
                            fencingToken: lease?.fencingToken,
                            baseRevision,
                            allowIdentityMigration
                        },
                        {
                            stateDir: effStateDir,
                            vaultClient: activeClient,
                            log
                        }
                    );
                    if (pushRes?.pushed && pushRes.response) {
                        updateLocalVaultMetaAfterSync(profileDir, resolvedDeviceId, pushRes.response, packed);
                    }
                }
            }
        } catch (err) {
            postRunError = err;
            if (!fnSucceeded) {
                log?.(`[vault-session] post-run sync skipped/failed after callback error: ${redactVaultOutboxError(err?.message || err)}`);
            }
        } finally {
            await releaseLeaseBestEffort();
        }

        if (fnSucceeded && postRunError) {
            throw postRunError;
        }
    }
}

export default {
    isVaultServerMode,
    loadVaultClientIfConfigured,
    withVaultAccountSession
};
