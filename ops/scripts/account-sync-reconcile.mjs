#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Flush local 0600 Outbox (vault-outbox + legacy account-outbox) and account-upload-queue,
// surface quarantined conflicts/ without deleting them, and reconcile local credentials/tokens
// against GET /api/v1/accounts/reconcile-digest without ever exposing secrets.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { loadCredentials, readAll as readAllCreds } from '../../farm/core/credentials.mjs';
import { profileIdForAccount } from '../../farm/core/account-profile.mjs';
import { enqueueAccountIngest, flushOutbox, listOutboxEntries } from '../../farm/core/account-outbox.mjs';
import { flushVaultOutbox, listOutboxItems } from '../../farm/core/vault-outbox.mjs';
import {
    resolveAccountProfilesDir,
    resolveFarmStateDir,
    resolveVaultClientStateDir,
} from '../../farm/core/state-dir.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '../..');

function normalizeEmail(raw) {
    return String(raw || '').trim().toLowerCase();
}

function sha256Hex(v) {
    return crypto.createHash('sha256').update(String(v ?? ''), 'utf8').digest('hex');
}

function readJsonSafe(filePath, fallback = {}) {
    if (!filePath || !fs.existsSync(filePath)) return fallback;
    try {
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        return parsed && typeof parsed === 'object' ? parsed : fallback;
    } catch {
        return fallback;
    }
}

function writePrivateJsonAtomic(filePath, obj) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { mode: 0o600 });
    try { fs.chmodSync(tmp, 0o600); } catch { /* ignore */ }
    fs.renameSync(tmp, filePath);
    try { fs.chmodSync(filePath, 0o600); } catch { /* ignore */ }
}

function readTokensMap(tokensFile) {
    const map = new Map();
    if (!tokensFile || !fs.existsSync(tokensFile)) return map;
    for (const line of fs.readFileSync(tokensFile, 'utf8').split('\n')) {
        if (!line.trim()) continue;
        try {
            const row = JSON.parse(line);
            const email = normalizeEmail(row?.email);
            if (!email) continue;
            const prev = map.get(email) || {};
            const rt = row?.refresh_token || row?.refreshToken || prev.refreshToken || '';
            if (rt || prev.refreshToken) {
                map.set(email, {
                    provider: row?.provider || prev.provider || 'antigravity',
                    refreshToken: rt,
                    accessToken: row?.access_token || row?.accessToken || prev.accessToken || '',
                    idToken: row?.id_token || row?.idToken || prev.idToken || '',
                    projectId: row?.project_id || row?.projectId || prev.projectId || null,
                    eligibility: row?.eligibility || prev.eligibility || null,
                    validationRequired: typeof row?.validation_required === 'boolean'
                        ? row.validation_required
                        : Boolean(prev.validationRequired),
                    modelsCount: row?.models_count ?? row?.modelsCount ?? prev.modelsCount ?? null,
                    expiresAt: row?.expires_at || row?.expiresAt || prev.expiresAt || null,
                });
            }
        } catch {
            // ignore bad line
        }
    }
    return map;
}

export async function reconcileAccounts({
    vaultClient,
    stateDir,
    outboxDir = null,
    vaultStateDir = null,
    profilesDir = null,
    autoPushMissing = true,
    forceFlush = false,
    dryRun = false,
} = {}) {
    if (!vaultClient) throw new Error('reconcileAccounts requires vaultClient');
    const absStateDir = path.resolve(stateDir || resolveFarmStateDir());
    const absVaultStateDir = path.resolve(vaultStateDir || resolveVaultClientStateDir());
    const absProfilesDir = path.resolve(profilesDir || resolveAccountProfilesDir());
    const effectiveAutoPush = dryRun ? false : autoPushMissing;

    // 1a. Flush unified vault-outbox (account-outbox/*.json) in FIFO order
    const vaultOutboxFlush = await flushVaultOutbox({
        stateDir: absVaultStateDir,
        vaultClient,
        dryRun,
    });

    // 1b. Flush any legacy account-outbox/pending/*.json items
    let outboxFlush;
    if (dryRun) {
        const listedLegacy = listOutboxEntries({
            outboxDir,
            stateDir: absVaultStateDir,
        });
        outboxFlush = {
            totalPending: listedLegacy.pending.length,
            remainingPending: listedLegacy.pending.length,
            attempted: 0,
            synced: 0,
            failed: 0,
            skippedBackoff: 0,
            results: [],
            dryRun: true,
        };
    } else {
        outboxFlush = await flushOutbox({
            outboxDir,
            stateDir: absVaultStateDir,
            vaultClient,
            force: forceFlush,
        });
    }

    // 1c. Flush account-upload-queue/ (device bundle retries) when supported by vaultClient
    let uploadQueueFlush = {
        ok: true,
        flushed: 0,
        remaining: 0,
        conflicts: [],
        errors: [],
        skipped: true,
    };
    if (dryRun) {
        if (typeof vaultClient.listPendingUploads === 'function') {
            const pendingUploads = vaultClient.listPendingUploads();
            uploadQueueFlush = {
                ok: true,
                dryRun: true,
                flushed: 0,
                remaining: pendingUploads.length,
                conflicts: pendingUploads.filter((item) => item.conflict),
                errors: [],
            };
        }
    } else if (typeof vaultClient.flushPendingUploads === 'function') {
        uploadQueueFlush = await vaultClient.flushPendingUploads({ profilesDir: absProfilesDir });
    }

    // 1d. Surface quarantined conflicts/ without ever deleting them
    const outboxListing = listOutboxItems({ stateDir: absVaultStateDir, includeConflicts: true });
    const outboxConflicts = outboxListing.conflicts;

    // 2. Fetch server digest
    const digestResp = await vaultClient.reconcileDigest();
    const serverItems = digestResp?.items || {};

    // 3. Scan local authoritative credential & token files
    const credFile = path.join(absStateDir, 'accounts-2fa.jsonl');
    const tokensFile = path.join(absStateDir, 'antigravity-tokens.jsonl');
    const credRows = readAllCreds(credFile);
    const localEmails = new Set();
    for (const r of credRows) {
        const email = normalizeEmail(r?.email);
        if (email) localEmails.add(email);
    }
    const tokensByEmail = readTokensMap(tokensFile);
    for (const email of tokensByEmail.keys()) {
        localEmails.add(email);
    }

    const fpCachePath = path.join(absVaultStateDir, '.reconcile-local-fps.json');
    const prevFps = readJsonSafe(fpCachePath, {});
    const nextFps = { ...prevFps };

    const missingOnServer = [];
    const pushedMissing = [];
    const conflicts = [];
    const matched = [];
    const serverOnly = [];

    for (const email of [...localEmails].sort()) {
        const cred = loadCredentials(email, credFile);
        const tok = tokensByEmail.get(email) || null;
        const srv = serverItems[email] || null;

        const localPasswordFp = cred?.password ? sha256Hex(cred.password) : null;
        const localTotpSource = cred?.totpSecret || cred?.otpauthUri || '';
        const localTotpFp = localTotpSource ? sha256Hex(localTotpSource) : null;
        const localRtFp = tok?.refreshToken ? sha256Hex(tok.refreshToken) : null;

        const missingAccount = !srv;
        const missingCreds = Boolean(
            srv && (
                (localPasswordFp && !srv.passwordFp) ||
                (localTotpFp && !srv.totpFp) ||
                (localRtFp && !srv.rtFp)
            )
        );

        const prev = prevFps[email] || null;
        const localChangedSinceSync = Boolean(
            prev && (
                (localPasswordFp && prev.passwordFp && localPasswordFp !== prev.passwordFp) ||
                (localTotpFp && prev.totpFp && localTotpFp !== prev.totpFp) ||
                (localRtFp && prev.rtFp && localRtFp !== prev.rtFp)
            )
        );
        const serverChangedSinceSync = Boolean(
            prev && srv && (
                (srv.passwordFp && prev.serverPasswordFp && srv.passwordFp !== prev.serverPasswordFp) ||
                (srv.totpFp && prev.serverTotpFp && srv.totpFp !== prev.serverTotpFp) ||
                (srv.rtFp && prev.serverRtFp && srv.rtFp !== prev.serverRtFp)
            )
        );

        if (srv && (localChangedSinceSync || serverChangedSinceSync)) {
            // Priority 1: Existing server account has local or remote credential drift since last sync.
            // NEVER auto-push or overwrite server credentials (even if another credential field is missing on server),
            // and NEVER advance nextFps[email] baseline so subsequent runs keep alerting until operator resolves.
            conflicts.push({
                email,
                reason: localChangedSinceSync && serverChangedSinceSync
                    ? 'both_local_and_server_credentials_changed_since_last_sync'
                    : (serverChangedSinceSync
                        ? 'server_credentials_changed_since_last_sync'
                        : 'local_credentials_changed_since_last_sync'),
                passwordChanged: Boolean(
                    (localPasswordFp && prev?.passwordFp && localPasswordFp !== prev.passwordFp)
                    || (srv?.passwordFp && prev?.serverPasswordFp && srv.passwordFp !== prev.serverPasswordFp)
                ),
                totpChanged: Boolean(
                    (localTotpFp && prev?.totpFp && localTotpFp !== prev.totpFp)
                    || (srv?.totpFp && prev?.serverTotpFp && srv.totpFp !== prev.serverTotpFp)
                ),
                rtChanged: Boolean(
                    (localRtFp && prev?.rtFp && localRtFp !== prev.rtFp)
                    || (srv?.rtFp && prev?.serverRtFp && srv.rtFp !== prev.serverRtFp)
                ),
                hasUnsyncedMissingCreds: missingCreds,
            });
        } else if (missingAccount || missingCreds) {
            missingOnServer.push({
                email,
                missingAccount,
                missingPassword: Boolean(localPasswordFp && !srv?.passwordFp),
                missingTotp: Boolean(localTotpFp && !srv?.totpFp),
                missingRt: Boolean(localRtFp && !srv?.rtFp),
            });
            if (effectiveAutoPush) {
                const payload = {
                    email,
                    acctId: profileIdForAccount(email),
                    credentials: cred && (cred.password || cred.totpSecret || cred.otpauthUri)
                        ? {
                            password: cred.password || '',
                            totpSecret: cred.totpSecret || '',
                            otpauthUri: cred.otpauthUri || '',
                            sourceVia: 'reconcile-auto-push',
                        }
                        : undefined,
                    oauthToken: tok && tok.refreshToken ? tok : undefined,
                };
                enqueueAccountIngest(payload, { outboxDir, stateDir: absVaultStateDir });
                const res = await flushOutbox({ outboxDir, stateDir: absVaultStateDir, vaultClient, force: true });
                pushedMissing.push({ email, synced: res.synced, failed: res.failed });
                if (res.failed === 0) {
                    nextFps[email] = {
                        passwordFp: localPasswordFp,
                        totpFp: localTotpFp,
                        rtFp: localRtFp,
                        serverPasswordFp: srv?.passwordFp || prev?.serverPasswordFp || null,
                        serverTotpFp: srv?.totpFp || prev?.serverTotpFp || null,
                        serverRtFp: srv?.rtFp || prev?.serverRtFp || null,
                        syncedAt: new Date().toISOString(),
                    };
                }
            }
        } else {
            matched.push({ email, accountId: srv.accountId, primaryDeviceId: srv.primaryDeviceId });
            nextFps[email] = {
                passwordFp: localPasswordFp,
                totpFp: localTotpFp,
                rtFp: localRtFp,
                serverPasswordFp: srv.passwordFp || null,
                serverTotpFp: srv.totpFp || null,
                serverRtFp: srv.rtFp || null,
                syncedAt: prev?.syncedAt || new Date().toISOString(),
            };
        }
    }

    for (const email of Object.keys(serverItems).sort()) {
        if (!localEmails.has(email)) {
            serverOnly.push({ email, accountId: serverItems[email].accountId });
        }
    }

    if (!dryRun) {
        writePrivateJsonAtomic(fpCachePath, nextFps);
    }

    return {
        dryRun: Boolean(dryRun),
        outboxFlush,
        vaultOutboxFlush,
        uploadQueueFlush,
        outboxConflicts,
        missingOnServer,
        pushedMissing,
        conflicts,
        matched,
        serverOnly,
    };
}

export function parseCliArgs(argv = process.argv.slice(2)) {
    const opts = {
        stateDir: null,
        vaultStateDir: null,
        profilesDir: null,
        outboxDir: null,
        dryRun: false,
        apply: false,
        noAutoPush: false,
        force: false,
        vaultConfigPath: null,
        serverUrl: null,
        machineToken: process.env.CAMOUFOX_VAULT_MACHINE_TOKEN || '',
        insecure: false,
        json: false,
        help: false,
    };
    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') opts.help = true;
        else if (arg === '--dry-run') opts.dryRun = true;
        else if (arg === '--apply') opts.apply = true;
        else if (arg === '--state-dir' && argv[i + 1]) opts.stateDir = argv[++i];
        else if (arg === '--vault-state-dir' && argv[i + 1]) opts.vaultStateDir = argv[++i];
        else if (arg === '--profiles-dir' && argv[i + 1]) opts.profilesDir = argv[++i];
        else if (arg === '--outbox-dir' && argv[i + 1]) opts.outboxDir = argv[++i];
        else if (arg === '--no-auto-push') opts.noAutoPush = true;
        else if (arg === '--force') opts.force = true;
        else if (arg === '--vault-config' && argv[i + 1]) opts.vaultConfigPath = argv[++i];
        else if (arg === '--server' && argv[i + 1]) opts.serverUrl = argv[++i];
        else if (arg === '--token' && argv[i + 1]) opts.machineToken = argv[++i];
        else if (arg === '--insecure') opts.insecure = true;
        else if (arg === '--json') opts.json = true;
    }
    if (!opts.apply) opts.dryRun = true;
    return opts;
}

async function resolveVaultClientFromCli(opts) {
    const clientModPath = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'account-vault-client.mjs');
    const mod = await import(pathToFileURL(clientModPath).href);
    const defaultVaultStateDir = opts.vaultConfigPath
        ? path.dirname(path.resolve(opts.vaultConfigPath))
        : (opts.vaultStateDir || resolveVaultClientStateDir());
    return mod.createAccountVaultClient({
        stateDir: defaultVaultStateDir,
        ...(opts.vaultConfigPath ? { configFilePath: path.resolve(opts.vaultConfigPath) } : {}),
        ...(opts.serverUrl ? { serverUrl: opts.serverUrl } : {}),
        ...(opts.machineToken ? { machineToken: opts.machineToken } : {}),
        ...(opts.insecure ? { allowInsecureTls: true } : {}),
    });
}

async function main() {
    const opts = parseCliArgs();
    if (opts.help) {
        console.log(`Usage: node ops/scripts/account-sync-reconcile.mjs [--dry-run] [--apply] [options]
Options:
  --dry-run                  Safe read-only report of pending outbox/upload-queue/conflicts/drift (default)
  --apply                    Flush account-outbox & account-upload-queue and push missing credentials
  --state-dir <path>         Local farm/state dir
  --vault-state-dir <path>   Local vault client state dir
  --profiles-dir <path>      Local account profiles dir
  --outbox-dir <path>        Override legacy outbox dir
  --no-auto-push             Report missing-on-server without pushing even under --apply
  --force                    Ignore outbox retry backoff timers
  --vault-config <path>      Path to vault-client.json
  --server <url>             Override Vault gateway URL
  --token <token>            Override machine token
  --insecure                 Skip TLS verification (dev/test only)
  --json                     Output JSON report`);
        return;
    }
    const vaultClient = await resolveVaultClientFromCli(opts);
    const report = await reconcileAccounts({
        vaultClient,
        stateDir: opts.stateDir || resolveFarmStateDir(),
        vaultStateDir: opts.vaultStateDir || resolveVaultClientStateDir(),
        profilesDir: opts.profilesDir || resolveAccountProfilesDir(),
        outboxDir: opts.outboxDir,
        autoPushMissing: !opts.noAutoPush,
        forceFlush: opts.force,
        dryRun: opts.dryRun,
    });

    const hasConflicts = report.conflicts.length > 0
        || report.outboxConflicts.length > 0
        || (report.uploadQueueFlush?.conflicts?.length || 0) > 0;
    const hasFlushErrors = (report.outboxFlush?.failed || 0) > 0
        || (report.vaultOutboxFlush?.errors?.length || 0) > 0
        || (report.uploadQueueFlush?.errors?.length || 0) > 0;

    if (opts.json) {
        console.log(JSON.stringify(report, null, 2));
        if (hasConflicts) process.exitCode = 3;
        else if (hasFlushErrors) process.exitCode = 4;
    } else {
        const modeLabel = report.dryRun ? 'DRY-RUN' : 'APPLY';
        console.log(`[${modeLabel}] Vault Outbox: flushed=${report.vaultOutboxFlush.flushed} pending=${report.vaultOutboxFlush.pending} conflicts=${report.vaultOutboxFlush.conflicts} skipped=${report.vaultOutboxFlush.skipped}`);
        console.log(`[${modeLabel}] Legacy Outbox: synced=${report.outboxFlush.synced} failed=${report.outboxFlush.failed} remaining=${report.outboxFlush.remainingPending}`);
        console.log(`[${modeLabel}] Upload Queue: flushed=${report.uploadQueueFlush.flushed} remaining=${report.uploadQueueFlush.remaining} conflicts=${report.uploadQueueFlush.conflicts?.length || 0}`);
        console.log(`[${modeLabel}] Reconcile: matched=${report.matched.length} missingOnServer=${report.missingOnServer.length} pushed=${report.pushedMissing.length} conflicts=${report.conflicts.length} serverOnly=${report.serverOnly.length}`);
        if (report.outboxConflicts.length > 0) {
            console.error(`Quarantined outbox conflicts (${report.outboxConflicts.length}, NOT deleted — manual review required):`);
            for (const c of report.outboxConflicts) {
                console.error(`  - [${c.kind}] key=${c.idempotencyKey} email=${c.email || '-'} dev=${c.deviceId || '-'} code=${c.conflictCode || '-'} err=${c.lastError || '-'}`);
            }
        }
        if (report.conflicts.length > 0) {
            console.error('Credential drift conflicts detected (manual review required, NOT auto-overwritten):', JSON.stringify(report.conflicts));
        }
        if ((report.uploadQueueFlush?.conflicts?.length || 0) > 0) {
            console.error('Device upload queue conflicts detected (NOT deleted):', JSON.stringify(report.uploadQueueFlush.conflicts));
        }
        if (hasConflicts) {
            process.exitCode = 3;
        } else if (hasFlushErrors) {
            console.error('One or more outbox/upload-queue items failed to flush.');
            process.exitCode = 4;
        }
    }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    main().catch((err) => {
        console.error(err?.message || String(err));
        process.exit(1);
    });
}
