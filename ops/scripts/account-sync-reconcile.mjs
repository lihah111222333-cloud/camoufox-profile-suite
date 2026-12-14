#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Flush local 0600 Outbox and reconcile local credentials/tokens against
// GET /api/v1/accounts/reconcile-digest without ever exposing secrets or silently overwriting conflicts.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { loadCredentials, readAll as readAllCreds } from '../../farm/core/credentials.mjs';
import { profileIdForAccount } from '../../farm/core/account-profile.mjs';
import { enqueueAccountIngest, flushOutbox } from '../../farm/core/account-outbox.mjs';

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
    autoPushMissing = true,
    forceFlush = false,
} = {}) {
    if (!vaultClient) throw new Error('reconcileAccounts requires vaultClient');
    const absStateDir = path.resolve(stateDir || path.join(REPO_ROOT, 'farm', 'state'));
    const absVaultStateDir = path.resolve(vaultStateDir || path.join(os.homedir(), '.local', 'state', 'gmail-account-creator'));

    // 1. Flush any pending Outbox items first
    const outboxFlush = await flushOutbox({
        outboxDir,
        stateDir: absVaultStateDir,
        vaultClient,
        force: forceFlush,
    });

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
            if (autoPushMissing) {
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

    writePrivateJsonAtomic(fpCachePath, nextFps);

    return {
        outboxFlush,
        missingOnServer,
        pushedMissing,
        conflicts,
        matched,
        serverOnly,
    };
}

function parseCliArgs(argv = process.argv.slice(2)) {
    const opts = {
        stateDir: null,
        vaultStateDir: null,
        outboxDir: null,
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
        else if (arg === '--state-dir' && argv[i + 1]) opts.stateDir = argv[++i];
        else if (arg === '--vault-state-dir' && argv[i + 1]) opts.vaultStateDir = argv[++i];
        else if (arg === '--outbox-dir' && argv[i + 1]) opts.outboxDir = argv[++i];
        else if (arg === '--no-auto-push') opts.noAutoPush = true;
        else if (arg === '--force') opts.force = true;
        else if (arg === '--vault-config' && argv[i + 1]) opts.vaultConfigPath = argv[++i];
        else if (arg === '--server' && argv[i + 1]) opts.serverUrl = argv[++i];
        else if (arg === '--token' && argv[i + 1]) opts.machineToken = argv[++i];
        else if (arg === '--insecure') opts.insecure = true;
        else if (arg === '--json') opts.json = true;
    }
    return opts;
}

async function resolveVaultClientFromCli(opts) {
    const clientModPath = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'account-vault-client.mjs');
    const mod = await import(pathToFileURL(clientModPath).href);
    const defaultVaultStateDir = opts.vaultConfigPath
        ? path.dirname(path.resolve(opts.vaultConfigPath))
        : (opts.vaultStateDir
            || process.env.CAMOUFOX_VAULT_STATE_DIR
            || process.env.GMAIL_CREATOR_STATE_DIR
            || path.join(os.homedir(), '.local', 'state', 'gmail-account-creator'));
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
        console.log(`Usage: node ops/scripts/account-sync-reconcile.mjs [options]
Options:
  --state-dir <path>         Local farm/state dir
  --vault-state-dir <path>   Local vault client state dir
  --outbox-dir <path>        Override outbox dir
  --no-auto-push             Report missing-on-server without pushing
  --force                    Ignore outbox retry backoff timers
  --json                     Output JSON report`);
        return;
    }
    const vaultClient = await resolveVaultClientFromCli(opts);
    const report = await reconcileAccounts({
        vaultClient,
        stateDir: opts.stateDir || process.env.CAMOUFOX_FARM_STATE_DIR || path.join(REPO_ROOT, 'farm', 'state'),
        vaultStateDir: opts.vaultStateDir,
        outboxDir: opts.outboxDir,
        autoPushMissing: !opts.noAutoPush,
        forceFlush: opts.force,
    });
    if (opts.json) {
        console.log(JSON.stringify(report, null, 2));
        if (report.conflicts.length > 0) process.exitCode = 3;
        else if (report.outboxFlush.failed > 0) process.exitCode = 4;
    } else {
        console.log(`Outbox flushed: synced=${report.outboxFlush.synced} failed=${report.outboxFlush.failed} remaining=${report.outboxFlush.remainingPending}`);
        console.log(`Reconcile: matched=${report.matched.length} missingOnServer=${report.missingOnServer.length} pushed=${report.pushedMissing.length} conflicts=${report.conflicts.length} serverOnly=${report.serverOnly.length}`);
        if (report.conflicts.length > 0) {
            console.error('Conflicts detected (manual review required, NOT auto-overwritten):', JSON.stringify(report.conflicts));
            process.exitCode = 3;
        } else if (report.outboxFlush.failed > 0) {
            console.error(`Outbox flush failed for ${report.outboxFlush.failed} item(s).`);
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
