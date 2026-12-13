#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Reverse export from Account Vault Server Store back to local 0600 JSONL + profiles/
// for rapid rollback (< 2 min RTO) to local single-machine mode.
// Zero secrets printed to stdout/stderr!

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '../..');

function ensurePrivateDir(dirPath) {
    fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(dirPath, 0o700); } catch { /* ignore */ }
}

function writePrivateAtomic(filePath, content) {
    ensurePrivateDir(path.dirname(filePath));
    const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmp, content, { mode: 0o600 });
    try { fs.chmodSync(tmp, 0o600); } catch { /* ignore */ }
    fs.renameSync(tmp, filePath);
    try { fs.chmodSync(filePath, 0o600); } catch { /* ignore */ }
}

function backupIfExists(filePath) {
    if (!fs.existsSync(filePath)) return null;
    const bak = `${filePath}.bak-${Date.now()}`;
    fs.copyFileSync(filePath, bak);
    try { fs.chmodSync(bak, 0o600); } catch { /* ignore */ }
    return bak;
}

export async function exportFromServer({
    vaultClient,
    outStateDir,
    outProfilesDir,
    includeSecrets = true,
    backupExisting = true,
} = {}) {
    if (!vaultClient) throw new Error('exportFromServer requires vaultClient');
    if (!outStateDir) throw new Error('exportFromServer requires outStateDir');
    if (!outProfilesDir) throw new Error('exportFromServer requires outProfilesDir');

    const absStateDir = path.resolve(outStateDir);
    const absProfilesDir = path.resolve(outProfilesDir);
    ensurePrivateDir(absStateDir);
    ensurePrivateDir(absProfilesDir);

    const listRes = await vaultClient.listAccounts({ forceRefresh: true });
    const items = Array.isArray(listRes?.items) ? listRes.items : [];

    const credRows = [];
    const qrRows = [];
    const tokenRows = [];
    const tunnelLostMap = {};
    const exportedDeviceIds = [];
    const nowIso = new Date().toISOString();

    for (const item of items) {
        const email = String(item.email || '').trim().toLowerCase();
        if (!email) continue;

        if (includeSecrets && (item.hasPassword || item.has2fa)) {
            let password = '';
            let totpSecret = '';
            if (item.hasPassword) {
                const res = await vaultClient.revealSecret(email, 'password');
                password = String(res?.value || '');
            }
            if (item.has2fa) {
                const res = await vaultClient.revealSecret(email, 'totp_secret');
                totpSecret = String(res?.value || '');
            }
            if (password || totpSecret) {
                credRows.push({
                    email,
                    password,
                    totpSecret,
                    otpauthUri: totpSecret
                        ? `otpauth://totp/Google:${email}?secret=${totpSecret}&issuer=Google`
                        : '',
                    exit: item.exit?.sn || '',
                    profileId: item.device?.primaryNativeProfileId || item.acctId || '',
                    createdAt: item.lastCheckedAt || nowIso,
                    at: nowIso,
                    via: 'export-from-server',
                });
            }
        }

        if (includeSecrets && item.hasRt) {
            const rtRes = await vaultClient.revealSecret(email, 'refresh_token');
            const rt = String(rtRes?.value || '');
            if (rt) {
                tokenRows.push({
                    email,
                    refresh_token: rt,
                    eligibility: item.eligibility || null,
                    validation_required: Boolean(item.validationRequired),
                    project_id: item.projectId || null,
                    models_count: item.modelsCount ?? null,
                    native_profile: item.device?.primaryNativeProfileId || null,
                    exit: item.exit?.sn || null,
                    ts: nowIso,
                });
            }
        }

        qrRows.push({
            email,
            stage: item.stage || null,
            gmailOk: item.gmailOk ?? null,
            nativeProfile: item.device?.primaryNativeProfileId || null,
            exit: item.exit?.sn || null,
            exitIp: item.exit?.ip || null,
            exitOrg: item.exit?.org || null,
            exitCity: item.exit?.city || null,
            exitCountry: item.exit?.country || null,
            eligibility: item.eligibility || null,
            validationRequired: Boolean(item.validationRequired),
            projectId: item.projectId || null,
            modelsCount: item.modelsCount ?? null,
            recoveryPhone: item.recoveryPhone || null,
            recoveryEmail: item.recoveryEmail || null,
            risk: item.risk || null,
            cooldownUntil: item.cooldownUntil || null,
            ts: item.lastCheckedAt || nowIso,
            via: 'export-from-server',
        });

        if (item.exit?.tunnelLost) {
            tunnelLostMap[email] = { at: nowIso, exit: item.exit?.sn || null };
        }

        const deviceId = item.device?.primaryNativeProfileId;
        if (deviceId) {
            const bundle = await vaultClient.pullDeviceBundle(deviceId, { accountIdOrEmail: email });
            if (bundle && !bundle.notModified) {
                const devDir = path.join(absProfilesDir, deviceId);
                ensurePrivateDir(devDir);
                if (bundle.profileSpec) {
                    const localSpec = JSON.parse(JSON.stringify(bundle.profileSpec));
                    localSpec.profileDir = devDir;
                    localSpec.storageStatePath = path.join(devDir, 'storage-state.json');
                    writePrivateAtomic(path.join(devDir, 'profile.json'), JSON.stringify(localSpec, null, 2) + '\n');
                }
                if (bundle.storageState) {
                    writePrivateAtomic(
                        path.join(devDir, 'storage-state.json'),
                        JSON.stringify(bundle.storageState, null, 2) + '\n'
                    );
                }
                if (bundle.goodStorageState) {
                    writePrivateAtomic(
                        path.join(devDir, 'storage-state.good.json'),
                        JSON.stringify(bundle.goodStorageState, null, 2) + '\n'
                    );
                }
                exportedDeviceIds.push(deviceId);
            }
        }
    }

    const credPath = path.join(absStateDir, 'accounts-2fa.jsonl');
    const qrPath = path.join(absStateDir, 'accounts-qr.jsonl');
    const tokensPath = path.join(absStateDir, 'antigravity-tokens.jsonl');
    const tunnelLostPath = path.join(absStateDir, 'tunnel-lost.json');

    const backups = [];
    if (backupExisting) {
        for (const fp of [credPath, qrPath, tokensPath, tunnelLostPath]) {
            const b = backupIfExists(fp);
            if (b) backups.push(b);
        }
    }

    if (includeSecrets) {
        writePrivateAtomic(
            credPath,
            credRows.map((r) => JSON.stringify(r)).join('\n') + (credRows.length ? '\n' : '')
        );
        writePrivateAtomic(
            tokensPath,
            tokenRows.map((r) => JSON.stringify(r)).join('\n') + (tokenRows.length ? '\n' : '')
        );
    }
    writePrivateAtomic(
        qrPath,
        qrRows.map((r) => JSON.stringify(r)).join('\n') + (qrRows.length ? '\n' : '')
    );
    writePrivateAtomic(tunnelLostPath, JSON.stringify(tunnelLostMap, null, 2) + '\n');

    return {
        outStateDir: absStateDir,
        outProfilesDir: absProfilesDir,
        exportedAccounts: qrRows.length,
        exportedCredentials: credRows.length,
        exportedTokens: tokenRows.length,
        exportedDevices: exportedDeviceIds.length,
        backups,
    };
}

function parseCliArgs(argv = process.argv.slice(2)) {
    const opts = {
        outStateDir: '',
        outProfilesDir: '',
        skipSecrets: false,
        noBackup: false,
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
        else if (arg === '--out-state-dir' && argv[i + 1]) opts.outStateDir = argv[++i];
        else if (arg === '--out-profiles-dir' && argv[i + 1]) opts.outProfilesDir = argv[++i];
        else if (arg === '--skip-secrets') opts.skipSecrets = true;
        else if (arg === '--no-backup') opts.noBackup = true;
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
        : (process.env.CAMOUFOX_VAULT_STATE_DIR
            || process.env.GMAIL_CREATOR_STATE_DIR
            || path.join(os.homedir(), '.local', 'state', 'gmail-account-creator'));
    return mod.createAccountVaultClient({
        stateDir: defaultVaultStateDir,
        ...(opts.serverUrl ? { serverUrl: opts.serverUrl } : {}),
        ...(opts.machineToken ? { machineToken: opts.machineToken } : {}),
        ...(opts.insecure ? { allowInsecureTls: true } : {}),
    });
}

async function main() {
    const opts = parseCliArgs();
    if (opts.help || !opts.outStateDir || !opts.outProfilesDir) {
        console.log(`Usage: node ops/scripts/export-from-server.mjs --out-state-dir <dir> --out-profiles-dir <dir> [options]
Options:
  --out-state-dir <dir>      Destination for 0600 JSONL files (accounts-2fa, accounts-qr, antigravity-tokens, tunnel-lost)
  --out-profiles-dir <dir>   Destination for materialized profiles/<deviceId>/
  --skip-secrets             Export metadata & profiles only (without credentials:reveal)
  --no-backup                Do not create .bak-<ts> backups of existing files
  --vault-config <path>      Path to vault-client.json
  --server <url>             Override gateway URL
  --insecure                 Skip TLS verification (dev/test only)
  --json                     Output JSON summary`);
        if (!opts.help) process.exitCode = 2;
        return;
    }

    const vaultClient = await resolveVaultClientFromCli(opts);
    const summary = await exportFromServer({
        vaultClient,
        outStateDir: opts.outStateDir,
        outProfilesDir: opts.outProfilesDir,
        includeSecrets: !opts.skipSecrets,
        backupExisting: !opts.noBackup,
    });
    if (opts.json) console.log(JSON.stringify(summary, null, 2));
    else console.log(`Exported ${summary.exportedAccounts} accounts, ${summary.exportedCredentials} creds, ${summary.exportedTokens} tokens, ${summary.exportedDevices} devices -> ${summary.outStateDir}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    main().catch((err) => {
        console.error(err?.message || String(err));
        process.exit(1);
    });
}
