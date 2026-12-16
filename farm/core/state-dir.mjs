// SPDX-License-Identifier: AGPL-3.0-or-later
// Unified runtime state, profile, Vault client state, and lock directory resolver.
// Centralizes path resolution so Mac, tp5, CLI scripts, Desktop App, and tests never hardcode
// repo-relative runtime paths or clobber state across rsync/deploy boundaries.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function computeRepoRoot() {
    const twoUp = path.resolve(__dirname, '..', '..');
    if (fs.existsSync(path.join(twoUp, 'package.json'))) {
        return twoUp;
    }
    const oneUp = path.resolve(__dirname, '..');
    if (fs.existsSync(path.join(oneUp, 'package.json'))) {
        return oneUp;
    }
    return twoUp;
}

export const REPO_ROOT = computeRepoRoot();

function nonEmptyEnv(env, key) {
    const raw = env && typeof env === 'object' ? env[key] : undefined;
    if (raw === undefined || raw === null) return '';
    return String(raw).trim();
}

export function resolveRepoRoot() {
    return REPO_ROOT;
}

export function resolveFarmStateDir(env = process.env) {
    const override = nonEmptyEnv(env, 'CAMOUFOX_FARM_STATE_DIR');
    if (override) {
        return path.resolve(override);
    }
    return path.join(REPO_ROOT, 'farm', 'state');
}

export function resolveFarmStateFile(relPath, env = process.env) {
    const base = resolveFarmStateDir(env);
    const cleanRel = String(relPath || '').trim();
    if (!cleanRel) return base;
    return path.join(base, cleanRel);
}

export function resolveVaultClientStateDir(env = process.env) {
    const creatorDir = nonEmptyEnv(env, 'GMAIL_CREATOR_STATE_DIR');
    if (creatorDir) {
        return path.resolve(creatorDir);
    }
    const vaultDir = nonEmptyEnv(env, 'CAMOUFOX_VAULT_STATE_DIR');
    if (vaultDir) {
        return path.resolve(vaultDir);
    }
    return path.join(os.homedir(), '.local', 'state', 'gmail-account-creator');
}

export function resolveAccountProfilesDir(env = process.env) {
    const storageDir = nonEmptyEnv(env, 'CAMOUFOX_STORAGE_DIR');
    if (storageDir) {
        return path.resolve(storageDir);
    }
    const profilesDir = nonEmptyEnv(env, 'CAMOUFOX_PROFILES_DIR');
    if (profilesDir) {
        return path.resolve(profilesDir);
    }
    return path.join(resolveVaultClientStateDir(env), 'profiles');
}

export function resolveLockDir(env = process.env) {
    const lockDir = nonEmptyEnv(env, 'CAMOUFOX_LOCK_DIR');
    if (lockDir) {
        return path.resolve(lockDir);
    }
    return path.join(resolveFarmStateDir(env), 'locks');
}

export default {
    REPO_ROOT,
    resolveRepoRoot,
    resolveFarmStateDir,
    resolveFarmStateFile,
    resolveVaultClientStateDir,
    resolveAccountProfilesDir,
    resolveLockDir,
};
