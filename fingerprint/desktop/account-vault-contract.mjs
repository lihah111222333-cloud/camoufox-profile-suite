// SPDX-License-Identifier: AGPL-3.0-or-later
// Thin re-export shim for single-source fingerprint/shared/contracts/account-vault-contract.mjs.
// Resolves cleanly across source repo (fingerprint/desktop -> fingerprint/shared),
// desktop staging / OTA hot-patches (suite/desktop -> suite/shared),
// flat cloud releases (/opt/camoufox-cloud/desktop -> /opt/camoufox-cloud/shared),
// and isolated test fixtures without using static parent-escaping specifiers.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONTRACT_REL = path.join('contracts', 'account-vault-contract.mjs');

function resolveCanonicalContractPath() {
    const candidates = [
        path.resolve(__dirname, '..', 'shared', CONTRACT_REL),
        path.resolve(__dirname, '..', '..', 'fingerprint', 'shared', CONTRACT_REL),
        path.resolve(__dirname, '..', '..', 'shared', CONTRACT_REL),
        process.env.CAMOUFOX_SHARED_DIR
            ? path.resolve(process.env.CAMOUFOX_SHARED_DIR, CONTRACT_REL)
            : null,
        process.env.CAMOUFOX_REPO_ROOT
            ? path.resolve(process.env.CAMOUFOX_REPO_ROOT, 'fingerprint', 'shared', CONTRACT_REL)
            : null,
        path.resolve(process.cwd(), 'fingerprint', 'shared', CONTRACT_REL),
        path.resolve(process.cwd(), 'shared', CONTRACT_REL),
        path.resolve(process.cwd(), '..', 'fingerprint', 'shared', CONTRACT_REL),
        path.resolve(process.cwd(), '..', 'shared', CONTRACT_REL)
    ].filter(Boolean);

    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
            try {
                return fs.realpathSync(candidate);
            } catch {
                return candidate;
            }
        }
    }

    throw new Error(
        `Unable to locate shared/contracts/account-vault-contract.mjs from ${__dirname} (checked: ${candidates.join(', ')})`
    );
}

const contract = await import(pathToFileURL(resolveCanonicalContractPath()).href);

export const {
    VAULT_API_PREFIX,
    PROFILE_SPEC_SCHEMA_VERSION,
    VAULT_SCOPES,
    ALL_VAULT_SCOPES,
    VAULT_SCOPE_PRESETS,
    VAULT_CRED_TYPES,
    VAULT_REVEAL_FIELDS,
    VAULT_WORKSPACE_REVEAL_FIELDS,
    VAULT_SNAPSHOT_KINDS,
    VAULT_STORAGE_MODES,
    VAULT_GRANT_PERMS,
    VAULT_GRANT_EXECUTION_MODES,
    VAULT_PROXY_OVERRIDE_TYPES,
    VAULT_SUPPORTED_CLOUD_PROXY_TYPES,
    DEFAULT_GRANT_MAX_SESSION_MINUTES,
    MIN_GRANT_MAX_SESSION_MINUTES,
    MAX_GRANT_MAX_SESSION_MINUTES,
    DEFAULT_LEASE_TTL_SEC,
    MIN_LEASE_TTL_SEC,
    MAX_LEASE_TTL_SEC,
    DEFAULT_LEASE_HEARTBEAT_MS,
    GOOD_STATE_MIN_LOGIN_COOKIES,
    MACHINE_TOKEN_PREFIX,
    FORBIDDEN_EVENT_SECRET_KEYS,
    DEVICE_SYNC_EXCLUDED_TOP_DIRS,
    VAULT_ERROR_CODES,
    buildVaultAad,
    canonicalJsonStringify,
    extractImmutableProfileIdentity,
    computeProfileIdentitySha256,
    redactUrlForAudit,
    normalizeAndValidateProxyOverride,
    sanitizeSafeIpReputation,
    buildSafeProxyOverrideMeta
} = contract;
