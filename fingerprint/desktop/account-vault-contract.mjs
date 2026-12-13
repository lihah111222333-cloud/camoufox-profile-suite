// SPDX-License-Identifier: AGPL-3.0-or-later
// Desktop-local mirror of Account Pool Server Store contract constants.
// Kept self-contained inside desktop/ so flat cloud releases (/opt/camoufox-cloud/desktop/)
// and desktop app hot-patches resolve without crossing outside desktop/.

export const VAULT_API_PREFIX = '/api/v1';

export const VAULT_SCOPES = Object.freeze({
    ACCOUNTS_READ: 'accounts:read',
    ACCOUNTS_WRITE: 'accounts:write',
    CREDENTIALS_WRITE: 'credentials:write',
    CREDENTIALS_REVEAL: 'credentials:reveal',
    DEVICES_PULL: 'devices:pull',
    DEVICES_PUSH: 'devices:push',
    LEASES_ACQUIRE: 'leases:acquire',
    LEASES_FORCE_RELEASE: 'leases:force_release',
    TOKENS_MANAGE: 'tokens:manage'
});

export const ALL_VAULT_SCOPES = Object.freeze(Object.values(VAULT_SCOPES));

export const VAULT_SCOPE_PRESETS = Object.freeze({
    admin_workstation: Object.freeze([
        VAULT_SCOPES.ACCOUNTS_READ,
        VAULT_SCOPES.ACCOUNTS_WRITE,
        VAULT_SCOPES.CREDENTIALS_WRITE,
        VAULT_SCOPES.CREDENTIALS_REVEAL,
        VAULT_SCOPES.DEVICES_PULL,
        VAULT_SCOPES.DEVICES_PUSH,
        VAULT_SCOPES.LEASES_ACQUIRE,
        VAULT_SCOPES.LEASES_FORCE_RELEASE
    ]),
    signup_bot: Object.freeze([
        VAULT_SCOPES.ACCOUNTS_WRITE,
        VAULT_SCOPES.CREDENTIALS_WRITE,
        VAULT_SCOPES.DEVICES_PUSH
    ]),
    keepalive_worker: Object.freeze([
        VAULT_SCOPES.ACCOUNTS_READ,
        VAULT_SCOPES.ACCOUNTS_WRITE,
        VAULT_SCOPES.DEVICES_PULL,
        VAULT_SCOPES.DEVICES_PUSH,
        VAULT_SCOPES.LEASES_ACQUIRE
    ])
});

export const VAULT_CRED_TYPES = Object.freeze(['password', 'totp_secret', 'otpauth_uri']);
export const VAULT_REVEAL_FIELDS = Object.freeze([
    'password',
    'totp_secret',
    'totp_code',
    'otpauth_uri',
    'refresh_token',
    'access_token',
    'id_token',
    'recovery_phone'
]);

export const VAULT_SNAPSHOT_KINDS = Object.freeze([
    'storage_state',
    'good_storage_state',
    'native_bundle'
]);

export const VAULT_STORAGE_MODES = Object.freeze(['snapshot', 'persistent_bundle']);

export const DEFAULT_LEASE_TTL_SEC = 180;
export const MIN_LEASE_TTL_SEC = 1;
export const MAX_LEASE_TTL_SEC = 3600;
export const DEFAULT_LEASE_HEARTBEAT_MS = 30_000;
export const GOOD_STATE_MIN_LOGIN_COOKIES = 3;

export const MACHINE_TOKEN_PREFIX = 'cfx_m_';

export const FORBIDDEN_EVENT_SECRET_KEYS = Object.freeze([
    'password',
    'totpSecret',
    'totp_secret',
    'otpauthUri',
    'otpauth_uri',
    'refresh_token',
    'refreshToken',
    'access_token',
    'accessToken',
    'id_token',
    'idToken',
    'token',
    'cookies',
    'storageState',
    'storage_state',
    'secret',
    'apiKey',
    'api_key',
    'leaseToken',
    'lease_token',
    'kek',
    'dek'
]);

export const DEVICE_SYNC_EXCLUDED_TOP_DIRS = Object.freeze([
    'traffic',
    'cache2',
    'startupCache',
    'shader-cache',
    'jumpListCache',
    'thumbnails',
    'minidumps',
    'crashes',
    'Crash Reports',
    'safebrowsing'
]);

export const VAULT_ERROR_CODES = Object.freeze({
    UNAUTHORIZED: 'vault_unauthorized',
    FORBIDDEN_SCOPE: 'vault_forbidden_scope',
    FORBIDDEN_EDITION: 'vault_forbidden_edition',
    TOKEN_REVOKED: 'vault_token_revoked',
    NOT_FOUND: 'vault_not_found',
    LEASE_CONFLICT: 'vault_lease_conflict',
    LEASE_REVOKED: 'vault_lease_revoked',
    LEASE_REQUIRED: 'vault_lease_required',
    VERSION_CONFLICT: 'vault_version_conflict',
    OFFLINE_BLOCKED: 'vault_offline_blocked',
    INVALID_INPUT: 'vault_invalid_input',
    SECRET_REJECTED: 'vault_secret_rejected',
    NOT_CONFIGURED: 'vault_not_configured'
});

export function buildVaultAad({ table, entityId, recordId, kekVersion }) {
    return Buffer.from(
        `v1|${String(table || '')}|${String(entityId || '')}|${String(recordId || '')}|${Number(kekVersion)}`,
        'utf8'
    );
}
