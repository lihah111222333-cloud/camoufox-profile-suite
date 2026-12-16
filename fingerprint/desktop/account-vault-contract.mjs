// SPDX-License-Identifier: AGPL-3.0-or-later
// Desktop-local mirror of Account Pool Server Store contract constants.
// Kept self-contained inside desktop/ so flat cloud releases (/opt/camoufox-cloud/desktop/)
// and desktop app hot-patches resolve without crossing outside desktop/.

import crypto from 'node:crypto';

export const VAULT_API_PREFIX = '/api/v1';
export const PROFILE_SPEC_SCHEMA_VERSION = 2;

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

export const VAULT_GRANT_PERMS = Object.freeze(['view', 'launch_cloud']);
export const VAULT_GRANT_EXECUTION_MODES = Object.freeze(['cloud_stream']);
export const DEFAULT_GRANT_MAX_SESSION_MINUTES = 240;
export const MIN_GRANT_MAX_SESSION_MINUTES = 5;
export const MAX_GRANT_MAX_SESSION_MINUTES = 1440;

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
    NOT_CONFIGURED: 'vault_not_configured',
    IDENTITY_DRIFT: 'vault_identity_drift',
    CAMOUFOX_VERSION_MISMATCH: 'vault_camoufox_version_mismatch',
    RESOURCE_LEASE_CONFLICT: 'vault_resource_lease_conflict',
    GOOD_STATE_DOWNGRADE: 'vault_good_state_downgrade',
    GRANT_NOT_FOUND: 'vault_grant_not_found',
    GRANT_FORBIDDEN: 'vault_grant_forbidden',
    GRANT_EXPIRED: 'vault_grant_expired',
    STREAM_NOT_FOUND: 'vault_stream_not_found',
    STREAM_BUSY: 'vault_stream_busy'
});

export function buildVaultAad({ table, entityId, recordId, kekVersion }) {
    return Buffer.from(
        `v1|${String(table || '')}|${String(entityId || '')}|${String(recordId || '')}|${Number(kekVersion)}`,
        'utf8'
    );
}

const VOLATILE_PROFILE_KEYS = new Set([
    'profileDir',
    'storageStatePath',
    'proxy',
    'updatedAt',
    'createdAt',
    'lastStartedAt',
    '_storageGeneration'
]);

const STABLE_SESSION_PREF_KEYS = Object.freeze([
    'privacy.purge_trackers.enabled',
    'privacy.bounceTrackingProtection.mode',
    'network.proxy.socks_remote_dns',
    'network.proxy.failover_direct',
    'network.trr.mode',
    'gfx.blacklist.webgpu'
]);

const TARGET_OS_ALIAS_MAP = Object.freeze({
    win: 'windows',
    win32: 'windows',
    windows: 'windows',
    mac: 'macos',
    macos: 'macos',
    darwin: 'macos',
    osx: 'macos',
    lin: 'linux',
    linux: 'linux',
    ubuntu: 'linux'
});

function isPlainRecord(value) {
    return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function stableSortValue(value) {
    if (Array.isArray(value)) {
        return value.map((item) => stableSortValue(item));
    }
    if (value && typeof value === 'object') {
        if (value instanceof Date) {
            return value.toISOString();
        }
        const out = {};
        for (const key of Object.keys(value).sort()) {
            const v = value[key];
            if (v !== undefined) {
                out[key] = stableSortValue(v);
            }
        }
        return out;
    }
    return value;
}

export function canonicalJsonStringify(value) {
    return JSON.stringify(stableSortValue(value));
}

function sanitizeStableValue(value, depth = 0) {
    if (depth > 16 || value === null || value === undefined) return null;
    if (Array.isArray(value)) {
        return value.map((item) => (item === undefined ? null : sanitizeStableValue(item, depth + 1)));
    }
    if (value instanceof Date) {
        return Number.isFinite(value.getTime()) ? value.toISOString() : null;
    }
    if (typeof value === 'object') {
        const out = {};
        for (const key of Object.keys(value).sort()) {
            if (VOLATILE_PROFILE_KEYS.has(key)) continue;
            const v = value[key];
            if (v === undefined) continue;
            out[key] = sanitizeStableValue(v, depth + 1);
        }
        return out;
    }
    if (typeof value === 'number' && !Number.isFinite(value)) return null;
    return value;
}

function normalizeNonEmptyString(raw) {
    if (raw === null || raw === undefined) return null;
    const s = String(raw).trim();
    return s ? s : null;
}

function normalizeTargetOsField(raw) {
    const s = normalizeNonEmptyString(raw);
    if (!s) return null;
    const lower = s.toLowerCase();
    return TARGET_OS_ALIAS_MAP[lower] || lower;
}

function normalizeFirefoxMajorField(raw) {
    if (raw === null || raw === undefined || raw === '') return null;
    if (typeof raw === 'number') {
        return Number.isFinite(raw) ? Math.trunc(raw) : null;
    }
    const s = String(raw).trim();
    if (!s) return null;
    const m = /^(\d+)/.exec(s);
    return m ? Number(m[1]) : s;
}

function normalizeLocaleField(raw) {
    if (raw === null || raw === undefined) return null;
    if (Array.isArray(raw)) {
        const items = raw.map((x) => normalizeNonEmptyString(x)).filter(Boolean);
        return items.length > 0 ? items : null;
    }
    return normalizeNonEmptyString(raw);
}

function normalizeWindowField(raw) {
    if (raw === null || raw === undefined) return null;
    if (Array.isArray(raw)) {
        const nums = raw.map((v) => Number(v));
        if (nums.length >= 2 && nums.every((n) => Number.isFinite(n))) {
            return [Math.trunc(nums[0]), Math.trunc(nums[1])];
        }
        return null;
    }
    if (isPlainRecord(raw)) {
        return sanitizeStableValue(raw);
    }
    return null;
}

function extractRenderingPolicy(imm, rawSpec) {
    if (isPlainRecord(imm?.renderingPolicy)) {
        return sanitizeStableValue(imm.renderingPolicy);
    }
    if (isPlainRecord(rawSpec.renderingPolicy)) {
        return sanitizeStableValue(rawSpec.renderingPolicy);
    }
    const rawCanvas = imm?.canvasNoise ?? imm?.canvas_noise ?? rawSpec.canvasNoise ?? rawSpec.canvas_noise;
    const rawBlockWebgpu = imm?.blockWebgpu ?? rawSpec.blockWebgpu;
    const rawWebgpuPref = rawSpec.firefox_user_prefs?.['gfx.blacklist.webgpu'];
    if (rawCanvas === undefined && rawBlockWebgpu === undefined && rawWebgpuPref === undefined) {
        return null;
    }
    const policy = {};
    if (rawCanvas !== undefined) policy.canvasNoise = Boolean(rawCanvas);
    if (rawBlockWebgpu !== undefined) {
        policy.blockWebgpu = Boolean(rawBlockWebgpu);
    } else if (rawWebgpuPref !== undefined) {
        policy.blockWebgpu = Number(rawWebgpuPref) >= 4 || rawWebgpuPref === true;
    }
    return sanitizeStableValue(policy);
}

function extractSessionPrefs(imm, rawSpec) {
    if (isPlainRecord(imm?.sessionPrefs)) {
        return sanitizeStableValue(imm.sessionPrefs);
    }
    if (isPlainRecord(rawSpec.sessionPrefs)) {
        return sanitizeStableValue(rawSpec.sessionPrefs);
    }
    if (isPlainRecord(rawSpec.firefox_user_prefs)) {
        const picked = {};
        for (const k of STABLE_SESSION_PREF_KEYS) {
            if (rawSpec.firefox_user_prefs[k] !== undefined) {
                picked[k] = rawSpec.firefox_user_prefs[k];
            }
        }
        if (Object.keys(picked).length > 0) {
            return sanitizeStableValue(picked);
        }
    }
    return null;
}

/**
 * Normalize either ProfileSpecV2 (`rawSpec.immutable`) or legacy V1 flat `profile.json`
 * into a stable canonical immutable identity object (stripping volatile/machine-local fields).
 * Returns null if `rawSpec` is null/undefined/empty.
 */
export function extractImmutableProfileIdentity(rawSpec) {
    if (!isPlainRecord(rawSpec) || Object.keys(rawSpec).length === 0) {
        return null;
    }
    const imm = isPlainRecord(rawSpec.immutable) ? rawSpec.immutable : null;

    const targetOs = normalizeTargetOsField(
        imm?.targetOs ?? imm?.os ?? rawSpec.targetOs ?? rawSpec.os
    );
    const presetId = normalizeNonEmptyString(
        imm?.presetId
        ?? rawSpec.presetId
        ?? rawSpec.devicePreset
        ?? (typeof rawSpec.preset === 'string' ? rawSpec.preset : null)
    );
    const camoufoxRelease = normalizeNonEmptyString(
        imm?.camoufoxRelease
        ?? imm?.camoufoxVersion
        ?? rawSpec.camoufoxRelease
        ?? rawSpec.camoufoxVersion
    );
    const firefoxMajor = normalizeFirefoxMajorField(
        imm?.firefoxMajor
        ?? imm?.ff_version
        ?? rawSpec.firefoxMajor
        ?? rawSpec.ff_version
        ?? rawSpec.firefoxVersion
    );
    const userAgent = normalizeNonEmptyString(
        imm?.userAgent
        ?? rawSpec.userAgent
        ?? rawSpec.user_agent
        ?? rawSpec.config?.['navigator.userAgent']
        ?? rawSpec.hardwareProfile?.userAgent
    );
    const hardwareProfile = isPlainRecord(imm?.hardwareProfile)
        ? sanitizeStableValue(imm.hardwareProfile)
        : (isPlainRecord(rawSpec.hardwareProfile) ? sanitizeStableValue(rawSpec.hardwareProfile) : null);
    const screen = isPlainRecord(imm?.screen)
        ? sanitizeStableValue(imm.screen)
        : (isPlainRecord(rawSpec.screen)
            ? sanitizeStableValue(rawSpec.screen)
            : (isPlainRecord(rawSpec.hardwareProfile?.screen)
                ? sanitizeStableValue(rawSpec.hardwareProfile.screen)
                : null));
    const windowSpec = normalizeWindowField(imm?.window ?? rawSpec.window);
    const seeds = isPlainRecord(imm?.seeds)
        ? sanitizeStableValue(imm.seeds)
        : (isPlainRecord(rawSpec.seeds) ? sanitizeStableValue(rawSpec.seeds) : null);
    const renderingPolicy = extractRenderingPolicy(imm, rawSpec);
    const locale = normalizeLocaleField(
        imm?.locale
        ?? rawSpec.resolvedLocale
        ?? rawSpec.locale
        ?? (Array.isArray(rawSpec.resolvedLanguages) && rawSpec.resolvedLanguages.length > 0
            ? rawSpec.resolvedLanguages[0]
            : null)
    );
    const timezoneId = normalizeNonEmptyString(
        imm?.timezoneId ?? rawSpec.resolvedTimezoneId ?? rawSpec.timezoneId
    );
    const rawCountry = normalizeNonEmptyString(
        imm?.country ?? rawSpec.country ?? rawSpec.resolvedGeolocation?.country
    );
    const country = rawCountry ? rawCountry.toUpperCase() : null;
    const geolocation = isPlainRecord(imm?.geolocation)
        ? sanitizeStableValue(imm.geolocation)
        : (isPlainRecord(rawSpec.resolvedGeolocation)
            ? sanitizeStableValue(rawSpec.resolvedGeolocation)
            : (isPlainRecord(rawSpec.geolocation) ? sanitizeStableValue(rawSpec.geolocation) : null));
    const sessionPrefs = extractSessionPrefs(imm, rawSpec);

    return {
        targetOs,
        presetId,
        camoufoxRelease,
        firefoxMajor,
        userAgent,
        hardwareProfile,
        screen,
        window: windowSpec,
        seeds,
        renderingPolicy,
        locale,
        timezoneId,
        country,
        geolocation,
        sessionPrefs
    };
}

/**
 * Compute lowercase 64-hex SHA-256 of canonicalJsonStringify(extractImmutableProfileIdentity(rawSpec)).
 * Returns null if `rawSpec` is null/undefined/empty.
 */
export function computeProfileIdentitySha256(rawSpec) {
    const identity = extractImmutableProfileIdentity(rawSpec);
    if (!identity) return null;
    return crypto
        .createHash('sha256')
        .update(Buffer.from(canonicalJsonStringify(identity), 'utf8'))
        .digest('hex');
}
