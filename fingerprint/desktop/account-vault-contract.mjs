// SPDX-License-Identifier: AGPL-3.0-or-later
// Shared contract constants for Account Pool Server Store (Vault, Gateway API, Desktop Client, Ops & Tests).
// Mirrored byte-for-byte in fingerprint/desktop/account-vault-contract.mjs so flat cloud releases
// (/opt/camoufox-cloud/desktop/) and desktop app hot-patches resolve without crossing outside desktop/.

import crypto from 'node:crypto';
import net from 'node:net';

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
export const VAULT_WORKSPACE_REVEAL_FIELDS = Object.freeze([
    'password',
    'totp_secret',
    'totp_code',
    'otpauth_uri',
    'refresh_token',
    'recovery_phone'
]);

export const VAULT_SNAPSHOT_KINDS = Object.freeze([
    'storage_state',
    'good_storage_state',
    'native_bundle'
]);

export const VAULT_STORAGE_MODES = Object.freeze(['snapshot', 'persistent_bundle']);

export const VAULT_GRANT_PERMS = Object.freeze(['view', 'launch_cloud', 'reveal_credentials']);
export const VAULT_GRANT_EXECUTION_MODES = Object.freeze(['cloud_stream']);
export const VAULT_PROXY_OVERRIDE_TYPES = Object.freeze(['socks5', 'http', 'https', 'wireguard']);
export const VAULT_SUPPORTED_CLOUD_PROXY_TYPES = Object.freeze(['socks5', 'http', 'https']);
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
    'dek',
    'proxyPassword',
    'proxy_password',
    'wireguardConfig',
    'wireguard_config',
    'privateKey',
    'private_key'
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
    STREAM_BUSY: 'vault_stream_busy',
    PROXY_INVALID: 'vault_proxy_invalid',
    PROXY_UNREACHABLE: 'vault_proxy_unreachable',
    PROXY_GEO_MISMATCH: 'vault_proxy_geo_mismatch',
    SESSION_RUNNING: 'vault_session_running',
    NO_ROTATE_URL: 'vault_no_rotate_url',
    PROXY_ROTATE_FAILED: 'vault_proxy_rotate_failed',
    SSRF_BLOCKED: 'vault_ssrf_blocked',
    WIREGUARD_UNSUPPORTED: 'vault_wireguard_unsupported'
});

export function buildVaultAad({ table, entityId, recordId, kekVersion }) {
    return Buffer.from(
        `v1|${String(table || '')}|${String(entityId || '')}|${String(recordId || '')}|${Number(kekVersion)}`,
        'utf8'
    );
}

const LOCAL_PATH_PROFILE_KEYS = new Set([
    'profileDir',
    'storageStatePath',
    'userDataDir',
    'nativeDir',
    'trafficDir'
]);

const VOLATILE_PROFILE_KEYS = new Set([
    ...LOCAL_PATH_PROFILE_KEYS,
    'proxy',
    'updatedAt',
    'createdAt',
    'lastStartedAt',
    '_storageGeneration'
]);

const FORBIDDEN_PROFILE_SECRET_KEYS = new Set(
    [
        'password',
        'passwd',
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
        'machineToken',
        'knockToken',
        'kek',
        'dek',
        ...FORBIDDEN_EVENT_SECRET_KEYS
    ].map((k) => String(k).toLowerCase())
);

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
            return Number.isFinite(value.getTime()) ? value.toISOString() : null;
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

function sanitizeStableValue(value, depth = 0, seen = new WeakSet()) {
    if (depth > 20 || value === null || value === undefined) return null;
    if (value instanceof Date) {
        return Number.isFinite(value.getTime()) ? value.toISOString() : null;
    }
    if (typeof value === 'object') {
        if (seen.has(value)) return null;
        seen.add(value);
        if (Array.isArray(value)) {
            return value.map((item) => (item === undefined ? null : sanitizeStableValue(item, depth + 1, seen)));
        }
        const out = {};
        for (const key of Object.keys(value).sort()) {
            if (VOLATILE_PROFILE_KEYS.has(key)) continue;
            if (FORBIDDEN_PROFILE_SECRET_KEYS.has(String(key).toLowerCase())) continue;
            const v = value[key];
            if (v === undefined) continue;
            out[key] = sanitizeStableValue(v, depth + 1, seen);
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

const VALID_PROXY_OVERRIDE_TYPE_SET = new Set(VAULT_PROXY_OVERRIDE_TYPES);

function makeProxyInvalidError(message) {
    return Object.assign(new Error(message), {
        status: 400,
        statusCode: 400,
        code: VAULT_ERROR_CODES.PROXY_INVALID
    });
}

function assertCleanSingleLine(value, label) {
    if (typeof value !== 'string') return;
    if (value.includes('\0') || value.includes('\r') || value.includes('\n')) {
        throw makeProxyInvalidError(`${label} contains invalid control characters`);
    }
}

function parseIpv4Parts(ip) {
    const parts = String(ip || '').split('.');
    if (parts.length !== 4) return null;
    const nums = [];
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) return null;
        const n = Number(part);
        if (!Number.isInteger(n) || n < 0 || n > 255) return null;
        nums.push(n);
    }
    return nums;
}

function isPrivateOrReservedIpv4(ip) {
    const parts = parseIpv4Parts(ip);
    if (!parts) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8 RFC1918
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
    if (a >= 224) return true; // multicast & reserved
    return false;
}

function ipv6ToBigIntContract(rawIp) {
    const ip = String(rawIp || '').trim().toLowerCase();
    if (!net.isIPv6(ip)) return null;
    const zoneIdx = ip.indexOf('%');
    const clean = zoneIdx >= 0 ? ip.slice(0, zoneIdx) : ip;
    const halves = clean.split('::');
    if (halves.length > 2) return null;

    const parseGroupList = (str) => {
        if (!str) return [];
        const parts = str.split(':');
        const out = [];
        for (let i = 0; i < parts.length; i += 1) {
            const p = parts[i];
            if (p.includes('.') && i === parts.length - 1) {
                const v4 = parseIpv4Parts(p);
                if (!v4) return null;
                const v4Int = (((v4[0] << 24) | (v4[1] << 16) | (v4[2] << 8) | v4[3]) >>> 0);
                out.push((v4Int >>> 16) & 0xffff, v4Int & 0xffff);
            } else {
                if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
                out.push(parseInt(p, 16));
            }
        }
        return out;
    };

    const left = parseGroupList(halves[0]);
    const right = halves.length === 2 ? parseGroupList(halves[1]) : [];
    if (left === null || right === null) return null;

    let groups;
    if (halves.length === 2) {
        const missing = 8 - (left.length + right.length);
        if (missing < 0) return null;
        groups = [...left, ...new Array(missing).fill(0), ...right];
    } else {
        if (left.length !== 8) return null;
        groups = left;
    }

    let result = 0n;
    for (const g of groups) {
        result = (result << 16n) | BigInt(g);
    }
    return result;
}

function isPrivateOrReservedIpv6(rawIp) {
    const val = ipv6ToBigIntContract(rawIp);
    if (val === null) return true;
    if (val === 0n || val === 1n) return true; // :: and ::1
    // IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96), or NAT64 (64:ff9b::/96)
    const upper96 = val >> 32n;
    if (upper96 === 0xffffn || upper96 === 0n || upper96 === 0x0064ff9b0000000000000000n) {
        const low32 = Number(val & 0xffffffffn);
        const mappedV4 = `${(low32 >>> 24) & 0xff}.${(low32 >>> 16) & 0xff}.${(low32 >>> 8) & 0xff}.${low32 & 0xff}`;
        return isPrivateOrReservedIpv4(mappedV4);
    }
    if ((val >> 121n) === 0x7en) return true; // fc00::/7 unique local
    if ((val >> 118n) === 0x3fan) return true; // fe80::/10 link-local
    if ((val >> 120n) === 0xffn) return true; // ff00::/8 multicast
    return false;
}

function validateAndNormalizeProxyHost(rawHost, fieldLabel, { allowPrivateHosts = false } = {}) {
    if (rawHost === null || rawHost === undefined) {
        throw makeProxyInvalidError(`${fieldLabel} is required`);
    }
    const rawStr = String(rawHost).trim();
    assertCleanSingleLine(rawStr, fieldLabel);
    if (!rawStr || rawStr.length > 255) {
        throw makeProxyInvalidError(`${fieldLabel} is required (max 255 chars)`);
    }
    if (/[\s/?#@\\]/.test(rawStr) || rawStr.includes('://')) {
        throw makeProxyInvalidError(`${fieldLabel} contains invalid host characters`);
    }

    let unbracketed = rawStr;
    if (unbracketed.startsWith('[') && unbracketed.endsWith(']')) {
        unbracketed = unbracketed.slice(1, -1);
    }

    if (net.isIPv6(unbracketed)) {
        const cleanV6 = unbracketed.toLowerCase();
        if (!allowPrivateHosts && isPrivateOrReservedIpv6(cleanV6)) {
            throw makeProxyInvalidError(`${fieldLabel} targets a private, loopback, or link-local IPv6 address`);
        }
        return cleanV6;
    }

    if (rawStr.includes(':')) {
        throw makeProxyInvalidError(`${fieldLabel} must be a hostname or IP without port`);
    }

    let parsedUrl;
    try {
        parsedUrl = new URL(`http://${rawStr}`);
    } catch {
        throw makeProxyInvalidError(`${fieldLabel} is not a valid hostname or IP`);
    }
    const canon = String(parsedUrl.hostname || '').toLowerCase().replace(/\.+$/, '');
    if (!canon || canon.length > 255) {
        throw makeProxyInvalidError(`${fieldLabel} is not a valid hostname or IP`);
    }

    if (net.isIPv4(canon)) {
        if (!allowPrivateHosts && isPrivateOrReservedIpv4(canon)) {
            throw makeProxyInvalidError(`${fieldLabel} targets a private, loopback, or link-local IPv4 address`);
        }
        return canon;
    }

    if (!/^[a-z0-9.-]+$/.test(canon) || canon.includes('..')) {
        throw makeProxyInvalidError(`${fieldLabel} contains invalid domain characters`);
    }
    const labels = canon.split('.');
    for (const label of labels) {
        if (!label || label.length > 63 || label.startsWith('-') || label.endsWith('-')) {
            throw makeProxyInvalidError(`${fieldLabel} has an invalid domain label`);
        }
    }

    if (!allowPrivateHosts) {
        if (
            canon === 'localhost'
            || canon.endsWith('.localhost')
            || canon === 'localhost.localdomain'
            || canon.endsWith('.localhost.localdomain')
            || canon === 'ip6-localhost'
            || canon === 'ip6-loopback'
            || canon === 'metadata'
            || canon === 'metadata.google.internal'
            || canon.endsWith('.local')
            || canon.endsWith('.internal')
        ) {
            throw makeProxyInvalidError(`${fieldLabel} targets a private or internal hostname`);
        }
    }

    return canon;
}

function validateProxyPort(rawPort, fieldLabel = 'port') {
    if (rawPort === null || rawPort === undefined || rawPort === '' || typeof rawPort === 'boolean') {
        throw makeProxyInvalidError(`${fieldLabel} must be an integer between 1 and 65535`);
    }
    const str = String(rawPort).trim();
    if (!/^\d+$/.test(str)) {
        throw makeProxyInvalidError(`${fieldLabel} must be an integer between 1 and 65535`);
    }
    const port = Number(str);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw makeProxyInvalidError(`${fieldLabel} must be an integer between 1 and 65535`);
    }
    return port;
}

function validateOptionalProxyUrl(rawUrl, fieldLabel, { allowPrivateHosts = false } = {}) {
    if (rawUrl === null || rawUrl === undefined) return null;
    const trimmed = String(rawUrl).trim();
    if (!trimmed) return null;
    assertCleanSingleLine(trimmed, fieldLabel);
    if (trimmed.length > 2048) {
        throw makeProxyInvalidError(`${fieldLabel} exceeds max length (2048)`);
    }
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw makeProxyInvalidError(`${fieldLabel} must be a valid http:// or https:// URL`);
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw makeProxyInvalidError(`${fieldLabel} only allows http:// or https:// protocol`);
    }
    validateAndNormalizeProxyHost(parsed.hostname, fieldLabel, { allowPrivateHosts });
    return trimmed;
}

function parseAndValidateWireguardConfig(rawConfig, { allowPrivateHosts = false } = {}) {
    if (typeof rawConfig !== 'string') {
        throw makeProxyInvalidError('wireguardConfig must be a string');
    }
    if (rawConfig.includes('\0')) {
        throw makeProxyInvalidError('wireguardConfig contains invalid null byte');
    }
    const trimmed = rawConfig.trim();
    if (!trimmed) {
        throw makeProxyInvalidError('wireguardConfig is required');
    }
    if (trimmed.length > 16384) {
        throw makeProxyInvalidError('wireguardConfig exceeds max length (16384)');
    }

    let currentSection = '';
    let hasInterface = false;
    let hasPrivateKey = false;
    let hasPeer = false;
    let hasPublicKey = false;
    let endpointRaw = '';

    const lines = trimmed.split(/\r?\n/);
    for (const rawLine of lines) {
        const line = rawLine.replace(/[#;].*$/, '').trim();
        if (!line) continue;
        const secMatch = /^\[([A-Za-z0-9_-]+)\]$/.exec(line);
        if (secMatch) {
            currentSection = secMatch[1].toLowerCase();
            if (currentSection === 'interface') hasInterface = true;
            if (currentSection === 'peer') hasPeer = true;
            continue;
        }
        const eqIdx = line.indexOf('=');
        if (eqIdx <= 0) continue;
        const key = line.slice(0, eqIdx).trim().toLowerCase();
        const val = line.slice(eqIdx + 1).trim();
        if (!val) continue;
        if (currentSection === 'interface' && key === 'privatekey') {
            hasPrivateKey = true;
        } else if (currentSection === 'peer' && key === 'publickey') {
            hasPublicKey = true;
        } else if (currentSection === 'peer' && key === 'endpoint' && !endpointRaw) {
            endpointRaw = val;
        }
    }

    if (!hasInterface || !hasPrivateKey || !hasPeer || !hasPublicKey || !endpointRaw) {
        throw makeProxyInvalidError(
            'wireguardConfig must contain [Interface] (PrivateKey) and [Peer] (PublicKey, Endpoint)'
        );
    }

    let endpointHostRaw = '';
    let endpointPortRaw = '';
    if (endpointRaw.startsWith('[')) {
        const m = /^\[([^\]]+)\]:(\d+)$/.exec(endpointRaw);
        if (!m) {
            throw makeProxyInvalidError('WireGuard Endpoint must be in [ipv6]:port format');
        }
        endpointHostRaw = m[1];
        endpointPortRaw = m[2];
    } else {
        const colonIdx = endpointRaw.lastIndexOf(':');
        if (colonIdx <= 0 || colonIdx === endpointRaw.length - 1) {
            throw makeProxyInvalidError('WireGuard Endpoint must be in host:port format');
        }
        endpointHostRaw = endpointRaw.slice(0, colonIdx).trim();
        endpointPortRaw = endpointRaw.slice(colonIdx + 1).trim();
    }

    const host = validateAndNormalizeProxyHost(endpointHostRaw, 'WireGuard Endpoint host', { allowPrivateHosts });
    const port = validateProxyPort(endpointPortRaw, 'WireGuard Endpoint port');

    return {
        wireguardConfig: trimmed,
        host,
        port
    };
}

export function redactUrlForAudit(rawUrl) {
    if (rawUrl === null || rawUrl === undefined) return null;
    const trimmed = String(rawUrl).trim();
    if (!trimmed) return null;
    try {
        const parsed = new URL(trimmed);
        const pathname = parsed.pathname || '';
        if (parsed.origin && parsed.origin !== 'null') {
            return `${parsed.origin}${pathname}`;
        }
        if (parsed.protocol && parsed.host) {
            return `${parsed.protocol}//${parsed.host}${pathname}`;
        }
        return '[INVALID_URL]';
    } catch {
        return '[INVALID_URL]';
    }
}

export function normalizeAndValidateProxyOverride(rawInput, { allowPrivateHosts = false, allowWireguard = false } = {}) {
    if (!isPlainRecord(rawInput)) {
        throw makeProxyInvalidError('Proxy override configuration must be an object');
    }
    const rawType = rawInput.type === null || rawInput.type === undefined ? '' : String(rawInput.type).trim().toLowerCase();
    assertCleanSingleLine(rawType, 'type');
    if (!VALID_PROXY_OVERRIDE_TYPE_SET.has(rawType)) {
        throw makeProxyInvalidError(`Unsupported proxy type: ${rawType || '(empty)'}`);
    }

    if (rawType === 'wireguard' && !allowWireguard) {
        throw Object.assign(
            new Error('当前云端节点暂不支持 WireGuard 代理（缺少 Linux WireGuard 桥接与 CAP_NET_ADMIN），请将 WireGuard 转为 SOCKS5/HTTP/HTTPS 入口后再填写'),
            {
                status: 422,
                statusCode: 422,
                code: VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED
            }
        );
    }

    const ipRotationUrl = validateOptionalProxyUrl(rawInput.ipRotationUrl, 'ipRotationUrl', { allowPrivateHosts });
    const ipCheckUrl = validateOptionalProxyUrl(rawInput.ipCheckUrl, 'ipCheckUrl', { allowPrivateHosts });

    let label = null;
    if (rawInput.label !== null && rawInput.label !== undefined) {
        const labelStr = String(rawInput.label).trim();
        assertCleanSingleLine(labelStr, 'label');
        label = labelStr ? labelStr.slice(0, 100) : null;
    }

    if (rawType === 'wireguard') {
        const keepExistingWireguardConfig = Boolean(rawInput.keepExistingWireguardConfig);
        const rawWg = rawInput.wireguardConfig === null || rawInput.wireguardConfig === undefined
            ? ''
            : String(rawInput.wireguardConfig);
        if (!rawWg.trim()) {
            if (keepExistingWireguardConfig) {
                return {
                    type: 'wireguard',
                    host: null,
                    port: null,
                    username: null,
                    password: null,
                    keepExistingPassword: false,
                    wireguardConfig: null,
                    keepExistingWireguardConfig: true,
                    ipRotationUrl,
                    ipCheckUrl,
                    label
                };
            }
            throw makeProxyInvalidError('wireguardConfig is required');
        }
        const parsedWg = parseAndValidateWireguardConfig(rawWg, { allowPrivateHosts });
        return {
            type: 'wireguard',
            host: parsedWg.host,
            port: parsedWg.port,
            username: null,
            password: null,
            keepExistingPassword: false,
            wireguardConfig: parsedWg.wireguardConfig,
            keepExistingWireguardConfig,
            ipRotationUrl,
            ipCheckUrl,
            label
        };
    }

    const host = validateAndNormalizeProxyHost(rawInput.host, 'host', { allowPrivateHosts });
    const port = validateProxyPort(rawInput.port, 'port');

    let username = null;
    if (rawInput.username !== null && rawInput.username !== undefined) {
        const u = String(rawInput.username).trim();
        assertCleanSingleLine(u, 'username');
        if (u.length > 256) {
            throw makeProxyInvalidError('username exceeds max length (256)');
        }
        username = u || null;
    }

    let password = null;
    if (rawInput.password !== null && rawInput.password !== undefined) {
        const p = String(rawInput.password);
        assertCleanSingleLine(p, 'password');
        if (p.length > 512) {
            throw makeProxyInvalidError('password exceeds max length (512)');
        }
        password = p !== '' ? p : null;
    }

    const keepExistingPassword = Boolean(rawInput.keepExistingPassword);

    return {
        type: rawType,
        host,
        port,
        username,
        password,
        keepExistingPassword,
        wireguardConfig: null,
        keepExistingWireguardConfig: false,
        ipRotationUrl,
        ipCheckUrl,
        label
    };
}

function sanitizeSafeProbeError(rawErr) {
    if (!rawErr) return null;
    return String(rawErr)
        .replace(/((?:socks5h?|https?):\/\/[^:@\s/]+:)([^@\s/]+)(@)/gi, '$1[REDACTED]$3')
        .replace(/(https?:\/\/[^\s"'`?]+)\?[^\s"'`#]+/gi, '$1?[REDACTED]')
        .slice(0, 300);
}

function normalizeSafeRotationStatus(rawStatus) {
    if (!isPlainRecord(rawStatus)) return null;
    const rawHttpStatus = rawStatus.status ?? rawStatus.httpStatus;
    const statusNum = rawHttpStatus !== null && rawHttpStatus !== undefined && rawHttpStatus !== ''
        ? Number(rawHttpStatus)
        : null;
    const rotatedAtRaw = rawStatus.rotatedAt ? String(rawStatus.rotatedAt).trim() : null;
    return {
        ok: Boolean(rawStatus.ok),
        status: Number.isFinite(statusNum) ? Math.trunc(statusNum) : null,
        rotatedAt: rotatedAtRaw || null,
        error: sanitizeSafeProbeError(rawStatus.error)
    };
}

export function sanitizeSafeIpReputation(rawRep) {
    if (!isPlainRecord(rawRep)) return null;
    const toFiniteOrNull = (v) => {
        if (v === null || v === undefined || v === '') return null;
        const n = Number(v);
        return Number.isFinite(n) ? n : null;
    };
    const toSafeStr = (v, max = 300) => (typeof v === 'string' && v.trim() ? sanitizeSafeProbeError(v.trim().slice(0, max)) : null);
    const providers = {};
    if (isPlainRecord(rawRep.providers)) {
        for (const [k, pv] of Object.entries(rawRep.providers)) {
            if (!/^[a-z0-9_-]{1,32}$/i.test(k) || !isPlainRecord(pv)) continue;
            providers[k] = {
                status: toSafeStr(pv.status, 32) || 'error',
                score: toFiniteOrNull(pv.score),
                riskScore: toFiniteOrNull(pv.riskScore),
                summaryZh: toSafeStr(pv.summaryZh, 240),
                summaryEn: toSafeStr(pv.summaryEn, 240),
                url: typeof pv.url === 'string' && /^https?:\/\//i.test(pv.url.trim()) ? pv.url.trim().slice(0, 400) : null
            };
        }
    }
    const flags = isPlainRecord(rawRep.flags)
        ? {
            isResidential: typeof rawRep.flags.isResidential === 'boolean' ? rawRep.flags.isResidential : null,
            isDatacenter: typeof rawRep.flags.isDatacenter === 'boolean' ? rawRep.flags.isDatacenter : null,
            isNative: typeof rawRep.flags.isNative === 'boolean' ? rawRep.flags.isNative : null,
            isBroadcast: typeof rawRep.flags.isBroadcast === 'boolean' ? rawRep.flags.isBroadcast : null,
            isProxyOrVpn: typeof rawRep.flags.isProxyOrVpn === 'boolean' ? rawRep.flags.isProxyOrVpn : null,
            isTor: typeof rawRep.flags.isTor === 'boolean' ? rawRep.flags.isTor : null,
            isBlacklisted: typeof rawRep.flags.isBlacklisted === 'boolean' ? rawRep.flags.isBlacklisted : null
        }
        : null;
    return {
        schemaVersion: toFiniteOrNull(rawRep.schemaVersion) ?? 2,
        ip: toSafeStr(rawRep.ip, 64),
        country: rawRep.country ? String(rawRep.country).trim().toUpperCase().slice(0, 8) : null,
        timezone: toSafeStr(rawRep.timezone, 64),
        overallScore: toFiniteOrNull(rawRep.overallScore),
        riskScore: toFiniteOrNull(rawRep.riskScore),
        grade: toSafeStr(rawRep.grade, 8),
        recommendation: ['adopt', 'caution', 'reject'].includes(rawRep.recommendation) ? rawRep.recommendation : 'caution',
        verdictLabelZh: toSafeStr(rawRep.verdictLabelZh, 64),
        verdictLabelEn: toSafeStr(rawRep.verdictLabelEn, 64),
        verdictReasonZh: toSafeStr(rawRep.verdictReasonZh, 320),
        verdictReasonEn: toSafeStr(rawRep.verdictReasonEn, 320),
        shortReasonZh: toSafeStr(rawRep.shortReasonZh, 120),
        shortReasonEn: toSafeStr(rawRep.shortReasonEn, 120),
        reasonsZh: Array.isArray(rawRep.reasonsZh) ? rawRep.reasonsZh.slice(0, 8).map((x) => toSafeStr(x, 120)).filter(Boolean) : [],
        reasonsEn: Array.isArray(rawRep.reasonsEn) ? rawRep.reasonsEn.slice(0, 8).map((x) => toSafeStr(x, 120)).filter(Boolean) : [],
        sourcesAvailable: toFiniteOrNull(rawRep.sourcesAvailable) ?? 0,
        checkedAt: toSafeStr(rawRep.checkedAt, 64) || new Date().toISOString(),
        ...(flags ? { flags } : {}),
        providers
    };
}

export function buildSafeProxyOverrideMeta(
    normalizedProxy,
    probeResult = null,
    { lastRotatedAt = null, lastRotationStatus = null } = {}
) {
    const proxy = isPlainRecord(normalizedProxy) ? normalizedProxy : {};
    const username = proxy.username ? String(proxy.username) : null;
    const hasPassword = Boolean(proxy.password);
    const hasWireguardConfig = Boolean(proxy.wireguardConfig);
    const hasAuth = Boolean(username || hasPassword);

    let lastProbe = null;
    if (isPlainRecord(probeResult)) {
        const lat = Number(probeResult.latencyMs);
        const safeRep = sanitizeSafeIpReputation(probeResult.reputation);
        lastProbe = {
            ok: Boolean(probeResult.ok),
            ip: probeResult.ip ? String(probeResult.ip).trim() : null,
            country: probeResult.country ? String(probeResult.country).trim().toUpperCase() : null,
            city: probeResult.city ? String(probeResult.city).trim() : null,
            region: probeResult.region ? String(probeResult.region).trim() : null,
            timezone: probeResult.timezone ? String(probeResult.timezone).trim() : null,
            org: probeResult.org ? String(probeResult.org).trim() : null,
            latencyMs: Number.isFinite(lat) ? lat : null,
            checkedAt: probeResult.checkedAt ? String(probeResult.checkedAt) : new Date().toISOString(),
            error: sanitizeSafeProbeError(probeResult.error),
            ...(safeRep ? { reputation: safeRep } : {})
        };
    }

    const safeRotationStatus = normalizeSafeRotationStatus(lastRotationStatus);
    const explicitRotatedAt = lastRotatedAt !== null && lastRotatedAt !== undefined && String(lastRotatedAt).trim()
        ? String(lastRotatedAt).trim()
        : null;
    const safeLastRotatedAt = explicitRotatedAt
        || (safeRotationStatus?.ok && safeRotationStatus.rotatedAt ? safeRotationStatus.rotatedAt : null);

    return {
        enabled: true,
        type: proxy.type ? String(proxy.type) : null,
        host: proxy.host ? String(proxy.host) : null,
        port: Number.isInteger(Number(proxy.port)) ? Number(proxy.port) : null,
        hasAuth,
        usernamePreview: username ? username.slice(0, 64) : null,
        hasPassword,
        hasWireguardConfig,
        ipRotationUrl: proxy.ipRotationUrl ? String(proxy.ipRotationUrl) : null,
        ipCheckUrl: proxy.ipCheckUrl ? String(proxy.ipCheckUrl) : null,
        label: proxy.label ? String(proxy.label).slice(0, 100) : null,
        lastProbe,
        lastRotatedAt: safeLastRotatedAt,
        lastRotationStatus: safeRotationStatus
    };
}
