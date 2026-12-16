// SPDX-License-Identifier: AGPL-3.0-or-later
// ProfileSpecV2 builder, canonical immutable identity hashing, drift guard,
// and fail-closed pre-launch parity/version validator shared across Mac & tp5.

import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

// Prefer authoritative cloud-server contract; fall back to self-contained desktop mirror
// when deployed in flat cloud/app layouts where ops/cloud-server/ is absent.
let vaultContract = null;
try {
    vaultContract = await import('../../ops/cloud-server/account-vault-contract.mjs');
} catch {
    try {
        vaultContract = await import('../../fingerprint/desktop/account-vault-contract.mjs');
    } catch {
        vaultContract = {};
    }
}

export const PROFILE_SPEC_V2_VERSION = Number(vaultContract?.PROFILE_SPEC_SCHEMA_VERSION) || 2;

export const VAULT_ERROR_CODES = Object.freeze({
    INVALID_INPUT: 'vault_invalid_input',
    IDENTITY_DRIFT: 'vault_identity_drift',
    CAMOUFOX_VERSION_MISMATCH: 'vault_camoufox_version_mismatch',
    CROSS_HOST_PARITY_FAILED: 'vault_cross_host_parity_failed',
    ...(vaultContract?.VAULT_ERROR_CODES || {}),
});

export const REQUIRED_SESSION_KEEP_PREFS = Object.freeze({
    'privacy.purge_trackers.enabled': false,
    'privacy.bounceTrackingProtection.mode': 0,
});

export const REQUIRED_PROXY_HARDENING_PREFS = Object.freeze({
    'network.proxy.socks_remote_dns': true,
    'network.proxy.failover_direct': false,
    'network.trr.mode': 5,
});

const LOCAL_PATH_KEYS = new Set([
    'profileDir',
    'storageStatePath',
    'userDataDir',
    'nativeDir',
    'trafficDir',
]);

const FORBIDDEN_SECRET_KEYS = new Set(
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
        ...(Array.isArray(vaultContract?.FORBIDDEN_EVENT_SECRET_KEYS)
            ? vaultContract.FORBIDDEN_EVENT_SECRET_KEYS
            : []),
    ].map((k) => String(k).toLowerCase())
);

const HEX64_RE = /^[0-9a-f]{64}$/i;

function isPlainObject(value) {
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
    if (typeof vaultContract?.canonicalJsonStringify === 'function') {
        return vaultContract.canonicalJsonStringify(value);
    }
    return JSON.stringify(stableSortValue(value));
}

function sha256Hex(input) {
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ''), 'utf8');
    return crypto.createHash('sha256').update(buf).digest('hex');
}

function sanitizeNoSecretsOrLocalPaths(value, depth = 0, seen = new WeakSet()) {
    if (depth > 20 || value === null || value === undefined) return value;
    if (typeof value !== 'object') return value;
    if (value instanceof Date) {
        return Number.isFinite(value.getTime()) ? value.toISOString() : null;
    }
    if (seen.has(value)) return null;
    seen.add(value);
    if (Array.isArray(value)) {
        return value.map((item) => sanitizeNoSecretsOrLocalPaths(item, depth + 1, seen));
    }
    const out = {};
    for (const [key, val] of Object.entries(value)) {
        if (val === undefined) continue;
        if (LOCAL_PATH_KEYS.has(key)) continue;
        if (FORBIDDEN_SECRET_KEYS.has(String(key).toLowerCase())) continue;
        out[key] = sanitizeNoSecretsOrLocalPaths(val, depth + 1, seen);
    }
    return out;
}

function normalizeTargetOs(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (!s) return null;
    if (s === 'win' || s === 'win32' || s === 'windows') return 'windows';
    if (s === 'mac' || s === 'macos' || s === 'darwin' || s === 'osx') return 'macos';
    if (s === 'lin' || s === 'linux' || s === 'ubuntu') return 'linux';
    return s;
}

function fallbackExtractImmutableIdentity(rawSpec) {
    if (!isPlainObject(rawSpec) || Object.keys(rawSpec).length === 0) {
        return null;
    }
    const imm = isPlainObject(rawSpec.immutable) ? rawSpec.immutable : null;
    const normStr = (v) => {
        if (v === null || v === undefined) return null;
        const s = String(v).trim();
        return s ? s : null;
    };
    const rawMajor = imm?.firefoxMajor ?? imm?.ff_version ?? rawSpec.firefoxMajor ?? rawSpec.ff_version ?? rawSpec.firefoxVersion;
    let firefoxMajor = null;
    if (typeof rawMajor === 'number' && Number.isFinite(rawMajor)) {
        firefoxMajor = Math.trunc(rawMajor);
    } else if (rawMajor !== null && rawMajor !== undefined && String(rawMajor).trim()) {
        const m = /^(\d+)/.exec(String(rawMajor).trim());
        firefoxMajor = m ? Number(m[1]) : String(rawMajor).trim();
    }
    const rawLocale = imm?.locale ?? rawSpec.resolvedLocale ?? rawSpec.locale
        ?? (Array.isArray(rawSpec.resolvedLanguages) && rawSpec.resolvedLanguages.length > 0
            ? rawSpec.resolvedLanguages[0]
            : null);
    const locale = Array.isArray(rawLocale)
        ? rawLocale.map((x) => normStr(x)).filter(Boolean)
        : normStr(rawLocale);
    const rawCountry = normStr(imm?.country ?? rawSpec.country ?? rawSpec.resolvedGeolocation?.country);
    let renderingPolicy = null;
    if (isPlainObject(imm?.renderingPolicy)) {
        renderingPolicy = sanitizeNoSecretsOrLocalPaths(imm.renderingPolicy);
    } else if (isPlainObject(rawSpec.renderingPolicy)) {
        renderingPolicy = sanitizeNoSecretsOrLocalPaths(rawSpec.renderingPolicy);
    } else {
        const rawCanvas = imm?.canvasNoise ?? imm?.canvas_noise ?? rawSpec.canvasNoise ?? rawSpec.canvas_noise;
        const rawBlockWebgpu = imm?.blockWebgpu ?? rawSpec.blockWebgpu;
        const rawWebgpuPref = rawSpec.firefox_user_prefs?.['gfx.blacklist.webgpu'];
        if (rawCanvas !== undefined || rawBlockWebgpu !== undefined || rawWebgpuPref !== undefined) {
            renderingPolicy = {};
            if (rawCanvas !== undefined) renderingPolicy.canvasNoise = Boolean(rawCanvas);
            if (rawBlockWebgpu !== undefined) renderingPolicy.blockWebgpu = Boolean(rawBlockWebgpu);
            else if (rawWebgpuPref !== undefined) renderingPolicy.blockWebgpu = Number(rawWebgpuPref) >= 4 || rawWebgpuPref === true;
        }
    }
    const sessionPrefs = isPlainObject(imm?.sessionPrefs)
        ? sanitizeNoSecretsOrLocalPaths(imm.sessionPrefs)
        : (isPlainObject(rawSpec.sessionPrefs)
            ? sanitizeNoSecretsOrLocalPaths(rawSpec.sessionPrefs)
            : null);

    return {
        targetOs: normalizeTargetOs(imm?.targetOs ?? imm?.os ?? rawSpec.targetOs ?? rawSpec.os),
        presetId: normStr(imm?.presetId ?? rawSpec.presetId ?? rawSpec.devicePreset ?? (typeof rawSpec.preset === 'string' ? rawSpec.preset : null)),
        camoufoxRelease: normStr(imm?.camoufoxRelease ?? imm?.camoufoxVersion ?? rawSpec.camoufoxRelease ?? rawSpec.camoufoxVersion),
        firefoxMajor,
        userAgent: normStr(imm?.userAgent ?? rawSpec.userAgent ?? rawSpec.user_agent ?? rawSpec.config?.['navigator.userAgent'] ?? rawSpec.hardwareProfile?.userAgent),
        hardwareProfile: isPlainObject(imm?.hardwareProfile)
            ? sanitizeNoSecretsOrLocalPaths(imm.hardwareProfile)
            : (isPlainObject(rawSpec.hardwareProfile) ? sanitizeNoSecretsOrLocalPaths(rawSpec.hardwareProfile) : null),
        screen: isPlainObject(imm?.screen)
            ? sanitizeNoSecretsOrLocalPaths(imm.screen)
            : (isPlainObject(rawSpec.screen) ? sanitizeNoSecretsOrLocalPaths(rawSpec.screen) : null),
        window: Array.isArray(imm?.window ?? rawSpec.window)
            ? (imm?.window ?? rawSpec.window).slice(0, 2).map((n) => Math.trunc(Number(n)))
            : (isPlainObject(imm?.window ?? rawSpec.window) ? sanitizeNoSecretsOrLocalPaths(imm?.window ?? rawSpec.window) : null),
        seeds: isPlainObject(imm?.seeds)
            ? sanitizeNoSecretsOrLocalPaths(imm.seeds)
            : (isPlainObject(rawSpec.seeds) ? sanitizeNoSecretsOrLocalPaths(rawSpec.seeds) : null),
        renderingPolicy,
        locale: Array.isArray(locale) ? (locale.length > 0 ? locale : null) : locale,
        timezoneId: normStr(imm?.timezoneId ?? rawSpec.resolvedTimezoneId ?? rawSpec.timezoneId),
        country: rawCountry ? rawCountry.toUpperCase() : null,
        geolocation: isPlainObject(imm?.geolocation)
            ? sanitizeNoSecretsOrLocalPaths(imm.geolocation)
            : (isPlainObject(rawSpec.resolvedGeolocation)
                ? sanitizeNoSecretsOrLocalPaths(rawSpec.resolvedGeolocation)
                : (isPlainObject(rawSpec.geolocation) ? sanitizeNoSecretsOrLocalPaths(rawSpec.geolocation) : null)),
        sessionPrefs,
    };
}

export function extractImmutableIdentity(rawSpec) {
    if (typeof vaultContract?.extractImmutableProfileIdentity === 'function') {
        return vaultContract.extractImmutableProfileIdentity(rawSpec);
    }
    return fallbackExtractImmutableIdentity(rawSpec);
}

export function computeIdentitySha256(rawSpec) {
    if (typeof vaultContract?.computeProfileIdentitySha256 === 'function') {
        return vaultContract.computeProfileIdentitySha256(rawSpec);
    }
    const identity = extractImmutableIdentity(rawSpec);
    if (!identity) return null;
    return sha256Hex(canonicalJsonStringify(identity));
}

export function computeSpecSha256(rawSpec) {
    if (!isPlainObject(rawSpec) || Object.keys(rawSpec).length === 0) {
        return null;
    }
    const cleaned = sanitizeNoSecretsOrLocalPaths(rawSpec);
    delete cleaned.hashes;
    return sha256Hex(canonicalJsonStringify(cleaned));
}

/**
 * Build a ProfileSpecV2 object without mutating `rawSpec` or leaking local paths/secrets.
 * Preserves identitySha256 equivalence with legacy V1 specs.
 */
export function buildProfileSpecV2(rawSpec, runtimeOverrides = {}) {
    if (!isPlainObject(rawSpec)) {
        const err = new Error('buildProfileSpecV2 requires a plain object rawSpec');
        err.status = 400;
        err.statusCode = 400;
        err.code = VAULT_ERROR_CODES.INVALID_INPUT;
        throw err;
    }

    const sanitizedRaw = sanitizeNoSecretsOrLocalPaths(rawSpec);
    delete sanitizedRaw.hashes;

    const immutable = extractImmutableIdentity(sanitizedRaw);
    const existingRuntime = isPlainObject(sanitizedRaw.runtime) ? sanitizedRaw.runtime : {};
    const sanitizedOverrides = isPlainObject(runtimeOverrides)
        ? sanitizeNoSecretsOrLocalPaths(runtimeOverrides)
        : {};
    const runtime = {
        ...existingRuntime,
        ...sanitizedOverrides,
    };

    const baseDoc = {
        ...sanitizedRaw,
        schemaVersion: PROFILE_SPEC_V2_VERSION,
        immutable,
        runtime,
    };

    const identitySha256 = computeIdentitySha256(baseDoc);
    const specSha256 = computeSpecSha256(baseDoc);

    return {
        ...baseDoc,
        hashes: {
            identitySha256,
            specSha256,
        },
    };
}

function normalizeShaInput(specOrSha) {
    if (typeof specOrSha === 'string') {
        const trimmed = specOrSha.trim();
        if (!trimmed) return null;
        if (HEX64_RE.test(trimmed)) return trimmed.toLowerCase();
        return null;
    }
    if (isPlainObject(specOrSha)) {
        return computeIdentitySha256(specOrSha);
    }
    return null;
}

/**
 * Assert that `nextSpec` has not drifted in immutable identity from `prevSpecOrSha`.
 * Throws Error({ status: 409, code: 'vault_identity_drift' }) unless `allowIdentityMigration: true`.
 */
export function assertNoIdentityDrift(prevSpecOrSha, nextSpec, { allowIdentityMigration = false } = {}) {
    const expectedIdentitySha256 = normalizeShaInput(prevSpecOrSha);
    const actualIdentitySha256 = normalizeShaInput(nextSpec);

    if (allowIdentityMigration === true) {
        return {
            ok: true,
            drifted: Boolean(expectedIdentitySha256 && actualIdentitySha256 && expectedIdentitySha256 !== actualIdentitySha256),
            migrated: true,
            expectedIdentitySha256,
            actualIdentitySha256,
        };
    }

    if (!expectedIdentitySha256) {
        return {
            ok: true,
            drifted: false,
            migrated: false,
            expectedIdentitySha256: null,
            actualIdentitySha256,
        };
    }

    if (!actualIdentitySha256 || expectedIdentitySha256 !== actualIdentitySha256) {
        const err = new Error(
            `Profile immutable identity drifted (expected=${expectedIdentitySha256}, actual=${actualIdentitySha256 || 'null'})`
        );
        err.status = 409;
        err.statusCode = 409;
        err.code = VAULT_ERROR_CODES.IDENTITY_DRIFT || 'vault_identity_drift';
        err.expectedIdentitySha256 = expectedIdentitySha256;
        err.incomingIdentitySha256 = actualIdentitySha256;
        err.actualIdentitySha256 = actualIdentitySha256;
        throw err;
    }

    return {
        ok: true,
        drifted: false,
        migrated: false,
        expectedIdentitySha256,
        actualIdentitySha256,
    };
}

let cachedInstalledCamoufoxVersion = undefined;

/**
 * Best-effort detection of the installed Camoufox release/version string & major version.
 * Never throws in CI or minimal environments where the binary is absent.
 */
export function detectInstalledCamoufoxVersion({ forceRefresh = false } = {}) {
    if (!forceRefresh && cachedInstalledCamoufoxVersion !== undefined) {
        return cachedInstalledCamoufoxVersion;
    }
    let version = null;
    let major = null;

    const extractMajor = (raw) => {
        const m = /^v?(\d+)/i.exec(String(raw || '').trim());
        if (!m) return null;
        const n = Number.parseInt(m[1], 10);
        return Number.isInteger(n) && n >= 100 ? n : null;
    };

    try {
        const pkgmanPath = require.resolve('camoufox/dist/pkgman.js');
        if (pkgmanPath) {
            const pinPath = require.resolve('camoufox/dist/data-files/browser-pin.json');
            const pin = JSON.parse(fs.readFileSync(pinPath, 'utf8'));
            const pinVer = String(pin?.version || pin?.tag || '').trim().replace(/^v/i, '');
            if (pinVer) {
                version = pinVer;
                major = extractMajor(pinVer);
            }
        }
    } catch {
        // SDK json optional in minimal test environments
    }

    // Try installed version.json in Camoufox cache if env override is set
    const envVer = String(process.env.CAMOUFOX_INSTALLED_VERSION || '').trim();
    if (envVer) {
        version = envVer;
        major = extractMajor(envVer) ?? major;
    }

    cachedInstalledCamoufoxVersion = Object.freeze({ version, major });
    return cachedInstalledCamoufoxVersion;
}

function normalizeVersionStr(raw) {
    if (raw === null || raw === undefined) return '';
    return String(raw).trim().replace(/^(?:v|firefox[-/]|camoufox[-/])/i, '');
}

function parseVersionMajor(raw) {
    const clean = normalizeVersionStr(raw);
    const m = /^(\d+)/.exec(clean);
    return m ? Number.parseInt(m[1], 10) : null;
}

function isMajorOnlyVersion(clean) {
    return /^\d+$/.test(clean);
}

function collectEffectivePrefs(profileSpec, imm) {
    const merged = {};
    const layers = [
        profileSpec?.launchOptions?.firefox_user_prefs,
        profileSpec?.firefox_user_prefs,
        profileSpec?.proxyHardeningPrefs,
        profileSpec?.sessionPrefs,
        profileSpec?.immutable?.sessionPrefs,
        imm?.sessionPrefs,
    ];
    for (const layer of layers) {
        if (!isPlainObject(layer)) continue;
        for (const [k, v] of Object.entries(layer)) {
            if (v !== undefined) merged[k] = v;
        }
    }
    return merged;
}

/**
 * Fail-closed pre-launch validation for ProfileSpecV2 / legacy specs:
 *  a) identitySha256 matches expectedIdentitySha256 (and embedded hashes.identitySha256 if present)
 *  b) camoufoxVersion matches installedCamoufoxVersion (exact by default; same major when allowVersionMinorDrift=true)
 *  c) Cross-host parity checks when enforceCrossHostParity=true:
 *     - targetOs === 'windows' OR (renderingPolicy.canvasNoise === true && renderingPolicy.blockWebgpu === true)
 *     - SESSION_KEEP_PREFS (privacy.purge_trackers.enabled === false, privacy.bounceTrackingProtection.mode === 0)
 *     - PROXY_HARDENING_PREFS (network.proxy.socks_remote_dns === true, network.proxy.failover_direct === false, network.trr.mode === 5)
 */
export function validateSpecBeforeLaunch({
    profileSpec,
    expectedIdentitySha256 = null,
    expectedCamoufoxVersion = null,
    installedCamoufoxVersion = null,
    allowVersionMinorDrift = false,
    enforceCrossHostParity = true,
    throwOnError = false,
} = {}) {
    const errors = [];
    const warnings = [];

    if (!isPlainObject(profileSpec)) {
        errors.push({
            code: VAULT_ERROR_CODES.INVALID_INPUT || 'vault_invalid_input',
            message: 'profileSpec is missing or not a plain object',
        });
        const result = { ok: false, errors, warnings, identitySha256: null, specSha256: null };
        if (throwOnError) {
            const err = new Error(errors[0].message);
            err.status = 422;
            err.statusCode = 422;
            err.code = errors[0].code;
            err.errors = errors;
            err.warnings = warnings;
            throw err;
        }
        return result;
    }

    const imm = extractImmutableIdentity(profileSpec);
    const identitySha256 = computeIdentitySha256(profileSpec);
    const specSha256 = computeSpecSha256(profileSpec);

    // (a) Identity SHA-256 verification
    if (expectedIdentitySha256 !== null && expectedIdentitySha256 !== undefined && String(expectedIdentitySha256).trim() !== '') {
        const expected = String(expectedIdentitySha256).trim().toLowerCase();
        if (!HEX64_RE.test(expected) || !identitySha256 || identitySha256 !== expected) {
            errors.push({
                code: VAULT_ERROR_CODES.IDENTITY_DRIFT || 'vault_identity_drift',
                message: `Profile identitySha256 mismatch (expected=${expected}, actual=${identitySha256 || 'null'})`,
                expectedIdentitySha256: expected,
                actualIdentitySha256: identitySha256,
            });
        }
    }
    if (profileSpec?.hashes?.identitySha256) {
        const embedded = String(profileSpec.hashes.identitySha256).trim().toLowerCase();
        if (embedded && identitySha256 && embedded !== identitySha256) {
            errors.push({
                code: VAULT_ERROR_CODES.IDENTITY_DRIFT || 'vault_identity_drift',
                message: `Embedded profile hashes.identitySha256 mismatch (embedded=${embedded}, computed=${identitySha256})`,
                expectedIdentitySha256: embedded,
                actualIdentitySha256: identitySha256,
            });
        }
    }

    // (b) Camoufox version verification
    const rawSpecVersion = expectedCamoufoxVersion
        ?? imm?.camoufoxRelease
        ?? profileSpec?.camoufoxVersion
        ?? profileSpec?.camoufoxRelease
        ?? (imm?.firefoxMajor !== null && imm?.firefoxMajor !== undefined ? String(imm.firefoxMajor) : null);
    const specVersion = normalizeVersionStr(rawSpecVersion);
    const instVersion = normalizeVersionStr(installedCamoufoxVersion);

    if (specVersion && instVersion) {
        if (specVersion !== instVersion) {
            const specMajor = parseVersionMajor(specVersion);
            const instMajor = parseVersionMajor(instVersion);
            const sameMajor = specMajor !== null && instMajor !== null && specMajor === instMajor;

            if (allowVersionMinorDrift && sameMajor) {
                warnings.push({
                    code: VAULT_ERROR_CODES.CAMOUFOX_VERSION_MISMATCH || 'vault_camoufox_version_mismatch',
                    message: `Camoufox minor version drift allowed (spec=${specVersion}, installed=${instVersion}, major=${specMajor})`,
                });
            } else if ((isMajorOnlyVersion(specVersion) || isMajorOnlyVersion(instVersion)) && sameMajor) {
                warnings.push({
                    code: 'vault_camoufox_version_major_only',
                    message: `Camoufox version matched on major release only (spec=${specVersion}, installed=${instVersion})`,
                });
            } else {
                errors.push({
                    code: VAULT_ERROR_CODES.CAMOUFOX_VERSION_MISMATCH || 'vault_camoufox_version_mismatch',
                    message: `Camoufox version mismatch (expected=${specVersion}, installed=${instVersion})`,
                    expectedCamoufoxVersion: specVersion,
                    installedCamoufoxVersion: instVersion,
                });
            }
        }
    }

    // (c) Cross-host parity verification
    if (enforceCrossHostParity) {
        const targetOs = normalizeTargetOs(imm?.targetOs ?? profileSpec?.immutable?.targetOs ?? profileSpec?.os);
        const renderingPolicy = isPlainObject(imm?.renderingPolicy)
            ? imm.renderingPolicy
            : (isPlainObject(profileSpec?.renderingPolicy) ? profileSpec.renderingPolicy : {});
        const hasParityRendering = renderingPolicy.canvasNoise === true && renderingPolicy.blockWebgpu === true;

        if (targetOs !== 'windows' && !hasParityRendering) {
            errors.push({
                code: VAULT_ERROR_CODES.CROSS_HOST_PARITY_FAILED,
                message: `Cross-host parity requires targetOs="windows" or renderingPolicy { canvasNoise: true, blockWebgpu: true } (got targetOs=${targetOs || 'null'})`,
            });
        }

        const prefs = collectEffectivePrefs(profileSpec, imm);
        for (const [prefKey, expectedVal] of Object.entries(REQUIRED_SESSION_KEEP_PREFS)) {
            if (prefs[prefKey] !== expectedVal) {
                errors.push({
                    code: VAULT_ERROR_CODES.CROSS_HOST_PARITY_FAILED,
                    message: `Missing or invalid SESSION_KEEP_PREFS: ${prefKey} expected ${JSON.stringify(expectedVal)}, got ${JSON.stringify(prefs[prefKey])}`,
                    prefKey,
                });
            }
        }
        for (const [prefKey, expectedVal] of Object.entries(REQUIRED_PROXY_HARDENING_PREFS)) {
            if (prefs[prefKey] !== expectedVal) {
                errors.push({
                    code: VAULT_ERROR_CODES.CROSS_HOST_PARITY_FAILED,
                    message: `Missing or invalid PROXY_HARDENING_PREFS: ${prefKey} expected ${JSON.stringify(expectedVal)}, got ${JSON.stringify(prefs[prefKey])}`,
                    prefKey,
                });
            }
        }
    }

    const ok = errors.length === 0;
    const result = {
        ok,
        errors,
        warnings,
        identitySha256,
        specSha256,
    };

    if (throwOnError && !ok) {
        const primary = errors[0];
        const err = new Error(errors.map((e) => e.message).join('; '));
        err.code = primary.code;
        err.status = primary.code === (VAULT_ERROR_CODES.IDENTITY_DRIFT || 'vault_identity_drift') ? 409 : 422;
        err.statusCode = err.status;
        err.errors = errors;
        err.warnings = warnings;
        err.identitySha256 = identitySha256;
        err.specSha256 = specSha256;
        if (primary.expectedIdentitySha256 !== undefined) err.expectedIdentitySha256 = primary.expectedIdentitySha256;
        if (primary.actualIdentitySha256 !== undefined) err.actualIdentitySha256 = primary.actualIdentitySha256;
        if (primary.expectedCamoufoxVersion !== undefined) err.expectedCamoufoxVersion = primary.expectedCamoufoxVersion;
        if (primary.installedCamoufoxVersion !== undefined) err.installedCamoufoxVersion = primary.installedCamoufoxVersion;
        throw err;
    }

    return result;
}

export default {
    PROFILE_SPEC_V2_VERSION,
    REQUIRED_SESSION_KEEP_PREFS,
    REQUIRED_PROXY_HARDENING_PREFS,
    canonicalJsonStringify,
    extractImmutableIdentity,
    computeIdentitySha256,
    computeSpecSha256,
    buildProfileSpecV2,
    assertNoIdentityDrift,
    detectInstalledCamoufoxVersion,
    validateSpecBeforeLaunch,
};
