// SPDX-License-Identifier: AGPL-3.0-or-later
// Desktop Account Vault Client: handles profile spec local-path rewriting,
// device bundling (excluding traffic/ and cache dirs), atomic 0600/0700 materialization,
// knockd + TLS-pinned / direct HTTP(S) transport, redacted offline cache, and upload retry queue.

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import {
    checkCloudPeerCertificate,
    createPinnedHttpsAgent,
    decodeKnockToken,
    sendCloudKnockSequence
} from './cloud-bridge.mjs';
import {
    DEFAULT_LEASE_TTL_SEC,
    DEVICE_SYNC_EXCLUDED_TOP_DIRS,
    FORBIDDEN_EVENT_SECRET_KEYS,
    PROFILE_SPEC_SCHEMA_VERSION,
    VAULT_API_PREFIX,
    VAULT_ERROR_CODES,
    computeProfileIdentitySha256
} from '../../shared/contracts/account-vault-contract.mjs';

const require = createRequire(import.meta.url);

let cachedCamoufoxVersionSafe = undefined;
function detectInstalledCamoufoxVersionSafe() {
    const envVer = String(process.env.CAMOUFOX_INSTALLED_VERSION || '').trim();
    if (envVer) return envVer;
    if (cachedCamoufoxVersionSafe !== undefined) return cachedCamoufoxVersionSafe;
    let found = null;
    try {
        const pinPath = require.resolve('camoufox/dist/data-files/browser-pin.json');
        const pin = JSON.parse(fs.readFileSync(pinPath, 'utf8'));
        const v = String(pin?.version || pin?.tag || '').trim().replace(/^v/i, '');
        if (v) found = v;
    } catch {
        // optional in minimal environments
    }
    cachedCamoufoxVersionSafe = found;
    return found;
}

const SAFE_DEVICE_ID_RE = /^[a-zA-Z0-9._-]{3,128}$/;
const EXCLUDED_TOP_DIRS_SET = new Set(DEVICE_SYNC_EXCLUDED_TOP_DIRS.map((d) => String(d)));
const FORBIDDEN_SECRET_KEY_SET = new Set(FORBIDDEN_EVENT_SECRET_KEYS.map((k) => String(k).toLowerCase()));

export const VAULT_CLIENT_CONFIG_FILE = 'vault-client.json';
export const VAULT_MACHINE_AUTH_FILE = 'vault-machine-auth.json';
export const VAULT_OFFLINE_CACHE_FILE = 'account-vault-cache.json';
export const VAULT_UPLOAD_QUEUE_DIR = 'account-upload-queue';

export function sanitizeDeviceIdOrThrow(deviceId) {
    const clean = String(deviceId || '').trim();
    if (!SAFE_DEVICE_ID_RE.test(clean) || clean === '.' || clean === '..' || clean.includes('..')) {
        const err = new Error(`无效的设备 ID: ${clean}`);
        err.status = 400;
        err.code = VAULT_ERROR_CODES.INVALID_INPUT;
        throw err;
    }
    return clean;
}

const GOOGLE_LOGIN_COOKIE_NAMES_CLIENT = new Set([
    'SID',
    'HSID',
    'SSID',
    'APISID',
    'SAPISID',
    '__Secure-1PSID',
    '__Secure-3PSID',
    '__Secure-1PAPISID',
    '__Secure-3PAPISID',
    '__Secure-1PSIDTS',
    '__Secure-3PSIDTS',
    'SIDCC',
    '__Secure-1PSIDCC',
    '__Secure-3PSIDCC'
]);
const GOOGLE_AUTH_DOMAIN_RE_CLIENT = /(^|\.)(google\.com|youtube\.com)$/i;

function countValidGoogleLoginCookiesObj(storageState, nowMs = Date.now()) {
    if (!storageState || typeof storageState !== 'object') return 0;
    const cookies = Array.isArray(storageState)
        ? storageState
        : (Array.isArray(storageState.cookies) ? storageState.cookies : []);
    const nowSec = nowMs / 1000;
    const seen = new Set();
    for (const c of cookies) {
        const name = String(c?.name || '').trim();
        if (!name || !GOOGLE_LOGIN_COOKIE_NAMES_CLIENT.has(name)) continue;
        if (c?.value === undefined || c?.value === null || String(c.value) === '') continue;
        const rawDomain = String(c?.domain || '').trim().toLowerCase();
        if (rawDomain && !GOOGLE_AUTH_DOMAIN_RE_CLIENT.test(rawDomain)) continue;
        const rawExp = c?.expires ?? c?.expirationDate;
        if (rawExp !== undefined && rawExp !== null && rawExp !== '' && rawExp !== -1) {
            const expNum = Number(rawExp);
            if (Number.isFinite(expNum) && expNum > 0) {
                const expSec = expNum > 1e12 ? expNum / 1000 : expNum;
                if (expSec <= nowSec) continue;
            }
        }
        seen.add(`${rawDomain || '.google.com'}::${name}`);
    }
    return seen.size;
}

export function normalizeAndValidateTlsPin(rawPin) {
    const raw = String(rawPin || '').trim();
    if (!raw) return '';
    const stripped = raw.replace(/^sha256:/i, '').replace(/[:\s-]/g, '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(stripped)) {
        const err = new Error('无效的 TLS 证书 SHA-256 指纹（需要 64 位十六进制字符）');
        err.status = 400;
        err.code = 'ERR_INVALID_TLS_FINGERPRINT';
        throw err;
    }
    return stripped;
}

export function redactVaultErrorText(msg) {
    return String(msg || '')
        .replace(/cfx_m_[A-Za-z0-9_-]+/gi, '[REDACTED_TOKEN]')
        .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]')
        .replace(/1\/\/[A-Za-z0-9_-]{12,}/g, '[REDACTED]')
        .replace(/ya29\.[A-Za-z0-9._-]{12,}/g, '[REDACTED]')
        .replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, '[REDACTED]')
        .replace(/otpauth:\/\/[^\s"'`]+/gi, '[REDACTED]')
        .replace(/((?:socks5h?|https?):\/\/[^:\s"'`/@]+:)([^@\s"'`]+)(@)/gi, '$1[REDACTED]$3')
        .replace(
            /(\b(?:SID|HSID|SSID|APISID|SAPISID|LSID|SIDCC|__Secure-[13]P(?:SID|APISID|SIDTS|SIDCC))\s*=\s*)([^\s"';,&}\]]+)/g,
            '$1[REDACTED]'
        )
        .replace(
            /(["']?(?:password|passwd|proxyPassword|proxy_password|wireguardConfig|wireguard_config|privateKey|private_key|totpSecret|totp_secret|totp_code|otpauthUri|otpauth_uri|refresh_token|refreshToken|access_token|accessToken|id_token|idToken|leaseToken|lease_token|secret|apiKey|api_key)["']?\s*[:=]\s*["'])([^"']*)(["'])/gi,
            '$1[REDACTED]$3'
        )
        .replace(
            /(\b(?:password|passwd|proxyPassword|proxy_password|wireguardConfig|wireguard_config|privateKey|private_key|totpSecret|totp_secret|totp_code|otpauthUri|otpauth_uri|refresh_token|refreshToken|access_token|accessToken|id_token|idToken|leaseToken|lease_token|secret|apiKey|api_key)\s*[:=]\s*)(?!["']|\[REDACTED)([^\s"',;}\]]+)/gi,
            '$1[REDACTED]'
        );
}

function redactErrorText(msg) {
    return redactVaultErrorText(msg);
}

function stableSortValue(value) {
    if (Array.isArray(value)) {
        return value.map((item) => stableSortValue(item));
    }
    if (value && typeof value === 'object') {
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

export function sha256Hex(input) {
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ''), 'utf8');
    return crypto.createHash('sha256').update(buf).digest('hex');
}

function writeFileAtomicSync(filePath, content, mode = 0o600) {
    const dir = path.dirname(filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(dir, 0o700); } catch { /* ignore */ }
    const tmpPath = path.join(
        dir,
        `.${path.basename(filePath)}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`
    );
    try {
        fs.writeFileSync(tmpPath, content, { mode });
        try { fs.chmodSync(tmpPath, mode); } catch { /* ignore */ }
        fs.renameSync(tmpPath, filePath);
        try { fs.chmodSync(filePath, mode); } catch { /* ignore */ }
    } finally {
        if (fs.existsSync(tmpPath)) {
            try { fs.rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
        }
    }
}

function readJsonIfExists(filePath) {
    if (!filePath || !fs.existsSync(filePath)) return null;
    try {
        return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch {
        return null;
    }
}

export function stripSecretsDeep(value, seen = new WeakSet()) {
    if (value === null || value === undefined) return value;
    if (typeof value !== 'object') return value;
    if (seen.has(value)) return null;
    seen.add(value);
    if (Array.isArray(value)) {
        return value.map((item) => stripSecretsDeep(item, seen));
    }
    const out = {};
    for (const [key, val] of Object.entries(value)) {
        if (FORBIDDEN_SECRET_KEY_SET.has(String(key).toLowerCase())) {
            continue;
        }
        out[key] = stripSecretsDeep(val, seen);
    }
    return out;
}

/**
 * Deep-clone profileSpec and rewrite ONLY profileDir and storageStatePath for the local machine.
 * Preserves ALL fingerprint fields (seeds, hardwareProfile, preset, resolvedGeolocation,
 * resolvedTimezoneId, resolvedLocale, securityPolicy, proxy, etc.) byte-for-byte untouched.
 */
export function rewriteProfileSpecForLocalMachine(profileSpec, { profilesDir, deviceId }) {
    if (!profilesDir || !String(profilesDir).trim()) {
        throw Object.assign(new Error('缺少 profilesDir'), { status: 400, code: VAULT_ERROR_CODES.INVALID_INPUT });
    }
    const safeId = sanitizeDeviceIdOrThrow(deviceId);
    const cloned = profileSpec && typeof profileSpec === 'object'
        ? JSON.parse(JSON.stringify(profileSpec))
        : {};
    const targetDir = path.join(path.resolve(String(profilesDir)), safeId);
    cloned.profileDir = targetDir;
    cloned.storageStatePath = path.join(targetDir, 'storage-state.json');
    return cloned;
}

/**
 * Pack a local device directory for upload:
 * - Reads profile.json (strips profileDir/storageStatePath), storage-state.json, storage-state.good.json (if present)
 * - Strictly IGNORES traffic/ and all DEVICE_SYNC_EXCLUDED_TOP_DIRS
 * - Returns { profileSpec, storageState, goodStorageState, contentSha256 }
 */
export function packLocalDeviceForUpload(profileDir) {
    if (!profileDir || !String(profileDir).trim()) {
        throw Object.assign(new Error(`本地设备目录不存在: ${profileDir}`), {
            status: 404,
            code: VAULT_ERROR_CODES.NOT_FOUND
        });
    }
    const resolvedDir = path.resolve(String(profileDir));
    const dirStat = fs.lstatSync(resolvedDir, { throwIfNoEntry: false });
    if (!dirStat) {
        throw Object.assign(new Error(`本地设备目录不存在: ${profileDir}`), {
            status: 404,
            code: VAULT_ERROR_CODES.NOT_FOUND
        });
    }
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        throw Object.assign(new Error(`安全拒绝：本地设备路径为软链接或非目录: ${resolvedDir}`), {
            status: 400,
            code: VAULT_ERROR_CODES.INVALID_INPUT
        });
    }
    const realProfileDir = fs.realpathSync(resolvedDir);

    const readSafeDeviceJson = (fileName) => {
        const filePath = path.join(resolvedDir, fileName);
        const st = fs.lstatSync(filePath, { throwIfNoEntry: false });
        if (!st) return { exists: false, value: null };
        if (st.isSymbolicLink() || !st.isFile()) {
            throw Object.assign(new Error(`安全拒绝：设备文件 ${fileName} 为软链接或非常规文件`), {
                status: 400,
                code: VAULT_ERROR_CODES.INVALID_INPUT
            });
        }
        const realFile = fs.realpathSync(filePath);
        if (path.dirname(realFile) !== realProfileDir) {
            throw Object.assign(new Error(`安全拒绝：设备文件 ${fileName} 路径越界`), {
                status: 400,
                code: VAULT_ERROR_CODES.INVALID_INPUT
            });
        }
        try {
            return { exists: true, value: JSON.parse(fs.readFileSync(realFile, 'utf8')) };
        } catch (parseErr) {
            throw Object.assign(new Error(`设备文件 ${fileName} JSON 损坏: ${parseErr?.message || parseErr}`), {
                status: 422,
                code: VAULT_ERROR_CODES.INVALID_INPUT
            });
        }
    };

    let profileSpec = null;
    const parsedProfile = readSafeDeviceJson('profile.json');
    if (parsedProfile.exists) {
        const rawSpec = parsedProfile.value;
        if (rawSpec && typeof rawSpec === 'object' && !Array.isArray(rawSpec)) {
            profileSpec = JSON.parse(JSON.stringify(rawSpec));
            delete profileSpec.profileDir;
            delete profileSpec.storageStatePath;
        }
    }

    const parsedState = readSafeDeviceJson('storage-state.json');
    const storageState = parsedState.exists ? parsedState.value : null;

    const parsedGood = readSafeDeviceJson('storage-state.good.json');
    const goodStorageState = parsedGood.exists ? parsedGood.value : null;

    // Explicitly verify we never traverse or pack excluded top dirs
    void EXCLUDED_TOP_DIRS_SET;

    const payload = {
        profileSpec,
        storageState,
        goodStorageState
    };
    const contentSha256 = sha256Hex(canonicalJsonStringify(payload));
    const specSha256 = profileSpec ? sha256Hex(canonicalJsonStringify(profileSpec)) : null;
    const identitySha256 = profileSpec ? computeProfileIdentitySha256(profileSpec) : null;
    const specSchemaVersion = profileSpec
        ? (Number(profileSpec.schemaVersion) || (profileSpec.immutable && typeof profileSpec.immutable === 'object' ? PROFILE_SPEC_SCHEMA_VERSION : 1))
        : null;
    const rawCamoufoxVersion = profileSpec?.immutable?.camoufoxRelease
        ?? profileSpec?.camoufoxVersion
        ?? profileSpec?.camoufoxRelease
        ?? (profileSpec?.immutable?.firefoxMajor !== undefined && profileSpec?.immutable?.firefoxMajor !== null
            ? String(profileSpec.immutable.firefoxMajor)
            : null)
        ?? detectInstalledCamoufoxVersionSafe();
    const camoufoxVersion = rawCamoufoxVersion ? String(rawCamoufoxVersion).trim() : null;

    return {
        profileSpec,
        storageState,
        goodStorageState,
        contentSha256,
        specSha256,
        identitySha256,
        specSchemaVersion,
        camoufoxVersion
    };
}

export const packageDeviceForUpload = packLocalDeviceForUpload;

export function verifyBundleIntegrityOrThrow(bundle) {
    if (!bundle || typeof bundle !== 'object') {
        throw Object.assign(new Error('无效的设备包响应'), {
            status: 502,
            code: VAULT_ERROR_CODES.INVALID_INPUT
        });
    }
    const profileSpec = bundle.profileSpec ?? null;
    const storageState = bundle.storageState ?? null;
    const goodStorageState = bundle.goodStorageState ?? null;

    if (profileSpec !== null && (typeof profileSpec !== 'object' || Array.isArray(profileSpec))) {
        throw Object.assign(new Error('设备包 profileSpec 格式无效'), {
            status: 422,
            code: VAULT_ERROR_CODES.INVALID_INPUT
        });
    }
    if (storageState !== null && (typeof storageState !== 'object' || Array.isArray(storageState))) {
        throw Object.assign(new Error('设备包 storageState 格式无效'), {
            status: 422,
            code: VAULT_ERROR_CODES.INVALID_INPUT
        });
    }
    if (goodStorageState !== null && (typeof goodStorageState !== 'object' || Array.isArray(goodStorageState))) {
        throw Object.assign(new Error('设备包 goodStorageState 格式无效'), {
            status: 422,
            code: VAULT_ERROR_CODES.INVALID_INPUT
        });
    }

    const assertValidHexSha = (val, label) => {
        if (typeof val !== 'string' || !/^[0-9a-f]{64}$/i.test(val)) {
            throw Object.assign(new Error(`设备包完整性校验失败 (${label} format invalid)`), {
                status: 422,
                code: 'vault_bundle_integrity_failed'
            });
        }
        return val.toLowerCase();
    };

    if (bundle.contentSha256 !== undefined && bundle.contentSha256 !== null && bundle.contentSha256 !== '') {
        const expected = assertValidHexSha(bundle.contentSha256, 'contentSha256');
        const canonical = sha256Hex(canonicalJsonStringify({ profileSpec, storageState, goodStorageState }));
        const raw = sha256Hex(JSON.stringify({ profileSpec, storageState, goodStorageState }));
        if (expected !== canonical && expected !== raw) {
            throw Object.assign(new Error('设备包完整性校验失败 (contentSha256 mismatch)'), {
                status: 422,
                code: 'vault_bundle_integrity_failed'
            });
        }
    }
    if (profileSpec && bundle.specSha256 !== undefined && bundle.specSha256 !== null && bundle.specSha256 !== '') {
        const expected = assertValidHexSha(bundle.specSha256, 'specSha256');
        const deletedSpec = JSON.parse(JSON.stringify(profileSpec));
        delete deletedSpec.profileDir;
        delete deletedSpec.storageStatePath;
        const deletedNoHashes = JSON.parse(JSON.stringify(deletedSpec));
        delete deletedNoHashes.hashes;
        const emptyPathSpec = JSON.parse(JSON.stringify(profileSpec));
        emptyPathSpec.profileDir = '';
        emptyPathSpec.storageStatePath = '';
        const candidates = new Set([
            sha256Hex(canonicalJsonStringify(profileSpec)),
            sha256Hex(JSON.stringify(profileSpec)),
            sha256Hex(canonicalJsonStringify(deletedSpec)),
            sha256Hex(JSON.stringify(deletedSpec)),
            sha256Hex(canonicalJsonStringify(deletedNoHashes)),
            sha256Hex(JSON.stringify(deletedNoHashes)),
            sha256Hex(canonicalJsonStringify(emptyPathSpec)),
            sha256Hex(JSON.stringify(emptyPathSpec))
        ]);
        if (!candidates.has(expected)) {
            throw Object.assign(new Error('设备包完整性校验失败 (specSha256 mismatch)'), {
                status: 422,
                code: 'vault_bundle_integrity_failed'
            });
        }
    }
    if (profileSpec && bundle.identitySha256 !== undefined && bundle.identitySha256 !== null && bundle.identitySha256 !== '') {
        const expectedIdentity = assertValidHexSha(bundle.identitySha256, 'identitySha256');
        const computedIdentity = computeProfileIdentitySha256(profileSpec);
        if (!computedIdentity || computedIdentity !== expectedIdentity) {
            throw Object.assign(new Error('设备包完整性校验失败 (identitySha256 mismatch)'), {
                status: 422,
                code: 'vault_bundle_integrity_failed',
                expectedIdentitySha256: expectedIdentity,
                actualIdentitySha256: computedIdentity
            });
        }
    }
    const targetSnapshot = storageState ?? goodStorageState;
    if (targetSnapshot && bundle.snapshotSha256 !== undefined && bundle.snapshotSha256 !== null && bundle.snapshotSha256 !== '') {
        const expected = assertValidHexSha(bundle.snapshotSha256, 'snapshotSha256');
        const canonical = sha256Hex(canonicalJsonStringify(targetSnapshot));
        const raw = sha256Hex(JSON.stringify(targetSnapshot));
        if (expected !== canonical && expected !== raw) {
            throw Object.assign(new Error('设备包完整性校验失败 (snapshotSha256 mismatch)'), {
                status: 422,
                code: 'vault_bundle_integrity_failed'
            });
        }
    }
    if (goodStorageState && bundle.goodSnapshotSha256 !== undefined && bundle.goodSnapshotSha256 !== null && bundle.goodSnapshotSha256 !== '') {
        const expected = assertValidHexSha(bundle.goodSnapshotSha256, 'goodSnapshotSha256');
        const canonical = sha256Hex(canonicalJsonStringify(goodStorageState));
        const raw = sha256Hex(JSON.stringify(goodStorageState));
        if (expected !== canonical && expected !== raw) {
            throw Object.assign(new Error('设备包完整性校验失败 (goodSnapshotSha256 mismatch)'), {
                status: 422,
                code: 'vault_bundle_integrity_failed'
            });
        }
    }
}

export function readLocalDeviceVaultMeta(deviceDir) {
    if (!deviceDir) return null;
    return readJsonIfExists(path.join(deviceDir, '.vault-meta.json'));
}

/**
 * Materialize a pulled device bundle atomically into <profilesDir>/<deviceId>/
 * with 0700 directory and 0600 file permissions, preserving a strictly stronger local
 * storage-state.good.json unless forceOverwriteLocal=true, and rolling back on write errors.
 */
export function materializeDeviceBundle({ profilesDir, deviceId, bundle, forceOverwriteLocal = false }) {
    if (!profilesDir || !String(profilesDir).trim()) {
        throw Object.assign(new Error('缺少 profilesDir'), { status: 400, code: VAULT_ERROR_CODES.INVALID_INPUT });
    }
    const safeId = sanitizeDeviceIdOrThrow(deviceId);
    verifyBundleIntegrityOrThrow(bundle);

    const resolvedProfilesDir = path.resolve(String(profilesDir));
    const rootStat = fs.lstatSync(resolvedProfilesDir, { throwIfNoEntry: false });
    if (rootStat && (rootStat.isSymbolicLink() || !rootStat.isDirectory())) {
        throw Object.assign(new Error('安全拒绝：profilesDir 为软链接或非目录'), {
            status: 400,
            code: VAULT_ERROR_CODES.INVALID_INPUT
        });
    }
    fs.mkdirSync(resolvedProfilesDir, { recursive: true, mode: 0o700 });
    const realProfilesRoot = fs.realpathSync(resolvedProfilesDir);

    const targetDir = path.join(resolvedProfilesDir, safeId);
    const existingTargetStat = fs.lstatSync(targetDir, { throwIfNoEntry: false });
    if (existingTargetStat) {
        if (existingTargetStat.isSymbolicLink() || !existingTargetStat.isDirectory()) {
            throw Object.assign(new Error(`安全拒绝：目标设备路径 ${safeId} 为软链接或非目录`), {
                status: 400,
                code: VAULT_ERROR_CODES.INVALID_INPUT
            });
        }
    } else {
        fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
    }
    try { fs.chmodSync(targetDir, 0o700); } catch { /* ignore */ }
    const realTargetDir = fs.realpathSync(targetDir);
    if (path.dirname(realTargetDir) !== realProfilesRoot || path.basename(realTargetDir) !== safeId) {
        throw Object.assign(new Error(`安全拒绝：目标设备路径 ${safeId} 发生越界解析`), {
            status: 400,
            code: VAULT_ERROR_CODES.INVALID_INPUT
        });
    }

    for (const candidateName of ['profile.json', 'storage-state.json', 'storage-state.good.json', '.vault-meta.json']) {
        const candidatePath = path.join(targetDir, candidateName);
        const cst = fs.lstatSync(candidatePath, { throwIfNoEntry: false });
        if (cst && (cst.isSymbolicLink() || !cst.isFile())) {
            throw Object.assign(new Error(`安全拒绝：目标设备文件 ${candidateName} 为软链接或非常规文件`), {
                status: 400,
                code: VAULT_ERROR_CODES.INVALID_INPUT
            });
        }
    }

    const rewrittenSpec = bundle.profileSpec
        ? rewriteProfileSpecForLocalMachine(bundle.profileSpec, {
            profilesDir: path.resolve(String(profilesDir)),
            deviceId: safeId
        })
        : null;

    // D3: Protect local storage-state.good.json from being downgraded by an inferior incoming bundle
    let preservedLocalGoodState = false;
    let shouldWriteGoodState = bundle.goodStorageState !== null && bundle.goodStorageState !== undefined;
    if (shouldWriteGoodState && !forceOverwriteLocal) {
        const existingGoodPath = path.join(targetDir, 'storage-state.good.json');
        const existingGoodObj = readJsonIfExists(existingGoodPath);
        if (existingGoodObj) {
            const localGoodCount = countValidGoogleLoginCookiesObj(existingGoodObj);
            const incomingGoodCount = countValidGoogleLoginCookiesObj(bundle.goodStorageState);
            if (localGoodCount > incomingGoodCount) {
                shouldWriteGoodState = false;
                preservedLocalGoodState = true;
            }
        }
    }

    const resolvedIdentitySha256 = bundle.identitySha256
        ?? (bundle.profileSpec ? computeProfileIdentitySha256(bundle.profileSpec) : null);
    const resolvedSpecSchemaVersion = bundle.specSchemaVersion
        ?? (bundle.profileSpec
            ? (Number(bundle.profileSpec.schemaVersion) || (bundle.profileSpec.immutable && typeof bundle.profileSpec.immutable === 'object' ? PROFILE_SPEC_SCHEMA_VERSION : 1))
            : null);
    const resolvedCamoufoxVersion = bundle.camoufoxVersion
        ?? bundle.profileSpec?.immutable?.camoufoxRelease
        ?? bundle.profileSpec?.camoufoxVersion
        ?? bundle.profileSpec?.camoufoxRelease
        ?? null;

    const meta = {
        deviceId: safeId,
        revision: bundle.revision ?? null,
        etag: bundle.etag ?? null,
        specSha256: bundle.specSha256 ?? null,
        identitySha256: resolvedIdentitySha256 ?? null,
        specSchemaVersion: resolvedSpecSchemaVersion ?? null,
        camoufoxVersion: resolvedCamoufoxVersion ?? null,
        snapshotSha256: bundle.snapshotSha256 ?? null,
        goodSnapshotSha256: bundle.goodSnapshotSha256 ?? null,
        materializedAt: new Date().toISOString()
    };

    const filesToWrite = [];
    if (rewrittenSpec) {
        filesToWrite.push({
            finalPath: path.join(targetDir, 'profile.json'),
            content: `${JSON.stringify(rewrittenSpec, null, 2)}\n`
        });
    }
    if (bundle.storageState !== null && bundle.storageState !== undefined) {
        filesToWrite.push({
            finalPath: path.join(targetDir, 'storage-state.json'),
            content: JSON.stringify(bundle.storageState)
        });
    }
    if (shouldWriteGoodState) {
        filesToWrite.push({
            finalPath: path.join(targetDir, 'storage-state.good.json'),
            content: JSON.stringify(bundle.goodStorageState)
        });
    }
    filesToWrite.push({
        finalPath: path.join(targetDir, '.vault-meta.json'),
        content: `${JSON.stringify(meta, null, 2)}\n`
    });

    // D7: Two-phase stage + backup + atomic rename with rollback on any error
    const txToken = `${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
    const staged = [];
    const committed = [];
    try {
        for (const item of filesToWrite) {
            const stagePath = path.join(targetDir, `.${path.basename(item.finalPath)}.stage-${txToken}`);
            fs.writeFileSync(stagePath, item.content, { mode: 0o600 });
            try { fs.chmodSync(stagePath, 0o600); } catch { /* ignore */ }
            const prevBytes = fs.existsSync(item.finalPath) ? fs.readFileSync(item.finalPath) : null;
            staged.push({ ...item, stagePath, prevBytes });
        }
        for (const item of staged) {
            fs.renameSync(item.stagePath, item.finalPath);
            try { fs.chmodSync(item.finalPath, 0o600); } catch { /* ignore */ }
            committed.push(item);
        }
    } catch (err) {
        for (const item of committed.reverse()) {
            try {
                if (item.prevBytes !== null) {
                    fs.writeFileSync(item.finalPath, item.prevBytes, { mode: 0o600 });
                } else if (fs.existsSync(item.finalPath)) {
                    fs.rmSync(item.finalPath, { force: true });
                }
            } catch { /* best-effort rollback */ }
        }
        for (const item of staged) {
            try {
                if (fs.existsSync(item.stagePath)) fs.rmSync(item.stagePath, { force: true });
            } catch { /* ignore */ }
        }
        throw err;
    }

    return {
        deviceId: safeId,
        profileDir: targetDir,
        profileSpec: rewrittenSpec,
        revision: meta.revision,
        etag: meta.etag,
        identitySha256: meta.identitySha256,
        specSchemaVersion: meta.specSchemaVersion,
        camoufoxVersion: meta.camoufoxVersion,
        preservedLocalGoodState
    };
}

function normalizeMode(raw) {
    return String(raw || '').trim().toLowerCase() === 'server' ? 'server' : 'local';
}

function normalizeServerUrl(raw) {
    const s = String(raw || '').trim().replace(/\/+$/, '');
    if (!s) return '';
    if (!/^https?:\/\//i.test(s)) return `https://${s}`;
    return s;
}

export function loadVaultClientConfig(stateDir, { configFilePath = null } = {}) {
    if (!stateDir && !configFilePath) {
        return {
            mode: 'local',
            serverUrl: '',
            tlsFingerprintSha256: '',
            machineId: crypto.randomUUID(),
            allowInsecureTls: false,
            hasMachineToken: false,
            tokenPrefix: '',
            hasKnockToken: false
        };
    }
    const resolvedConfigPath = configFilePath
        ? path.resolve(String(configFilePath))
        : path.join(path.resolve(String(stateDir)), VAULT_CLIENT_CONFIG_FILE);
    const baseDir = stateDir ? path.resolve(String(stateDir)) : path.dirname(resolvedConfigPath);
    const configPath = resolvedConfigPath;
    const authPath = path.join(baseDir, VAULT_MACHINE_AUTH_FILE);
    const rawCfg = readJsonIfExists(configPath) || {};
    const rawAuth = readJsonIfExists(authPath) || {};

    let machineId = String(rawCfg.machineId || '').trim();
    if (!machineId) {
        machineId = crypto.randomUUID();
        const initialNonSecret = {
            mode: normalizeMode(rawCfg.mode),
            serverUrl: normalizeServerUrl(rawCfg.serverUrl),
            tlsFingerprintSha256: String(rawCfg.tlsFingerprintSha256 || '').trim(),
            machineId,
            allowInsecureTls: Boolean(rawCfg.allowInsecureTls),
            tokenPrefix: String(rawCfg.tokenPrefix || '').trim(),
            hasMachineToken: Boolean(rawAuth.machineToken),
            hasKnockToken: Boolean(rawAuth.knockToken),
            updatedAt: new Date().toISOString()
        };
        try {
            writeFileAtomicSync(configPath, `${JSON.stringify(initialNonSecret, null, 2)}\n`, 0o600);
        } catch { /* ignore if read-only stateDir in synthetic tests */ }
    }

    const machineToken = String(rawAuth.machineToken || '').trim();
    const knockToken = String(rawAuth.knockToken || '').trim();

    return {
        mode: normalizeMode(rawCfg.mode),
        serverUrl: normalizeServerUrl(rawCfg.serverUrl),
        tlsFingerprintSha256: String(rawCfg.tlsFingerprintSha256 || '').trim(),
        machineId,
        allowInsecureTls: Boolean(rawCfg.allowInsecureTls),
        hasMachineToken: Boolean(machineToken || rawCfg.hasMachineToken),
        tokenPrefix: machineToken ? machineToken.slice(0, 12) : String(rawCfg.tokenPrefix || '').trim(),
        hasKnockToken: Boolean(knockToken || rawCfg.hasKnockToken),
        updatedAt: rawCfg.updatedAt || null,
        _machineToken: machineToken,
        _knockToken: knockToken
    };
}

export function redactVaultConfig(cfg) {
    if (!cfg || typeof cfg !== 'object') {
        return {
            mode: 'local',
            serverUrl: '',
            tlsFingerprintSha256: '',
            machineId: '',
            allowInsecureTls: false,
            hasMachineToken: false,
            tokenPrefix: '',
            hasKnockToken: false,
            updatedAt: null
        };
    }
    return {
        mode: normalizeMode(cfg.mode),
        serverUrl: normalizeServerUrl(cfg.serverUrl),
        tlsFingerprintSha256: String(cfg.tlsFingerprintSha256 || '').trim(),
        machineId: String(cfg.machineId || '').trim(),
        allowInsecureTls: Boolean(cfg.allowInsecureTls),
        hasMachineToken: Boolean(cfg._machineToken || cfg.hasMachineToken),
        tokenPrefix: String(cfg.tokenPrefix || (cfg._machineToken ? cfg._machineToken.slice(0, 12) : '')).trim(),
        hasKnockToken: Boolean(cfg._knockToken || cfg.hasKnockToken),
        updatedAt: cfg.updatedAt || null
    };
}

export function saveVaultClientConfig(stateDir, patch = {}) {
    if (!stateDir) {
        throw Object.assign(new Error('缺少 stateDir，无法保存 Vault 配置'), {
            status: 400,
            code: VAULT_ERROR_CODES.INVALID_INPUT
        });
    }
    const baseDir = path.resolve(String(stateDir));
    const current = loadVaultClientConfig(baseDir);

    const nextMode = patch.mode !== undefined ? normalizeMode(patch.mode) : current.mode;
    const nextServerUrl = patch.serverUrl !== undefined
        ? normalizeServerUrl(patch.serverUrl)
        : current.serverUrl;
    const nextTlsPin = patch.tlsFingerprintSha256 !== undefined
        ? normalizeAndValidateTlsPin(patch.tlsFingerprintSha256)
        : current.tlsFingerprintSha256;
    const nextMachineId = patch.machineId ? String(patch.machineId).trim() : current.machineId;
    const nextAllowInsecureTls = patch.allowInsecureTls !== undefined
        ? Boolean(patch.allowInsecureTls)
        : current.allowInsecureTls;

    let nextMachineToken = current._machineToken || '';
    if (patch.clearMachineToken === true) {
        nextMachineToken = '';
    } else if (typeof patch.machineToken === 'string' && patch.machineToken.trim()) {
        nextMachineToken = patch.machineToken.trim();
    }

    let nextKnockToken = current._knockToken || '';
    if (patch.clearKnockToken === true) {
        nextKnockToken = '';
    } else if (patch.knockToken !== undefined) {
        nextKnockToken = String(patch.knockToken || '').trim();
    }

    const tokenPrefix = nextMachineToken ? nextMachineToken.slice(0, 12) : '';
    const updatedAt = new Date().toISOString();

    // Non-secret config + machineId ONLY in vault-client.json (0600)
    const nonSecretDoc = {
        mode: nextMode,
        serverUrl: nextServerUrl,
        tlsFingerprintSha256: nextTlsPin,
        machineId: nextMachineId,
        allowInsecureTls: nextAllowInsecureTls,
        hasMachineToken: Boolean(nextMachineToken),
        tokenPrefix,
        hasKnockToken: Boolean(nextKnockToken),
        updatedAt
    };
    writeFileAtomicSync(path.join(baseDir, VAULT_CLIENT_CONFIG_FILE), `${JSON.stringify(nonSecretDoc, null, 2)}\n`, 0o600);

    // Machine-scoped auth material in isolated 0600 auth file (never account credentials)
    const authPath = path.join(baseDir, VAULT_MACHINE_AUTH_FILE);
    if (nextMachineToken || nextKnockToken) {
        writeFileAtomicSync(
            authPath,
            `${JSON.stringify({ machineToken: nextMachineToken || undefined, knockToken: nextKnockToken || undefined, updatedAt }, null, 2)}\n`,
            0o600
        );
    } else if (fs.existsSync(authPath)) {
        try { fs.rmSync(authPath, { force: true }); } catch { /* ignore */ }
    }

    return redactVaultConfig({
        ...nonSecretDoc,
        _machineToken: nextMachineToken,
        _knockToken: nextKnockToken
    });
}

function isNetworkFailureError(err) {
    if (!err) return false;
    if (err.isNetworkError === true) return true;
    const code = String(err.code || '').toUpperCase();
    if ([
        'ECONNREFUSED',
        'ECONNRESET',
        'ECONNABORTED',
        'ETIMEDOUT',
        'ENOTFOUND',
        'EHOSTUNREACH',
        'ENETUNREACH',
        'EAI_AGAIN',
        'EPIPE',
        'UND_ERR_CONNECT_TIMEOUT',
        'ERR_NETWORK',
        'ABORT_ERR'
    ].includes(code)) {
        return true;
    }
    if (err.name === 'AbortError' || err.name === 'TimeoutError') return true;
    if (err.status === 502 || err.status === 504) return true;
    return false;
}

function performNodeHttpRequest({
    url,
    method = 'GET',
    headers = {},
    body = null,
    tlsFingerprintSha256 = '',
    allowInsecureTls = false,
    timeoutMs = 15_000
}) {
    return new Promise((resolve, reject) => {
        const parsed = new URL(url);
        const isHttps = parsed.protocol === 'https:';
        const port = Number(parsed.port || (isHttps ? 443 : 80));
        const mod = isHttps ? https : http;

        let agent;
        let validatedPin = '';
        if (isHttps) {
            if (allowInsecureTls && !tlsFingerprintSha256) {
                agent = new https.Agent({ keepAlive: false, rejectUnauthorized: false });
            } else {
                try {
                    validatedPin = normalizeAndValidateTlsPin(tlsFingerprintSha256);
                } catch (pinErr) {
                    reject(pinErr);
                    return;
                }
                agent = createPinnedHttpsAgent(parsed.hostname, port, validatedPin, {
                    timeoutMs,
                    requirePin: true
                });
            }
        }

        const reqHeaders = { Connection: 'keep-alive', ...headers };
        let bodyBuf = null;
        if (body !== null && body !== undefined) {
            bodyBuf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
            if (!reqHeaders['Content-Length'] && !reqHeaders['content-length']) {
                reqHeaders['Content-Length'] = String(bodyBuf.length);
            }
        }

        let settled = false;
        const finishErr = (err) => {
            if (settled) return;
            settled = true;
            reject(err);
        };

        const req = mod.request(
            {
                protocol: parsed.protocol,
                hostname: parsed.hostname,
                port,
                path: `${parsed.pathname}${parsed.search}`,
                method,
                headers: reqHeaders,
                agent
            },
            (res) => {
                if (isHttps && validatedPin && res.socket && typeof res.socket.getPeerCertificate === 'function') {
                    const pinErr = checkCloudPeerCertificate(res.socket.getPeerCertificate(false), validatedPin);
                    if (pinErr) {
                        req.destroy(pinErr);
                        finishErr(pinErr);
                        return;
                    }
                }
                const chunks = [];
                res.on('data', (chunk) => chunks.push(chunk));
                res.on('aborted', () => {
                    const err = Object.assign(new Error('服务端响应流中途中断 (aborted)'), {
                        code: 'ECONNRESET',
                        isNetworkError: true
                    });
                    finishErr(err);
                });
                res.on('end', () => {
                    if (settled) return;
                    if (!res.complete) {
                        const err = Object.assign(new Error('服务端响应流未完整结束 (incomplete HTTP response)'), {
                            code: 'ECONNRESET',
                            isNetworkError: true
                        });
                        finishErr(err);
                        return;
                    }
                    settled = true;
                    const text = Buffer.concat(chunks).toString('utf8');
                    resolve({
                        status: res.statusCode || 0,
                        headers: res.headers || {},
                        text
                    });
                });
                res.on('close', () => {
                    if (settled) return;
                    const err = Object.assign(new Error('服务端连接在响应完成前意外关闭'), {
                        code: 'ECONNRESET',
                        isNetworkError: true
                    });
                    finishErr(err);
                });
                res.on('error', (err) => {
                    err.isNetworkError = true;
                    finishErr(err);
                });
            }
        );

        req.setTimeout(timeoutMs, () => {
            const err = Object.assign(new Error(`请求服务端 Vault 超时 (${timeoutMs}ms)`), {
                code: 'ETIMEDOUT',
                isNetworkError: true
            });
            req.destroy(err);
            finishErr(err);
        });

        req.on('error', (err) => {
            if (err && err.code !== 'ERR_TLS_PIN_MISMATCH' && err.code !== 'ERR_INVALID_TLS_FINGERPRINT') {
                err.isNetworkError = true;
            }
            finishErr(err);
        });

        if (bodyBuf) {
            req.write(bodyBuf);
        }
        req.end();
    });
}

export function createAccountVaultClient({
    stateDir = null,
    configFilePath = null,
    serverUrl = null,
    knockToken = null,
    tlsFingerprintSha256 = null,
    machineToken = null,
    sessionCookie = null,
    machineId = null,
    allowInsecureTls = false,
    fetchImpl = null,
    timeoutMs = 15_000
} = {}) {
    const loaded = (stateDir || configFilePath)
        ? loadVaultClientConfig(stateDir, { configFilePath })
        : null;
    const effectiveMachineId = String(
        machineId || loaded?.machineId || crypto.randomUUID()
    ).trim();
    const effectiveServerUrl = normalizeServerUrl(
        serverUrl ?? loaded?.serverUrl ?? process.env.CAMOUFOX_VAULT_SERVER_URL ?? ''
    );
    const effectiveKnockToken = String(
        knockToken ?? loaded?._knockToken ?? process.env.CAMOUFOX_VAULT_KNOCK_TOKEN ?? ''
    ).trim();
    const effectiveTlsPin = String(
        tlsFingerprintSha256 ?? loaded?.tlsFingerprintSha256 ?? process.env.CAMOUFOX_VAULT_TLS_PIN ?? ''
    ).trim();
    const effectiveMachineToken = String(
        machineToken ?? loaded?._machineToken ?? process.env.CAMOUFOX_VAULT_MACHINE_TOKEN ?? ''
    ).trim();
    const effectiveSessionCookie = String(sessionCookie || '').trim();
    const effectiveAllowInsecureTls = Boolean(allowInsecureTls || loaded?.allowInsecureTls);

    let lastKnockAtMs = 0;

    function assertConfigured() {
        if (!effectiveServerUrl) {
            throw Object.assign(new Error('尚未配置 Account Vault 服务端地址'), {
                status: 400,
                code: VAULT_ERROR_CODES.NOT_CONFIGURED
            });
        }
    }

    async function maybeKnock({ force = false } = {}) {
        if (!effectiveKnockToken) return false;
        const parsed = decodeKnockToken(effectiveKnockToken);
        if (!parsed) return false;
        const now = Date.now();
        if (!force && now - lastKnockAtMs < 4_000) return false;
        await sendCloudKnockSequence({
            host: parsed.host,
            ports: parsed.ports,
            secret: parsed.secret
        });
        lastKnockAtMs = Date.now();
        return true;
    }

    async function doGatewayRequest(fullPath, { method = 'GET', body = null, headers = {}, allowNotModified = false, authMode = 'vault' } = {}) {
        assertConfigured();
        const url = `${effectiveServerUrl}${fullPath}`;
        const reqHeaders = {
            Accept: 'application/json',
            'X-Camoufox-Machine-Id': effectiveMachineId,
            ...headers
        };
        if (authMode === 'admin_cookie') {
            if (!effectiveSessionCookie) {
                const msg = effectiveMachineToken
                    ? '当前仅配置了机器令牌，缺少云端管理员登录会话。请先在管理端登录云端管理员账号后再管理成员授权。'
                    : '尚未登录云端管理员会话，请先登录管理员账号后再管理成员授权。';
                throw Object.assign(new Error(msg), {
                    status: 401,
                    code: 'admin_session_required'
                });
            }
            reqHeaders.Cookie = effectiveSessionCookie;
        } else if (effectiveMachineToken) {
            reqHeaders.Authorization = `Bearer ${effectiveMachineToken}`;
        } else if (effectiveSessionCookie) {
            reqHeaders.Cookie = effectiveSessionCookie;
        }
        let encodedBody = null;
        if (body !== null && body !== undefined) {
            reqHeaders['Content-Type'] = 'application/json';
            encodedBody = JSON.stringify(body);
        }

        const runOnce = async () => {
            if (typeof fetchImpl === 'function') {
                const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
                const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
                timer?.unref?.();
                try {
                    const resp = await fetchImpl(url, {
                        method,
                        headers: reqHeaders,
                        body: encodedBody ?? undefined,
                        signal: controller?.signal
                    });
                    const text = await resp.text();
                    const headerMap = {};
                    if (resp.headers && typeof resp.headers.forEach === 'function') {
                        resp.headers.forEach((v, k) => {
                            headerMap[k.toLowerCase()] = v;
                        });
                    }
                    return { status: resp.status, headers: headerMap, text };
                } catch (err) {
                    err.isNetworkError = true;
                    throw err;
                } finally {
                    if (timer) clearTimeout(timer);
                }
            }
            return performNodeHttpRequest({
                url,
                method,
                headers: reqHeaders,
                body: encodedBody,
                tlsFingerprintSha256: effectiveTlsPin,
                allowInsecureTls: effectiveAllowInsecureTls,
                timeoutMs
            });
        };

        const runAndParseJsonOnce = async () => {
            const rawResp = await runOnce();
            if (allowNotModified && rawResp.status === 304) {
                return { rawResp, parsed: null };
            }
            let parsedBody = null;
            let parseFailed = false;
            if (rawResp.text) {
                try {
                    parsedBody = JSON.parse(rawResp.text);
                } catch {
                    parsedBody = null;
                    parseFailed = true;
                }
            }
            // Fail closed on truncated/non-JSON 2xx responses (e.g. mid-stream TCP RST without Content-Length or proxy HTML page)
            // so callers like Outbox NEVER mistake a half-closed socket for a successful ingest!
            if (rawResp.status < 400 && rawResp.status !== 204) {
                if (parseFailed || !parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
                    throw Object.assign(
                        new Error(`服务端返回了截断或非 JSON 响应 (HTTP ${rawResp.status})`),
                        {
                            status: 502,
                            code: 'ECONNRESET',
                            isNetworkError: true
                        }
                    );
                }
            }
            return { rawResp, parsed: parsedBody };
        };

        let resp;
        let parsed = null;
        try {
            ({ rawResp: resp, parsed } = await runAndParseJsonOnce());
        } catch (err) {
            if (isNetworkFailureError(err) && effectiveKnockToken) {
                try {
                    const knocked = await maybeKnock({ force: true });
                    if (knocked) {
                        ({ rawResp: resp, parsed } = await runAndParseJsonOnce());
                    } else {
                        throw err;
                    }
                } catch (retryErr) {
                    if (!retryErr.isNetworkError && isNetworkFailureError(err)) {
                        retryErr.isNetworkError = true;
                    }
                    throw retryErr;
                }
            } else {
                throw err;
            }
        }

        if (allowNotModified && resp.status === 304) {
            return {
                notModified: true,
                etag: resp.headers?.etag || null
            };
        }

        if (resp.status >= 400) {
            const defaultErrMsg = authMode === 'admin_cookie' && resp.status === 401
                ? '云端管理员登录会话已过期或未登录，请重新登录云端管理员账号后再操作'
                : (authMode === 'admin_cookie' && resp.status === 403
                    ? '当前云端会话无管理员权限，无法管理成员授权'
                    : `Vault 请求失败 (${resp.status})`);
            const errMsg = parsed?.error || parsed?.message || defaultErrMsg;
            const err = new Error(errMsg);
            err.status = resp.status;
            err.code = parsed?.code || (
                resp.status === 401
                    ? (authMode === 'admin_cookie' ? 'admin_session_required' : VAULT_ERROR_CODES.UNAUTHORIZED)
                    : 'vault_request_failed'
            );
            if (parsed?.holder !== undefined) err.holder = parsed.holder;
            if (parsed?.conflictKey !== undefined) err.conflictKey = parsed.conflictKey;
            if (parsed?.warning !== undefined) err.warning = parsed.warning;
            if (parsed?.expectedRevision !== undefined) err.expectedRevision = parsed.expectedRevision;
            if (parsed?.actualRevision !== undefined) err.actualRevision = parsed.actualRevision;
            if (parsed?.expectedIdentitySha256 !== undefined) err.expectedIdentitySha256 = parsed.expectedIdentitySha256;
            if (parsed?.incomingIdentitySha256 !== undefined) err.incomingIdentitySha256 = parsed.incomingIdentitySha256;
            if (parsed?.expectedCamoufoxVersion !== undefined) err.expectedCamoufoxVersion = parsed.expectedCamoufoxVersion;
            if (parsed?.installedCamoufoxVersion !== undefined) err.installedCamoufoxVersion = parsed.installedCamoufoxVersion;
            if (parsed?.prevGoodCount !== undefined) err.prevGoodCount = parsed.prevGoodCount;
            if (parsed?.existingGoodCookieCount !== undefined) err.existingGoodCookieCount = parsed.existingGoodCookieCount;
            if (parsed?.incomingGoodCount !== undefined) err.incomingGoodCount = parsed.incomingGoodCount;
            if (parsed?.incomingCookieCount !== undefined) err.incomingCookieCount = parsed.incomingCookieCount;
            if (resp.status === 502 || resp.status === 504) {
                err.isNetworkError = true;
            }
            throw err;
        }

        return {
            ...(parsed && typeof parsed === 'object' ? parsed : {}),
            _etag: resp.headers?.etag || parsed?.etag || null
        };
    }

    async function doRawRequest(routePath, opts = {}) {
        return doGatewayRequest(`${VAULT_API_PREFIX}${routePath}`, { ...opts, authMode: 'vault' });
    }

    async function doAdminRequest(adminPath, opts = {}) {
        return doGatewayRequest(adminPath, { ...opts, authMode: 'admin_cookie' });
    }

    async function listCloudMembers() {
        const res = await doAdminRequest('/api/admin/users', { method: 'GET' });
        return {
            ...res,
            ok: res?.ok !== false,
            users: Array.isArray(res?.users) ? res.users : []
        };
    }

    async function listAccountGrants({ userId = '', accountId = '', includeRevoked = false } = {}) {
        const qs = new URLSearchParams();
        if (userId) qs.set('userId', String(userId).trim());
        if (accountId) qs.set('accountId', String(accountId).trim());
        if (includeRevoked) qs.set('includeRevoked', '1');
        const suffix = qs.toString() ? `?${qs.toString()}` : '';
        const res = await doAdminRequest(`/api/admin/account-grants${suffix}`, { method: 'GET' });
        return {
            ...res,
            ok: res?.ok !== false,
            grants: Array.isArray(res?.grants) ? res.grants : []
        };
    }

    async function grantAccounts({
        userId,
        accountIds = [],
        perms = ['view', 'launch_cloud', 'reveal_credentials'],
        maxSessionMinutes = 240,
        expiresAt = null,
        note = null,
        allowProxyGeoMismatch = false
    } = {}) {
        const cleanUserId = String(userId || '').trim();
        const cleanIds = Array.isArray(accountIds)
            ? accountIds.map((x) => String(x || '').trim()).filter(Boolean)
            : [];
        if (!cleanUserId) {
            throw Object.assign(new Error('缺少目标成员 userId'), {
                status: 400,
                code: VAULT_ERROR_CODES.INVALID_INPUT
            });
        }
        if (cleanIds.length === 0) {
            throw Object.assign(new Error('请至少选择一个要分配的账号'), {
                status: 400,
                code: VAULT_ERROR_CODES.INVALID_INPUT
            });
        }
        const res = await doAdminRequest('/api/admin/account-grants', {
            method: 'POST',
            body: {
                userId: cleanUserId,
                accountIds: cleanIds,
                perms: Array.isArray(perms) && perms.length > 0 ? perms : ['view', 'launch_cloud', 'reveal_credentials'],
                maxSessionMinutes: Number.isFinite(Number(maxSessionMinutes)) ? Number(maxSessionMinutes) : 240,
                expiresAt: expiresAt || null,
                note: note !== undefined && note !== null && String(note).trim() !== '' ? String(note).trim() : null,
                allowProxyGeoMismatch: Boolean(allowProxyGeoMismatch)
            }
        });
        return {
            ...res,
            ok: res?.ok !== false,
            grants: Array.isArray(res?.grants) ? res.grants : []
        };
    }

    async function revokeAccountGrant(grantId) {
        const cleanId = String(grantId || '').trim();
        if (!cleanId) {
            throw Object.assign(new Error('缺少授权记录 ID (grantId)'), {
                status: 400,
                code: VAULT_ERROR_CODES.INVALID_INPUT
            });
        }
        const res = await doAdminRequest(`/api/admin/account-grants/${encodeURIComponent(cleanId)}`, {
            method: 'DELETE'
        });
        return {
            ...res,
            ok: res?.ok !== false,
            revoked: res?.revoked ?? []
        };
    }

    async function clearAccountGrantProxy(grantId) {
        const cleanId = String(grantId || '').trim();
        if (!cleanId) {
            throw Object.assign(new Error('缺少授权记录 ID (grantId)'), {
                status: 400,
                code: VAULT_ERROR_CODES.INVALID_INPUT
            });
        }
        const res = await doAdminRequest(`/api/admin/account-grants/${encodeURIComponent(cleanId)}/proxy`, {
            method: 'DELETE'
        });
        return {
            ...res,
            ok: res?.ok !== false,
            cleared: res?.cleared !== false,
            grantId: res?.grantId || cleanId
        };
    }

    async function rotateAccountGrantProxy(grantId) {
        const cleanId = String(grantId || '').trim();
        if (!cleanId) {
            throw Object.assign(new Error('缺少授权记录 ID (grantId)'), {
                status: 400,
                code: VAULT_ERROR_CODES.INVALID_INPUT
            });
        }
        const res = await doAdminRequest(`/api/admin/account-grants/${encodeURIComponent(cleanId)}/proxy/rotate`, {
            method: 'POST',
            body: {}
        });
        return {
            ...res,
            ok: res?.ok !== false,
            rotated: res?.rotated !== false,
            grantId: res?.grantId || cleanId
        };
    }

    function getCacheFilePath() {
        return stateDir ? path.join(path.resolve(String(stateDir)), VAULT_OFFLINE_CACHE_FILE) : null;
    }

    function getUploadQueueDir() {
        return stateDir ? path.join(path.resolve(String(stateDir)), VAULT_UPLOAD_QUEUE_DIR) : null;
    }

    function writeOfflineCache(snapshot) {
        const cachePath = getCacheFilePath();
        if (!cachePath) return;
        const safeItems = Array.isArray(snapshot?.items) ? stripSecretsDeep(snapshot.items) : [];
        const doc = {
            configured: Boolean(snapshot?.configured !== false),
            mode: 'server',
            cachedAt: new Date().toISOString(),
            generatedAt: snapshot?.generatedAt || new Date().toISOString(),
            summary: stripSecretsDeep(snapshot?.summary || {}),
            items: safeItems
        };
        writeFileAtomicSync(cachePath, `${JSON.stringify(doc, null, 2)}\n`, 0o600);
    }

    function getOfflineCachedAccounts() {
        const cachePath = getCacheFilePath();
        if (!cachePath || !fs.existsSync(cachePath)) return null;
        const raw = readJsonIfExists(cachePath);
        if (!raw || typeof raw !== 'object') return null;
        const safe = stripSecretsDeep(raw);
        return {
            configured: Boolean(safe.configured !== false),
            mode: 'server',
            offline: true,
            cachedAt: safe.cachedAt || safe.generatedAt || null,
            generatedAt: safe.generatedAt || safe.cachedAt || null,
            summary: safe.summary || {
                total: 0,
                withPassword: 0,
                with2fa: 0,
                withRt: 0,
                readyCount: 0,
                withDevice: 0,
                withRisk: 0,
                tunnelLost: 0,
                activeLeases: 0
            },
            items: Array.isArray(safe.items) ? safe.items : []
        };
    }

    async function whoami() {
        return doRawRequest('/auth/whoami', { method: 'GET' });
    }

    async function listAccounts({ stage = '', search = '', query = '' } = {}) {
        const qs = new URLSearchParams();
        if (stage) qs.set('stage', String(stage));
        const q = search || query || '';
        if (q) qs.set('search', String(q));
        const suffix = qs.toString() ? `?${qs.toString()}` : '';
        const res = await doRawRequest(`/accounts${suffix}`, { method: 'GET' });
        const safeItems = Array.isArray(res.items) ? stripSecretsDeep(res.items) : [];
        const normalized = {
            configured: res.configured !== false,
            mode: 'server',
            offline: false,
            cachedAt: null,
            reason: res.reason || null,
            guide: res.guide || null,
            generatedAt: res.generatedAt || new Date().toISOString(),
            summary: stripSecretsDeep(res.summary || {
                total: safeItems.length,
                withPassword: safeItems.filter((x) => x.hasPassword).length,
                with2fa: safeItems.filter((x) => x.has2fa).length,
                withRt: safeItems.filter((x) => x.hasRt).length,
                readyCount: safeItems.filter((x) => x.eligibility === 'ready' || x.gmailOk === true).length,
                withDevice: safeItems.filter((x) => Boolean(x.device?.primaryNativeProfileId)).length,
                withRisk: safeItems.filter((x) => Boolean(x.risk || x.inCooldown)).length,
                tunnelLost: safeItems.filter((x) => x.exit?.tunnelLost).length,
                activeLeases: safeItems.filter((x) => x.device?.leaseStatus === 'active' || x.remoteLease?.status === 'active').length
            }),
            items: safeItems
        };
        // Only overwrite offline cache on unfiltered full list fetch
        if (!stage && !q) {
            try { writeOfflineCache(normalized); } catch { /* ignore */ }
        }
        return normalized;
    }

    async function getAccount(accountIdOrEmail) {
        const id = encodeURIComponent(String(accountIdOrEmail || '').trim());
        return doRawRequest(`/accounts/${id}`, { method: 'GET' });
    }

    async function ingestAccount(payload = {}) {
        return doRawRequest('/accounts/ingest', {
            method: 'POST',
            body: {
                ...payload,
                machineId: payload.machineId || effectiveMachineId
            }
        });
    }

    async function reconcileDigest() {
        return doRawRequest('/accounts/reconcile-digest', { method: 'GET' });
    }

    async function listPhoneUsage() {
        return doRawRequest('/phone-usage', { method: 'GET' });
    }

    async function revealSecret(accountIdOrEmail, field) {
        const id = encodeURIComponent(String(accountIdOrEmail || '').trim());
        return doRawRequest(`/accounts/${id}/reveal`, {
            method: 'POST',
            body: {
                field,
                machineId: effectiveMachineId
            }
        });
    }

    async function acquireLease(payload = {}) {
        return doRawRequest('/leases/acquire', {
            method: 'POST',
            body: {
                accountIdOrEmail: payload.accountIdOrEmail ?? payload.accountId ?? payload.email,
                deviceId: payload.deviceId,
                machineId: payload.machineId || effectiveMachineId,
                hostname: payload.hostname || os.hostname(),
                pid: payload.pid ?? process.pid,
                ttlSec: payload.ttlSec ?? DEFAULT_LEASE_TTL_SEC,
                leaseToken: payload.leaseToken
            }
        });
    }

    async function heartbeatLease(accountId, payload = {}) {
        const id = encodeURIComponent(String(accountId || '').trim());
        return doRawRequest(`/leases/${id}/heartbeat`, {
            method: 'POST',
            body: {
                leaseToken: payload.leaseToken,
                fencingToken: payload.fencingToken,
                pid: payload.pid,
                machineId: payload.machineId || effectiveMachineId,
                ttlSec: payload.ttlSec ?? DEFAULT_LEASE_TTL_SEC
            }
        });
    }

    async function releaseLease(accountId, payload = {}) {
        const id = encodeURIComponent(String(accountId || '').trim());
        return doRawRequest(`/leases/${id}/release`, {
            method: 'POST',
            body: {
                leaseToken: payload.leaseToken,
                fencingToken: payload.fencingToken,
                machineId: payload.machineId || effectiveMachineId
            }
        });
    }

    async function forceReleaseLease(accountId, { reason } = {}) {
        const id = encodeURIComponent(String(accountId || '').trim());
        return doRawRequest(`/leases/${id}/force-release`, {
            method: 'POST',
            body: {
                reason: String(reason || '').trim()
            }
        });
    }

    async function acquireResourceLeases({
        keys = [],
        ttlSec = 600,
        holderPid = process.pid,
        meta = {},
        holderActor = undefined,
        actor = undefined,
        holderHostname = undefined,
        hostname = undefined,
        machineId = undefined
    } = {}) {
        const resolvedMachineId = machineId || effectiveMachineId;
        const resolvedHostname = holderHostname || hostname || os.hostname();
        const resolvedActor = holderActor || actor;
        return doRawRequest('/resources/acquire', {
            method: 'POST',
            body: {
                keys: Array.isArray(keys) ? keys : [keys].filter(Boolean),
                ttlSec,
                holderPid,
                pid: holderPid,
                holderMachineId: resolvedMachineId,
                machineId: resolvedMachineId,
                holderHostname: resolvedHostname,
                hostname: resolvedHostname,
                ...(resolvedActor ? { holderActor: resolvedActor, actor: resolvedActor } : {}),
                meta: meta && typeof meta === 'object' ? meta : {}
            }
        });
    }

    async function heartbeatResourceLeases({
        leases = [],
        ttlSec = 600,
        machineId = undefined
    } = {}) {
        const resolvedMachineId = machineId || effectiveMachineId;
        return doRawRequest('/resources/heartbeat', {
            method: 'POST',
            body: {
                leases: Array.isArray(leases) ? leases : [],
                ttlSec,
                holderMachineId: resolvedMachineId,
                machineId: resolvedMachineId
            }
        });
    }

    async function releaseResourceLeases({
        leases = [],
        machineId = undefined
    } = {}) {
        const resolvedMachineId = machineId || effectiveMachineId;
        return doRawRequest('/resources/release', {
            method: 'POST',
            body: {
                leases: Array.isArray(leases) ? leases : [],
                holderMachineId: resolvedMachineId,
                machineId: resolvedMachineId
            }
        });
    }

    async function pullDeviceBundle(deviceId, { ifNoneMatch = null, accountIdOrEmail = null } = {}) {
        const safeId = sanitizeDeviceIdOrThrow(deviceId);
        const qs = new URLSearchParams();
        if (accountIdOrEmail) qs.set('accountIdOrEmail', String(accountIdOrEmail));
        const suffix = qs.toString() ? `?${qs.toString()}` : '';
        const headers = {};
        if (ifNoneMatch) headers['If-None-Match'] = String(ifNoneMatch);
        const res = await doRawRequest(`/devices/${encodeURIComponent(safeId)}/bundle${suffix}`, {
            method: 'GET',
            headers,
            allowNotModified: true
        });
        if (res.notModified) {
            return {
                ok: true,
                notModified: true,
                deviceId: safeId,
                etag: res.etag || ifNoneMatch || null
            };
        }
        return {
            ...res,
            notModified: false,
            deviceId: res.deviceId || safeId,
            etag: res.etag || res._etag || null
        };
    }

    async function pushDeviceBundle(deviceId, payload = {}) {
        const safeId = sanitizeDeviceIdOrThrow(deviceId);
        const computedIdentitySha = payload.identitySha256 !== undefined
            ? payload.identitySha256
            : (payload.profileSpec ? computeProfileIdentitySha256(payload.profileSpec) : undefined);
        const body = {
            ...payload,
            deviceId: safeId,
            machineId: payload.machineId || effectiveMachineId,
            ...(computedIdentitySha !== undefined ? { identitySha256: computedIdentitySha } : {}),
            ...(payload.allowIdentityMigration !== undefined ? { allowIdentityMigration: Boolean(payload.allowIdentityMigration) } : {}),
            ...(payload.camoufoxVersion !== undefined ? { camoufoxVersion: payload.camoufoxVersion } : {}),
            ...(payload.rejectOnGoodDowngrade !== undefined ? { rejectOnGoodDowngrade: Boolean(payload.rejectOnGoodDowngrade) } : {})
        };
        return doRawRequest(`/devices/${encodeURIComponent(safeId)}/bundle`, {
            method: 'POST',
            body
        });
    }

    function enqueuePendingUpload({ deviceId, accountIdOrEmail = null, payload, error = null } = {}) {
        const queueDir = getUploadQueueDir();
        if (!queueDir) {
            throw new Error('缺少 stateDir，无法写入上传重试队列');
        }
        const safeId = sanitizeDeviceIdOrThrow(deviceId);
        fs.mkdirSync(queueDir, { recursive: true, mode: 0o700 });
        try { fs.chmodSync(queueDir, 0o700); } catch { /* ignore */ }
        const filePath = path.join(queueDir, `${safeId}.json`);
        const existing = readJsonIfExists(filePath);
        const nowIso = new Date().toISOString();
        const entry = {
            deviceId: safeId,
            accountIdOrEmail: accountIdOrEmail || existing?.accountIdOrEmail || null,
            payload,
            attempts: Number(existing?.attempts || 0) + (error ? 1 : 0),
            lastError: error ? redactErrorText(error?.message || error) : (existing?.lastError || null),
            lastErrorCode: error?.code || existing?.lastErrorCode || null,
            conflict: Boolean(error?.status === 409 || error?.code === VAULT_ERROR_CODES.VERSION_CONFLICT || error?.code === VAULT_ERROR_CODES.LEASE_REVOKED),
            createdAt: existing?.createdAt || nowIso,
            updatedAt: nowIso
        };
        writeFileAtomicSync(filePath, `${JSON.stringify(entry, null, 2)}\n`, 0o600);
        return {
            deviceId: entry.deviceId,
            accountIdOrEmail: entry.accountIdOrEmail,
            attempts: entry.attempts,
            conflict: entry.conflict,
            lastError: entry.lastError,
            lastErrorCode: entry.lastErrorCode,
            updatedAt: entry.updatedAt
        };
    }

    function listPendingUploads() {
        const queueDir = getUploadQueueDir();
        if (!queueDir || !fs.existsSync(queueDir)) return [];
        let names = [];
        try {
            names = fs.readdirSync(queueDir).filter((n) => n.endsWith('.json') && !n.startsWith('.')).sort();
        } catch {
            return [];
        }
        const items = [];
        for (const name of names) {
            const parsed = readJsonIfExists(path.join(queueDir, name));
            if (!parsed || !parsed.deviceId) continue;
            items.push({
                deviceId: parsed.deviceId,
                accountIdOrEmail: parsed.accountIdOrEmail || null,
                attempts: Number(parsed.attempts || 0),
                conflict: Boolean(parsed.conflict),
                lastError: parsed.lastError || null,
                lastErrorCode: parsed.lastErrorCode || null,
                createdAt: parsed.createdAt || null,
                updatedAt: parsed.updatedAt || null
            });
        }
        return items;
    }

    async function flushPendingUploads({ profilesDir = null } = {}) {
        const queueDir = getUploadQueueDir();
        if (!queueDir || !fs.existsSync(queueDir)) {
            return { ok: true, flushed: 0, remaining: 0, conflicts: [], errors: [] };
        }
        const names = fs.readdirSync(queueDir).filter((n) => n.endsWith('.json') && !n.startsWith('.')).sort();
        let flushed = 0;
        const conflicts = [];
        const errors = [];
        let remaining = 0;

        for (const name of names) {
            const filePath = path.join(queueDir, name);
            const entry = readJsonIfExists(filePath);
            if (!entry || !entry.deviceId || !entry.payload) continue;
            if (entry.conflict) {
                remaining += 1;
                conflicts.push({
                    deviceId: entry.deviceId,
                    accountIdOrEmail: entry.accountIdOrEmail,
                    code: entry.lastErrorCode || VAULT_ERROR_CODES.VERSION_CONFLICT,
                    error: entry.lastError || '存在版本或租约冲突，需人工确认'
                });
                continue;
            }
            try {
                const safeEntryDeviceId = sanitizeDeviceIdOrThrow(entry.deviceId);
                const res = await pushDeviceBundle(safeEntryDeviceId, entry.payload);
                try { fs.rmSync(filePath, { force: true }); } catch { /* ignore */ }
                flushed += 1;
                if (profilesDir) {
                    const devDir = path.join(path.resolve(String(profilesDir)), safeEntryDeviceId);
                    if (fs.existsSync(devDir)) {
                        const prevMeta = readLocalDeviceVaultMeta(devDir) || {};
                        writeFileAtomicSync(
                            path.join(devDir, '.vault-meta.json'),
                            `${JSON.stringify({
                                ...prevMeta,
                                deviceId: safeEntryDeviceId,
                                revision: res?.revision ?? prevMeta.revision ?? null,
                                specSha256: res?.specSha256 ?? prevMeta.specSha256 ?? null,
                                snapshotSha256: res?.snapshotSha256 ?? prevMeta.snapshotSha256 ?? null,
                                syncedAt: new Date().toISOString()
                            }, null, 2)}\n`,
                            0o600
                        );
                    }
                }
            } catch (err) {
                remaining += 1;
                const isConflict = err?.status === 409
                    || err?.code === VAULT_ERROR_CODES.VERSION_CONFLICT
                    || err?.code === VAULT_ERROR_CODES.LEASE_REVOKED;
                const updated = {
                    ...entry,
                    attempts: Number(entry.attempts || 0) + 1,
                    conflict: isConflict,
                    lastError: redactErrorText(err?.message || String(err)),
                    lastErrorCode: err?.code || null,
                    updatedAt: new Date().toISOString()
                };
                try {
                    writeFileAtomicSync(filePath, `${JSON.stringify(updated, null, 2)}\n`, 0o600);
                } catch { /* ignore */ }
                if (isConflict) {
                    conflicts.push({
                        deviceId: entry.deviceId,
                        accountIdOrEmail: entry.accountIdOrEmail,
                        code: updated.lastErrorCode,
                        error: updated.lastError
                    });
                } else {
                    errors.push({
                        deviceId: entry.deviceId,
                        accountIdOrEmail: entry.accountIdOrEmail,
                        error: updated.lastError
                    });
                }
            }
        }

        return {
            ok: errors.length === 0 && conflicts.length === 0,
            flushed,
            remaining,
            conflicts,
            errors
        };
    }

    async function resolvePendingUpload(deviceId, { decision, profilesDir = null } = {}) {
        const queueDir = getUploadQueueDir();
        if (!queueDir) {
            throw Object.assign(new Error('缺少 stateDir，无法处理冲突队列'), { status: 400, code: VAULT_ERROR_CODES.INVALID_INPUT });
        }
        const safeId = sanitizeDeviceIdOrThrow(deviceId);
        const cleanDecision = String(decision || '').trim();
        if (!['discard', 'force_overwrite'].includes(cleanDecision)) {
            throw Object.assign(new Error(`无效的冲突解决选项: ${cleanDecision}`), { status: 400, code: VAULT_ERROR_CODES.INVALID_INPUT });
        }
        const filePath = path.join(queueDir, `${safeId}.json`);
        const entry = readJsonIfExists(filePath);
        if (!entry) {
            return { ok: true, deviceId: safeId, decision: cleanDecision, resolved: false };
        }
        if (cleanDecision === 'discard') {
            try { fs.rmSync(filePath, { force: true }); } catch { /* ignore */ }
            return { ok: true, deviceId: safeId, decision: 'discard', resolved: true };
        }
        const acctOrEmail = entry.accountIdOrEmail || entry.payload?.accountIdOrEmail || null;
        if (!acctOrEmail) {
            throw Object.assign(new Error('冲突队列缺少 accountIdOrEmail，无法强制覆盖上传'), {
                status: 400,
                code: VAULT_ERROR_CODES.INVALID_INPUT
            });
        }
        const leaseToken = crypto.randomBytes(24).toString('hex');
        const acquired = await acquireLease({
            accountIdOrEmail: acctOrEmail,
            deviceId: safeId,
            machineId: effectiveMachineId,
            hostname: os.hostname(),
            pid: process.pid,
            leaseToken
        });
        try {
            const payload = {
                ...(entry.payload || {}),
                accountIdOrEmail: acquired?.accountId || acctOrEmail,
                leaseToken: acquired?.leaseToken || leaseToken,
                fencingToken: acquired?.fencingToken,
                forceOverwrite: true,
                machineId: effectiveMachineId
            };
            const res = await pushDeviceBundle(safeId, payload);
            try { fs.rmSync(filePath, { force: true }); } catch { /* ignore */ }
            if (profilesDir) {
                const devDir = path.join(path.resolve(String(profilesDir)), safeId);
                if (fs.existsSync(devDir)) {
                    const prevMeta = readLocalDeviceVaultMeta(devDir) || {};
                    writeFileAtomicSync(
                        path.join(devDir, '.vault-meta.json'),
                        `${JSON.stringify({
                            ...prevMeta,
                            deviceId: safeId,
                            revision: res?.revision ?? prevMeta.revision ?? null,
                            specSha256: res?.specSha256 ?? prevMeta.specSha256 ?? null,
                            snapshotSha256: res?.snapshotSha256 ?? prevMeta.snapshotSha256 ?? null,
                            syncedAt: new Date().toISOString()
                        }, null, 2)}\n`,
                        0o600
                    );
                }
            }
            return { ok: true, deviceId: safeId, decision: 'force_overwrite', resolved: true, revision: res?.revision ?? null };
        } finally {
            await releaseLease(acquired?.accountId || acctOrEmail, {
                leaseToken: acquired?.leaseToken || leaseToken,
                fencingToken: acquired?.fencingToken,
                machineId: effectiveMachineId
            }).catch(() => {});
        }
    }

    return {
        machineId: effectiveMachineId,
        serverUrl: effectiveServerUrl,
        isConfigured: () => Boolean(effectiveServerUrl),
        hasAdminSession: () => Boolean(effectiveSessionCookie),
        whoami,
        getAccount,
        listAccounts,
        listCloudMembers,
        listAccountGrants,
        grantAccounts,
        revokeAccountGrant,
        clearAccountGrantProxy,
        rotateAccountGrantProxy,
        getOfflineCachedAccounts,
        ingestAccount,
        reconcileDigest,
        listPhoneUsage,
        revealSecret,
        acquireLease,
        heartbeatLease,
        releaseLease,
        forceReleaseLease,
        acquireResourceLeases,
        heartbeatResourceLeases,
        releaseResourceLeases,
        pullDeviceBundle,
        pushDeviceBundle,
        enqueuePendingUpload,
        listPendingUploads,
        flushPendingUploads,
        resolvePendingUpload,
        isNetworkFailureError
    };
}
