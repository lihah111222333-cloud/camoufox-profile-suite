#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Migrate local farm/state + profiles/ into Account Vault Server Store.
// Supports --dry-run (default), --apply, and --verify.
// Security invariants:
//   - NEVER prints passwords, 2FA seeds, otpauth URIs, OAuth tokens, proxy passwords, or cookies.
//   - Strips all historical plaintext secrets from accounts-qr.jsonl before ingest.
//   - Strips machine-local profileDir / storageStatePath from profile.json.
//   - Strictly excludes traffic/ and cache directories from device uploads.
//   - Does NOT modify or delete local source files.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { loadCredentials, readAll as readAllCreds } from '../../farm/core/credentials.mjs';
import { inspectProfileLease, profileIdForAccount } from '../../farm/core/account-profile.mjs';
import {
    resolveAccountProfilesDir,
    resolveFarmStateDir,
    resolveVaultClientStateDir,
} from '../../farm/core/state-dir.mjs';
import {
    DEVICE_SYNC_EXCLUDED_TOP_DIRS,
    FORBIDDEN_EVENT_SECRET_KEYS,
    GOOD_STATE_MIN_LOGIN_COOKIES,
    PROFILE_SPEC_SCHEMA_VERSION,
    computeProfileIdentitySha256,
    extractImmutableProfileIdentity,
} from '../cloud-server/account-vault-contract.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '../..');

const GOOGLE_LOGIN_COOKIE_NAMES = new Set([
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

const FORBIDDEN_KEY_SET = new Set(FORBIDDEN_EVENT_SECRET_KEYS.map((k) => k.toLowerCase()));

function normalizeEmail(raw) {
    return String(raw || '').trim().toLowerCase();
}

function sha256Hex(input) {
    return crypto.createHash('sha256').update(input).digest('hex');
}

export function stripSecretKeysDeep(value) {
    if (Array.isArray(value)) {
        return value.map((item) => stripSecretKeysDeep(item));
    }
    if (!value || typeof value !== 'object') {
        return value;
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) {
        if (FORBIDDEN_KEY_SET.has(k.toLowerCase())) continue;
        out[k] = stripSecretKeysDeep(v);
    }
    return out;
}

export function countStrippedSecretKeys(value) {
    if (Array.isArray(value)) {
        return value.reduce((acc, item) => acc + countStrippedSecretKeys(item), 0);
    }
    if (!value || typeof value !== 'object') return 0;
    let count = 0;
    for (const [k, v] of Object.entries(value)) {
        if (FORBIDDEN_KEY_SET.has(k.toLowerCase())) {
            if (v !== undefined && v !== null && v !== '') count += 1;
        } else {
            count += countStrippedSecretKeys(v);
        }
    }
    return count;
}

export function stripLocalPathsFromProfileSpec(profileSpec) {
    if (!profileSpec || typeof profileSpec !== 'object') return null;
    const cloned = JSON.parse(JSON.stringify(profileSpec));
    cloned.profileDir = '';
    cloned.storageStatePath = '';
    return cloned;
}

export function countLoginCookiesFromObject(storageState, nowMs = Date.now()) {
    const cookies = Array.isArray(storageState?.cookies) ? storageState.cookies : [];
    const seen = new Set();
    const nowSec = nowMs / 1000;
    for (const c of cookies) {
        const name = String(c?.name || '');
        if (!name || !GOOGLE_LOGIN_COOKIE_NAMES.has(name)) continue;
        if (c?.value === undefined || c?.value === null || String(c.value) === '') continue;
        const domain = String(c?.domain || '').trim().toLowerCase();
        if (domain) {
            const normDomain = domain.startsWith('.') ? domain.slice(1) : domain;
            const isGoogleDomain = normDomain === 'google.com'
                || normDomain.endsWith('.google.com')
                || normDomain === 'youtube.com'
                || normDomain.endsWith('.youtube.com');
            if (!isGoogleDomain) continue;
        }
        const exp = Number(c?.expires);
        if (Number.isFinite(exp) && exp > 0 && exp <= nowSec) continue;
        seen.add(`${domain}::${name}`);
    }
    return seen.size;
}

function readJsonlRows(filePath) {
    if (!filePath || !fs.existsSync(filePath)) return [];
    const out = [];
    for (const line of fs.readFileSync(filePath, 'utf8').split('\n')) {
        if (!line.trim()) continue;
        try {
            const parsed = JSON.parse(line);
            if (parsed && typeof parsed === 'object') out.push(parsed);
        } catch {
            // ignore malformed lines
        }
    }
    return out;
}

function readJsonObject(filePath) {
    if (!filePath || !fs.existsSync(filePath)) return {};
    try {
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch {
        return {};
    }
}

function directoryByteSize(dirPath) {
    if (!fs.existsSync(dirPath)) return 0;
    let total = 0;
    const stack = [dirPath];
    while (stack.length) {
        const cur = stack.pop();
        let entries = [];
        try {
            entries = fs.readdirSync(cur, { withFileTypes: true });
        } catch {
            continue;
        }
        for (const ent of entries) {
            const full = path.join(cur, ent.name);
            if (ent.isDirectory()) {
                stack.push(full);
            } else if (ent.isFile()) {
                try { total += fs.statSync(full).size; } catch { /* ignore */ }
            }
        }
    }
    return total;
}

function resolveDefaultStateDir(env = process.env) {
    if (env.CAMOUFOX_FARM_STATE_DIR) return path.resolve(env.CAMOUFOX_FARM_STATE_DIR);
    if (env.CAMOUFOX_FARM_ROOT) return path.join(path.resolve(env.CAMOUFOX_FARM_ROOT), 'state');
    return resolveFarmStateDir(env);
}

function resolveDefaultProfilesDir(env = process.env) {
    return resolveAccountProfilesDir(env);
}

let cachedInstalledCamoufoxVersion;
function detectInstalledCamoufoxVersion() {
    if (cachedInstalledCamoufoxVersion !== undefined) return cachedInstalledCamoufoxVersion;
    const envVer = pickStr(process.env.CAMOUFOX_VERSION || process.env.CAMOUFOX_RELEASE);
    if (envVer) {
        cachedInstalledCamoufoxVersion = envVer;
        return envVer;
    }
    const pinCandidates = [
        path.join(REPO_ROOT, 'node_modules', 'camoufox', 'dist', 'data-files', 'browser-pin.json'),
        path.join(REPO_ROOT, 'fingerprint', 'node_modules', 'camoufox', 'dist', 'data-files', 'browser-pin.json'),
    ];
    for (const pinPath of pinCandidates) {
        if (!fs.existsSync(pinPath)) continue;
        try {
            const parsed = JSON.parse(fs.readFileSync(pinPath, 'utf8'));
            const ver = pickStr(parsed?.version);
            const rel = pickStr(parsed?.release);
            if (ver) {
                cachedInstalledCamoufoxVersion = rel ? `${ver}-${rel}` : ver;
                return cachedInstalledCamoufoxVersion;
            }
        } catch {
            // ignore malformed pin
        }
    }
    cachedInstalledCamoufoxVersion = null;
    return null;
}

function detectSpecCamoufoxVersion(profileSpec, immutableIdentity) {
    const explicit = pickStr(
        immutableIdentity?.camoufoxRelease
        || profileSpec?.immutable?.camoufoxRelease
        || profileSpec?.immutable?.camoufoxVersion
        || profileSpec?.camoufoxRelease
        || profileSpec?.camoufoxVersion
    );
    if (explicit) return explicit;
    if (immutableIdentity?.firefoxMajor !== null && immutableIdentity?.firefoxMajor !== undefined) {
        return String(immutableIdentity.firefoxMajor);
    }
    return detectInstalledCamoufoxVersion();
}

function detectSpecSchemaVersion(profileSpec) {
    if (!profileSpec || typeof profileSpec !== 'object') return 1;
    const explicit = Number(profileSpec.schemaVersion ?? profileSpec.specSchemaVersion);
    if (Number.isInteger(explicit) && explicit >= 1) return explicit;
    if (profileSpec.immutable && typeof profileSpec.immutable === 'object' && !Array.isArray(profileSpec.immutable)) {
        return PROFILE_SPEC_SCHEMA_VERSION;
    }
    return 1;
}

function pickStr(v, fallback = null) {
    if (v === null || v === undefined) return fallback;
    const s = String(v).trim();
    return s || fallback;
}

function latestIso(a, b) {
    if (!a) return b || null;
    if (!b) return a;
    const ta = Date.parse(a);
    const tb = Date.parse(b);
    if (Number.isFinite(ta) && Number.isFinite(tb)) return tb >= ta ? b : a;
    return b > a ? b : a;
}

function scanDevicesForMigration(profilesDir) {
    const byAcctId = new Map();
    const byDirName = new Map();
    if (!profilesDir || !fs.existsSync(profilesDir)) {
        return { byAcctId, byDirName };
    }
    for (const name of fs.readdirSync(profilesDir)) {
        if (!name || name.startsWith('.')) continue;
        const fullDir = path.join(profilesDir, name);
        let st;
        try { st = fs.statSync(fullDir); } catch { continue; }
        if (!st.isDirectory()) continue;

        const metaPath = path.join(fullDir, 'profile.json');
        let meta = null;
        if (fs.existsSync(metaPath)) {
            try { meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')); } catch { meta = null; }
        }
        const statePath = path.join(fullDir, 'storage-state.json');
        const goodPath = path.join(fullDir, 'storage-state.good.json');
        let stateBytes = 0;
        if (fs.existsSync(statePath)) {
            try { stateBytes = fs.statSync(statePath).size; } catch { stateBytes = 0; }
        }
        const entry = {
            id: name,
            dir: fullDir,
            created: String(meta?.createdAt || ''),
            stateBytes,
            hasProfileJson: Boolean(meta),
            hasStorageState: fs.existsSync(statePath),
            hasGoodState: fs.existsSync(goodPath),
            title: String(meta?.title || ''),
            proxyUsername: String(meta?.proxy?.username || ''),
        };
        byDirName.set(name, entry);
        if (meta) {
            const keys = new Set();
            if (name.startsWith('acct-')) keys.add(name);
            if (entry.title && entry.title.startsWith('acct-')) keys.add(entry.title);
            for (const key of keys) {
                if (!byAcctId.has(key)) byAcctId.set(key, []);
                byAcctId.get(key).push(entry);
            }
        }
    }
    for (const list of byAcctId.values()) {
        list.sort((a, b) => (a.created < b.created ? -1 : a.created > b.created ? 1 : 0));
    }
    return { byAcctId, byDirName };
}

function selectPrimaryDeviceEntry({ acctId, scan, ledgerNativeProfile, tokenNativeProfile }) {
    const existing = scan.byAcctId.get(acctId) || [];
    const withState = existing.filter((x) => x.stateBytes > 100);
    let selected = withState[0] || existing[0] || null;
    if (!selected && scan.byDirName.has(acctId)) selected = scan.byDirName.get(acctId);
    if (!selected && ledgerNativeProfile && scan.byDirName.has(ledgerNativeProfile)) selected = scan.byDirName.get(ledgerNativeProfile);
    if (!selected && tokenNativeProfile && scan.byDirName.has(tokenNativeProfile)) selected = scan.byDirName.get(tokenNativeProfile);
    return selected;
}

export function packDeviceDirectoryClean(deviceDir) {
    if (!deviceDir || !fs.existsSync(deviceDir)) return null;
    const metaPath = path.join(deviceDir, 'profile.json');
    const statePath = path.join(deviceDir, 'storage-state.json');
    const goodPath = path.join(deviceDir, 'storage-state.good.json');

    let rawMeta = null;
    const hasProfileJson = fs.existsSync(metaPath);
    if (hasProfileJson) {
        rawMeta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    }
    const profileSpec = rawMeta ? stripLocalPathsFromProfileSpec(rawMeta) : null;
    const specSha256 = profileSpec ? sha256Hex(JSON.stringify(profileSpec)) : null;
    const immutableIdentity = profileSpec ? extractImmutableProfileIdentity(profileSpec) : null;
    const identitySha256 = profileSpec ? computeProfileIdentitySha256(profileSpec) : null;
    const schemaVersion = detectSpecSchemaVersion(profileSpec);
    const camoufoxVersion = detectSpecCamoufoxVersion(profileSpec, immutableIdentity);
    const presetId = immutableIdentity?.presetId || pickStr(profileSpec?.presetId || profileSpec?.devicePreset) || null;
    const missingProfileJson = !profileSpec;
    const missingPresetId = Boolean(profileSpec && !presetId);

    let storageState = null;
    if (fs.existsSync(statePath)) {
        storageState = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    }
    let goodStorageState = null;
    if (fs.existsSync(goodPath)) {
        goodStorageState = JSON.parse(fs.readFileSync(goodPath, 'utf8'));
    }

    const loginCookieCount = countLoginCookiesFromObject(storageState);
    const goodCookieCount = countLoginCookiesFromObject(goodStorageState);

    // Explicitly measure excluded dirs (e.g. traffic/) so report shows bandwidth saved, never uploaded
    let excludedBytes = 0;
    for (const excludedDir of DEVICE_SYNC_EXCLUDED_TOP_DIRS) {
        excludedBytes += directoryByteSize(path.join(deviceDir, excludedDir));
    }
    const coreBytes =
        (profileSpec ? Buffer.byteLength(JSON.stringify(profileSpec), 'utf8') : 0) +
        (storageState ? Buffer.byteLength(JSON.stringify(storageState), 'utf8') : 0) +
        (goodStorageState ? Buffer.byteLength(JSON.stringify(goodStorageState), 'utf8') : 0);

    return {
        profileSpec,
        specSha256,
        identitySha256,
        immutableIdentity,
        schemaVersion,
        camoufoxVersion,
        presetId,
        hasProfileJson,
        missingProfileJson,
        missingPresetId,
        storageState,
        goodStorageState,
        loginCookieCount,
        goodCookieCount,
        coreBytes,
        excludedBytes,
    };
}

export function buildLocalMigrationPlan({
    stateDir = resolveDefaultStateDir(),
    profilesDir = resolveDefaultProfilesDir(),
} = {}) {
    const absStateDir = path.resolve(stateDir);
    const absProfilesDir = path.resolve(profilesDir);

    const credFile = path.join(absStateDir, 'accounts-2fa.jsonl');
    const ledgerFile = path.join(absStateDir, 'accounts-qr.jsonl');
    const tokensFile = path.join(absStateDir, 'antigravity-tokens.jsonl');
    const phoneUsageFile = path.join(absStateDir, 'phone-usage.jsonl');
    const tunnelLostFile = path.join(absStateDir, 'tunnel-lost.json');

    const credRows = readAllCreds(credFile);
    const credEmails = new Set();
    const credMetaByEmail = new Map();
    for (const r of credRows) {
        const email = normalizeEmail(r?.email);
        if (!email) continue;
        credEmails.add(email);
        const prev = credMetaByEmail.get(email) || {};
        credMetaByEmail.set(email, {
            exit: pickStr(r?.exit, prev.exit || null),
            profileId: pickStr(r?.profileId, prev.profileId || null),
            createdAt: prev.createdAt || pickStr(r?.createdAt, null),
            at: latestIso(prev.at, pickStr(r?.at || r?.ts, null)),
            via: pickStr(r?.via, prev.via || null),
        });
    }

    const ledgerRowsRaw = readJsonlRows(ledgerFile);
    const ledgerByEmail = new Map();
    const eventsByEmail = new Map();
    let strippedSecretCount = 0;

    for (let idx = 0; idx < ledgerRowsRaw.length; idx += 1) {
        const raw = ledgerRowsRaw[idx];
        strippedSecretCount += countStrippedSecretKeys(raw);
        const clean = stripSecretKeysDeep(raw);
        const email = normalizeEmail(clean.email);
        if (!email) continue;

        if (!eventsByEmail.has(email)) eventsByEmail.set(email, []);
        const occurredAt = pickStr(clean.ts || clean.checkedAt || clean.at || clean.updatedAt || clean.createdAt);
        const eventType = pickStr(clean.event || clean.stage || 'ledger-entry');
        const clientEventId = `mig_qr_${sha256Hex(`${idx}|${email}|${eventType}|${occurredAt || ''}|${JSON.stringify(clean)}`).slice(0, 32)}`;
        eventsByEmail.get(email).push({
            clientEventId,
            eventType,
            stage: pickStr(clean.stage),
            occurredAt,
            payload: clean,
        });

        const rec = ledgerByEmail.get(email) || {
            stage: null,
            lastEvent: null,
            gmailOk: null,
            nativeProfile: null,
            exit: null,
            exitIp: null,
            exitOrg: null,
            exitCity: null,
            exitCountry: null,
            eligibility: null,
            validationRequired: false,
            projectId: null,
            modelsCount: null,
            recoveryPhone: null,
            recoveryEmail: null,
            risk: null,
            riskFlags: [],
            cooldownUntil: null,
            lastCheckedAt: null,
        };
        rec.stage = pickStr(clean.stage, rec.stage);
        rec.lastEvent = pickStr(clean.event, rec.lastEvent);
        if (typeof clean.gmailOk === 'boolean') rec.gmailOk = clean.gmailOk;
        rec.nativeProfile = pickStr(clean.nativeProfile || clean.native_profile, rec.nativeProfile);
        rec.exit = pickStr(clean.exit, rec.exit);
        rec.exitIp = pickStr(clean.exitIp || clean.exit_ip, rec.exitIp);
        rec.exitOrg = pickStr(clean.exitOrg || clean.exit_org, rec.exitOrg);
        rec.exitCity = pickStr(clean.exitCity || clean.exit_city, rec.exitCity);
        rec.exitCountry = pickStr(clean.exitCountry || clean.exit_country, rec.exitCountry);
        rec.eligibility = pickStr(clean.eligibility, rec.eligibility);
        if (typeof clean.validationRequired === 'boolean') rec.validationRequired = clean.validationRequired;
        if (typeof clean.validation_required === 'boolean') rec.validationRequired = clean.validation_required;
        rec.projectId = pickStr(clean.projectId || clean.project_id, rec.projectId);
        if (typeof clean.modelsCount === 'number') rec.modelsCount = clean.modelsCount;
        else if (typeof clean.models_count === 'number') rec.modelsCount = clean.models_count;
        rec.recoveryPhone = pickStr(clean.recoveryPhone || clean.recovery_phone, rec.recoveryPhone);
        rec.recoveryEmail = pickStr(clean.recoveryEmail || clean.recovery_email, rec.recoveryEmail);
        if (clean.event === 'risk-cleared' && !clean.risk) {
            rec.risk = null;
            rec.riskFlags = [];
        } else if (clean.risk) {
            const flag = String(clean.risk).trim();
            if (flag) {
                rec.risk = flag;
                if (!rec.riskFlags.includes(flag)) rec.riskFlags.push(flag);
            }
        }
        if (Object.prototype.hasOwnProperty.call(clean, 'cooldownUntil') && clean.cooldownUntil === null) {
            rec.cooldownUntil = null;
        } else {
            rec.cooldownUntil = pickStr(clean.cooldownUntil || clean.cooldown_until, rec.cooldownUntil);
        }
        rec.lastCheckedAt = latestIso(rec.lastCheckedAt, occurredAt);
        ledgerByEmail.set(email, rec);
    }

    const tokenByEmail = new Map();
    for (const raw of readJsonlRows(tokensFile)) {
        const email = normalizeEmail(raw?.email);
        if (!email) continue;
        const prev = tokenByEmail.get(email) || {};
        tokenByEmail.set(email, {
            provider: pickStr(raw?.provider, prev.provider || 'antigravity'),
            refreshToken: pickStr(raw?.refresh_token || raw?.refreshToken, prev.refreshToken || null),
            accessToken: pickStr(raw?.access_token || raw?.accessToken, prev.accessToken || null),
            idToken: pickStr(raw?.id_token || raw?.idToken, prev.idToken || null),
            scope: pickStr(raw?.scope, prev.scope || null),
            tierId: pickStr(raw?.tier_id || raw?.tierId, prev.tierId || null),
            projectId: pickStr(raw?.project_id || raw?.projectId, prev.projectId || null),
            eligibility: pickStr(raw?.eligibility, prev.eligibility || null),
            validationRequired: typeof raw?.validation_required === 'boolean'
                ? raw.validation_required
                : (typeof raw?.validationRequired === 'boolean' ? raw.validationRequired : Boolean(prev.validationRequired)),
            modelsCount: typeof raw?.models_count === 'number'
                ? raw.models_count
                : (typeof raw?.modelsCount === 'number' ? raw.modelsCount : (prev.modelsCount ?? null)),
            nativeProfile: pickStr(raw?.native_profile || raw?.nativeProfile, prev.nativeProfile || null),
            exit: pickStr(raw?.exit, prev.exit || null),
            expiresAt: pickStr(raw?.expires_at || raw?.expiresAt, prev.expiresAt || null),
            lastAt: latestIso(prev.lastAt, pickStr(raw?.ts || raw?.at || raw?.updatedAt)),
        });
    }

    const phoneRowsRaw = readJsonlRows(phoneUsageFile);
    const phoneEventsByEmail = new Map();
    const unlinkedPhoneEvents = [];
    for (let idx = 0; idx < phoneRowsRaw.length; idx += 1) {
        const raw = phoneRowsRaw[idx];
        const clean = stripSecretKeysDeep(raw);
        const email = normalizeEmail(clean.account || clean.email);
        const phoneE164 = pickStr(clean.phone || clean.number || clean.recoveryPhone);
        if (!phoneE164) continue;
        const occurredAt = pickStr(clean.ts || clean.at || clean.createdAt);
        const kind = pickStr(clean.kind || clean.type, 'recovery-phone');
        const evt = {
            clientEventId: `mig_phone_${sha256Hex(`${idx}|${email}|${phoneE164}|${kind}|${occurredAt || ''}`).slice(0, 32)}`,
            phoneE164,
            kind,
            deviceId: pickStr(clean.deviceId || clean.device_id || clean.profileId),
            carrier: pickStr(clean.carrier),
            ok: clean.ok !== false,
            detail: clean,
            occurredAt,
        };
        if (email) {
            if (!phoneEventsByEmail.has(email)) phoneEventsByEmail.set(email, []);
            phoneEventsByEmail.get(email).push(evt);
        } else {
            unlinkedPhoneEvents.push(evt);
        }
    }

    const tunnelLostRaw = readJsonObject(tunnelLostFile);
    const tunnelLostByEmail = new Map();
    for (const [k, v] of Object.entries(tunnelLostRaw)) {
        const email = normalizeEmail(k);
        if (!email) continue;
        const ts = typeof v === 'string' ? v : pickStr(v?.at || v?.since || v?.ts, new Date().toISOString());
        tunnelLostByEmail.set(email, ts);
    }

    const scan = scanDevicesForMigration(absProfilesDir);

    const allEmails = [...new Set([
        ...credEmails,
        ...ledgerByEmail.keys(),
        ...tokenByEmail.keys(),
        ...tunnelLostByEmail.keys(),
    ])].sort();

    const accounts = [];
    for (const email of allEmails) {
        const acctId = profileIdForAccount(email);
        const cred = loadCredentials(email, credFile);
        const credMeta = credMetaByEmail.get(email) || {};
        const ledger = ledgerByEmail.get(email) || null;
        const tok = tokenByEmail.get(email) || null;
        const tunnelLostSince = tunnelLostByEmail.get(email) || null;
        const phoneEvents = phoneEventsByEmail.get(email) || [];
        const events = eventsByEmail.get(email) || [];

        const selectedDevice = selectPrimaryDeviceEntry({
            acctId,
            scan,
            ledgerNativeProfile: ledger?.nativeProfile || null,
            tokenNativeProfile: tok?.nativeProfile || null,
        });

        let fallbackSn = null;
        for (const mp of (scan.byAcctId.get(acctId) || [])) {
            const m = /scanner\+([A-Z0-9]+)/i.exec(mp.proxyUsername || '');
            if (m) { fallbackSn = m[1]; break; }
        }

        const deviceBundle = selectedDevice ? packDeviceDirectoryClean(selectedDevice.dir) : null;
        const leaseInfo = selectedDevice
            ? inspectProfileLease(selectedDevice.id, { profilesDir: absProfilesDir })
            : { status: 'missing', pid: null };

        const exitSn = ledger?.exit || tok?.exit || credMeta.exit || fallbackSn || null;
        const recoveryPhone = ledger?.recoveryPhone || (phoneEvents.length ? phoneEvents[phoneEvents.length - 1].phoneE164 : null);

        accounts.push({
            email,
            acctId,
            hasPassword: Boolean(cred?.password),
            has2fa: Boolean(cred?.totpSecret || cred?.otpauthUri),
            hasRt: Boolean(tok?.refreshToken),
            credentials: cred && (cred.password || cred.totpSecret || cred.otpauthUri)
                ? {
                    password: cred.password || '',
                    totpSecret: cred.totpSecret || '',
                    otpauthUri: cred.otpauthUri || '',
                    sourceVia: credMeta.via || 'migration-v1',
                }
                : null,
            oauthToken: tok && tok.refreshToken
                ? {
                    provider: tok.provider || 'antigravity',
                    refreshToken: tok.refreshToken,
                    accessToken: tok.accessToken || '',
                    idToken: tok.idToken || '',
                    scope: tok.scope || null,
                    tierId: tok.tierId || null,
                    projectId: tok.projectId || null,
                    eligibility: tok.eligibility || null,
                    validationRequired: Boolean(tok.validationRequired),
                    modelsCount: tok.modelsCount ?? null,
                    expiresAt: tok.expiresAt || null,
                }
                : null,
            accountPatch: {
                stage: ledger?.stage || (cred?.password && cred?.totpSecret ? '2fa_bound' : 'created'),
                lastEvent: ledger?.lastEvent || null,
                gmailOk: ledger ? ledger.gmailOk : null,
                primaryDeviceId: selectedDevice ? selectedDevice.id : null,
                exitSn,
                exitIp: ledger?.exitIp || null,
                exitOrg: ledger?.exitOrg || null,
                exitCity: ledger?.exitCity || null,
                exitCountry: ledger?.exitCountry || null,
                tunnelLostSince,
                recoveryPhone,
                recoveryEmail: ledger?.recoveryEmail || null,
                eligibility: tok?.eligibility || ledger?.eligibility || null,
                validationRequired: Boolean(tok?.validationRequired || ledger?.validationRequired),
                projectId: tok?.projectId || ledger?.projectId || null,
                modelsCount: tok?.modelsCount ?? ledger?.modelsCount ?? null,
                risk: ledger?.risk || null,
                riskFlags: ledger?.riskFlags || [],
                cooldownUntil: ledger?.cooldownUntil || null,
                lastCheckedAt: latestIso(
                    latestIso(ledger?.lastCheckedAt || null, tok?.lastAt || null),
                    credMeta.at || credMeta.createdAt || null
                ),
            },
            events,
            phoneEvents,
            device: selectedDevice
                ? {
                    deviceId: selectedDevice.id,
                    dir: selectedDevice.dir,
                    leaseStatus: leaseInfo.status,
                    activeLeasePid: leaseInfo.pid,
                    ...deviceBundle,
                }
                : null,
        });
    }

    const legacyProfileGaps = accounts
        .filter((a) => a.device && (a.device.missingProfileJson || a.device.missingPresetId))
        .map((a) => ({
            email: a.email,
            deviceId: a.device.deviceId,
            missingProfileJson: Boolean(a.device.missingProfileJson),
            missingPresetId: Boolean(a.device.missingPresetId),
        }));

    const summary = {
        stateDir: absStateDir,
        profilesDir: absProfilesDir,
        totalAccounts: accounts.length,
        withPassword: accounts.filter((a) => a.hasPassword).length,
        with2fa: accounts.filter((a) => a.has2fa).length,
        withRt: accounts.filter((a) => a.hasRt).length,
        withDevice: accounts.filter((a) => Boolean(a.device)).length,
        withGoodSnapshot: accounts.filter((a) => (a.device?.goodCookieCount || 0) >= GOOD_STATE_MIN_LOGIN_COOKIES).length,
        withStorageState: accounts.filter((a) => Boolean(a.device?.storageState)).length,
        activeLocalLeases: accounts.filter((a) => a.device?.leaseStatus === 'active').length,
        totalEvents: accounts.reduce((sum, a) => sum + a.events.length, 0),
        totalPhoneEvents: accounts.reduce((sum, a) => sum + a.phoneEvents.length, 0),
        unlinkedPhoneEventsCount: unlinkedPhoneEvents.length,
        strippedSecretFieldsFromQr: strippedSecretCount,
        totalCoreDeviceBytes: accounts.reduce((sum, a) => sum + (a.device?.coreBytes || 0), 0),
        excludedTrafficBytes: accounts.reduce((sum, a) => sum + (a.device?.excludedBytes || 0), 0),
        missingProfileJsonCount: legacyProfileGaps.filter((g) => g.missingProfileJson).length,
        missingPresetIdCount: legacyProfileGaps.filter((g) => g.missingPresetId).length,
        legacyProfileGaps,
    };

    const redactedAccounts = accounts.map((a) => ({
        email: a.email,
        acctId: a.acctId,
        hasPassword: a.hasPassword,
        has2fa: a.has2fa,
        hasRt: a.hasRt,
        stage: a.accountPatch.stage,
        gmailOk: a.accountPatch.gmailOk,
        exitSn: a.accountPatch.exitSn,
        tunnelLostSince: a.accountPatch.tunnelLostSince,
        eventsCount: a.events.length,
        phoneEventsCount: a.phoneEvents.length,
        deviceId: a.device?.deviceId || null,
        specSha256: a.device?.specSha256 || null,
        identitySha256: a.device?.identitySha256 || null,
        schemaVersion: a.device?.schemaVersion ?? null,
        camoufoxVersion: a.device?.camoufoxVersion || null,
        presetId: a.device?.presetId || null,
        missingProfileJson: Boolean(a.device?.missingProfileJson),
        missingPresetId: Boolean(a.device?.missingPresetId),
        loginCookieCount: a.device?.loginCookieCount || 0,
        goodCookieCount: a.device?.goodCookieCount || 0,
        coreBytes: a.device?.coreBytes || 0,
        excludedBytes: a.device?.excludedBytes || 0,
        leaseStatus: a.device?.leaseStatus || 'missing',
    }));

    return { summary, accounts, redactedAccounts, unlinkedPhoneEvents };
}

export async function applyMigration({
    plan,
    vaultClient,
    machineId = `migrate-${os.hostname()}`,
    allowActiveLease = false,
} = {}) {
    if (!vaultClient) throw new Error('applyMigration requires vaultClient');
    const active = plan.accounts.filter((a) => a.device?.leaseStatus === 'active');
    if (active.length > 0 && !allowActiveLease) {
        const list = active.map((a) => `${a.email}(pid=${a.device.activeLeasePid})`).join(', ');
        throw Object.assign(
            new Error(`检测到本机仍有活跃浏览器租约，请先优雅关闭后再迁移: ${list}`),
            { code: 'MIGRATION_ACTIVE_LEASE_BLOCKED' }
        );
    }

    const results = [];
    for (const acct of plan.accounts) {
        // 1. Ingest account metadata + credentials + OAuth RT + first/primary event
        const primaryEvent = acct.events[0] || {
            clientEventId: `mig_base_${acct.acctId}`,
            eventType: 'migration-v1',
            stage: acct.accountPatch.stage,
            occurredAt: acct.accountPatch.lastCheckedAt || new Date().toISOString(),
            payload: { source: 'migrate-to-server' },
        };
        const baseIngest = await vaultClient.ingestAccount({
            email: acct.email,
            acctId: acct.acctId,
            credentials: acct.credentials,
            oauthToken: acct.oauthToken,
            accountPatch: acct.accountPatch,
            event: primaryEvent,
            phoneUsage: acct.phoneEvents[0] || undefined,
            machineId,
        });

        // 2. Append remaining historical sanitized events & phone usage idempotently without clobbering final projections
        let extraEventsSynced = 0;
        for (let i = 1; i < acct.events.length; i += 1) {
            await vaultClient.ingestAccount({
                email: acct.email,
                acctId: acct.acctId,
                event: acct.events[i],
                historicalEventOnly: true,
                machineId,
            });
            extraEventsSynced += 1;
        }
        for (let i = 1; i < acct.phoneEvents.length; i += 1) {
            await vaultClient.ingestAccount({
                email: acct.email,
                acctId: acct.acctId,
                phoneUsage: acct.phoneEvents[i],
                historicalEventOnly: true,
                machineId,
            });
        }

        // 3. Push device profileSpec + identitySha256/camoufoxVersion/schemaVersion + storageState/goodStorageState (never traffic/)
        let devicePush = null;
        if (acct.device && (acct.device.profileSpec || acct.device.storageState || acct.device.goodStorageState)) {
            devicePush = await vaultClient.pushDeviceBundle(acct.device.deviceId, {
                accountIdOrEmail: acct.email,
                profileSpec: acct.device.profileSpec,
                identitySha256: acct.device.identitySha256,
                specSchemaVersion: acct.device.schemaVersion,
                camoufoxVersion: acct.device.camoufoxVersion,
                storageState: acct.device.storageState,
                goodStorageState: acct.device.goodStorageState,
                storageMode: 'snapshot',
                machineId,
            });
        }

        results.push({
            email: acct.email,
            acctId: acct.acctId,
            accountId: baseIngest?.accountId || null,
            idempotentReplay: Boolean(baseIngest?.idempotentReplay),
            extraEventsSynced,
            deviceId: acct.device?.deviceId || null,
            identitySha256: acct.device?.identitySha256 || null,
            schemaVersion: acct.device?.schemaVersion ?? null,
            camoufoxVersion: acct.device?.camoufoxVersion || null,
            deviceRevision: devicePush?.revision ?? null,
            goodPromoted: Boolean(devicePush?.goodPromoted),
        });
    }

    return {
        appliedAccounts: results.length,
        appliedDevices: results.filter((r) => r.deviceId).length,
        results,
    };
}

export async function verifyMigration({
    plan,
    vaultClient,
    pullBundles = true,
} = {}) {
    if (!vaultClient) throw new Error('verifyMigration requires vaultClient');
    const [listRes, digestRes] = await Promise.all([
        vaultClient.listAccounts({ forceRefresh: true }),
        vaultClient.reconcileDigest(),
    ]);
    const remoteByEmail = new Map((listRes?.items || []).map((item) => [normalizeEmail(item.email), item]));
    const digestByEmail = digestRes?.items || {};

    const checks = [];
    let mismatchCount = 0;
    for (const local of plan.accounts) {
        const remote = remoteByEmail.get(local.email) || null;
        const digest = digestByEmail[local.email] || null;
        const issues = [];

        if (!remote || !digest) {
            issues.push('missing_on_server');
        } else {
            if (Boolean(local.hasPassword) !== Boolean(remote.hasPassword && digest.passwordFp)) {
                issues.push('password_presence_mismatch');
            }
            if (Boolean(local.has2fa) !== Boolean(remote.has2fa && digest.totpFp)) {
                issues.push('totp_presence_mismatch');
            }
            if (Boolean(local.hasRt) !== Boolean(remote.hasRt && digest.rtFp)) {
                issues.push('rt_presence_mismatch');
            }
            if ((local.accountPatch.exitSn || null) !== (remote.exit?.sn || null)) {
                issues.push(`exit_sn_mismatch(local=${local.accountPatch.exitSn},remote=${remote.exit?.sn})`);
            }
            if (Boolean(local.accountPatch.tunnelLostSince) !== Boolean(remote.exit?.tunnelLost)) {
                issues.push('tunnel_lost_mismatch');
            }
            const localDevId = local.device?.deviceId || null;
            const remoteDevId = remote.device?.primaryNativeProfileId || digest.primaryDeviceId || null;
            if (localDevId !== remoteDevId) {
                issues.push(`device_id_mismatch(local=${localDevId},remote=${remoteDevId})`);
            }
            if (pullBundles && local.device) {
                const bundle = await vaultClient.pullDeviceBundle(local.device.deviceId, { accountIdOrEmail: local.email });
                if (local.device.specSha256 && bundle?.specSha256 && local.device.specSha256 !== bundle.specSha256) {
                    issues.push('profile_spec_sha256_mismatch');
                }
                if (local.device.identitySha256 && bundle?.identitySha256 && local.device.identitySha256 !== bundle.identitySha256) {
                    issues.push('profile_identity_sha256_mismatch');
                }
                if (local.device.loginCookieCount > 0 && (bundle?.loginCookieCount ?? 0) === 0) {
                    issues.push('login_cookies_lost');
                }
                if (
                    local.device.goodCookieCount >= GOOD_STATE_MIN_LOGIN_COOKIES
                    && (bundle?.goodCookieCount ?? 0) < GOOD_STATE_MIN_LOGIN_COOKIES
                ) {
                    issues.push('good_snapshot_cookies_lost');
                }
            }
        }
        if (issues.length > 0) mismatchCount += 1;
        checks.push({
            email: local.email,
            ok: issues.length === 0,
            issues,
        });
    }

    return {
        ok: mismatchCount === 0,
        totalChecked: checks.length,
        mismatchCount,
        checks,
    };
}

function parseCliArgs(argv = process.argv.slice(2)) {
    const opts = {
        dryRun: false,
        apply: false,
        verify: false,
        allowActiveLease: false,
        json: false,
        stateDir: null,
        profilesDir: null,
        vaultConfigPath: null,
        serverUrl: null,
        machineToken: process.env.CAMOUFOX_VAULT_MACHINE_TOKEN || '',
        insecure: false,
        email: null,
        help: false,
    };
    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') opts.help = true;
        else if (arg === '--dry-run') opts.dryRun = true;
        else if (arg === '--apply') opts.apply = true;
        else if (arg === '--verify') opts.verify = true;
        else if (arg === '--allow-active-lease') opts.allowActiveLease = true;
        else if (arg === '--json') opts.json = true;
        else if (arg === '--insecure') opts.insecure = true;
        else if (arg === '--state-dir' && argv[i + 1]) opts.stateDir = argv[++i];
        else if (arg === '--profiles-dir' && argv[i + 1]) opts.profilesDir = argv[++i];
        else if (arg === '--vault-config' && argv[i + 1]) opts.vaultConfigPath = argv[++i];
        else if (arg === '--server' && argv[i + 1]) opts.serverUrl = argv[++i];
        else if (arg === '--token' && argv[i + 1]) opts.machineToken = argv[++i];
        else if (arg === '--email' && argv[i + 1]) opts.email = argv[++i];
    }
    if (!opts.apply && !opts.verify) opts.dryRun = true;
    return opts;
}

async function resolveVaultClientFromCli(opts) {
    const clientModPath = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'account-vault-client.mjs');
    const mod = await import(pathToFileURL(clientModPath).href);
    const defaultVaultStateDir = opts.vaultConfigPath
        ? path.dirname(path.resolve(opts.vaultConfigPath))
        : resolveVaultClientStateDir();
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
        console.log(`Usage: node ops/scripts/migrate-to-server.mjs [--dry-run] [--apply] [--verify] [options]
Options:
  --dry-run                Inspect local state/profiles and print redacted migration plan (default)
  --apply                  Upload accounts, encrypted credentials/RT, sanitized events, and clean devices
  --verify                 Verify server state & device integrity against local plan (read-only)
  --state-dir <path>       Override farm/state directory
  --profiles-dir <path>    Override local profiles directory
  --vault-config <path>    Path to vault-client.json (0600)
  --server <url>           Override gateway URL
  --email <email>          Sync only one account (case-insensitive)
  --allow-active-lease     Proceed even if a local .camoufox-leases~ PID is active
  --insecure               Skip TLS verification (dev/test only)
  --json                   Output redacted JSON summary`);
        return;
    }

    const plan = buildLocalMigrationPlan({
        stateDir: opts.stateDir || resolveDefaultStateDir(),
        profilesDir: opts.profilesDir || resolveDefaultProfilesDir(),
    });
    if (opts.email) {
        const want = normalizeEmail(opts.email);
        plan.accounts = plan.accounts.filter((a) => a.email === want);
        plan.redactedAccounts = plan.redactedAccounts.filter((a) => normalizeEmail(a.email) === want);
        if (!plan.accounts.length) throw new Error('账号不在本地迁移计划中: ' + want);
        const accts = plan.accounts;
        const filteredGaps = accts
            .filter((a) => a.device && (a.device.missingProfileJson || a.device.missingPresetId))
            .map((a) => ({
                email: a.email,
                deviceId: a.device.deviceId,
                missingProfileJson: Boolean(a.device.missingProfileJson),
                missingPresetId: Boolean(a.device.missingPresetId),
            }));
        plan.summary = {
            ...plan.summary,
            totalAccounts: accts.length,
            withPassword: accts.filter((a) => a.hasPassword).length,
            with2fa: accts.filter((a) => a.has2fa).length,
            withRt: accts.filter((a) => a.hasRt).length,
            withDevice: accts.filter((a) => Boolean(a.device)).length,
            withGoodSnapshot: accts.filter((a) => (a.device?.goodCookieCount || 0) >= GOOD_STATE_MIN_LOGIN_COOKIES).length,
            withStorageState: accts.filter((a) => Boolean(a.device?.storageState)).length,
            activeLocalLeases: accts.filter((a) => a.device?.leaseStatus === 'active').length,
            totalEvents: accts.reduce((sum, a) => sum + a.events.length, 0),
            totalPhoneEvents: accts.reduce((sum, a) => sum + a.phoneEvents.length, 0),
            unlinkedPhoneEventsCount: 0,
            totalCoreDeviceBytes: accts.reduce((sum, a) => sum + (a.device?.coreBytes || 0), 0),
            excludedTrafficBytes: accts.reduce((sum, a) => sum + (a.device?.excludedBytes || 0), 0),
            missingProfileJsonCount: filteredGaps.filter((g) => g.missingProfileJson).length,
            missingPresetIdCount: filteredGaps.filter((g) => g.missingPresetId).length,
            legacyProfileGaps: filteredGaps,
        };
    }

    const out = {
        summary: plan.summary,
        accounts: plan.redactedAccounts,
    };

    if (opts.apply || opts.verify) {
        const vaultClient = await resolveVaultClientFromCli(opts);
        if (opts.apply) {
            out.apply = await applyMigration({
                plan,
                vaultClient,
                allowActiveLease: opts.allowActiveLease,
            });
        }
        if (opts.verify) {
            out.verify = await verifyMigration({ plan, vaultClient });
            if (!out.verify.ok) {
                if (opts.json) console.log(JSON.stringify(out, null, 2));
                else console.error('Verification mismatches:', JSON.stringify(out.verify, null, 2));
                process.exitCode = 2;
                return;
            }
        }
    }

    if (opts.json) {
        console.log(JSON.stringify(out, null, 2));
        return;
    }

    console.log('=== Account Vault Migration Summary (Zero Secrets) ===');
    console.log(`Accounts: ${plan.summary.totalAccounts} | Password: ${plan.summary.withPassword} | 2FA: ${plan.summary.with2fa} | RT: ${plan.summary.withRt}`);
    console.log(`Devices: ${plan.summary.withDevice} | GoodSnapshots: ${plan.summary.withGoodSnapshot} | ActiveLeases: ${plan.summary.activeLocalLeases}`);
    console.log(`CoreDeviceBytes: ${plan.summary.totalCoreDeviceBytes} B | ExcludedTrafficBytes: ${plan.summary.excludedTrafficBytes} B | StrippedQrSecrets: ${plan.summary.strippedSecretFieldsFromQr}`);
    console.log(`LegacyProfileGaps: missingProfileJson=${plan.summary.missingProfileJsonCount} | missingPresetId=${plan.summary.missingPresetIdCount}`);
    if (plan.summary.legacyProfileGaps.length > 0) {
        console.log('Legacy Profile Gaps (review before --apply):');
        for (const gap of plan.summary.legacyProfileGaps) {
            const reasons = [
                gap.missingProfileJson ? 'missing_profile_json' : null,
                gap.missingPresetId ? 'missing_preset_id' : null,
            ].filter(Boolean).join(',');
            console.log(`  ! ${gap.email} dev=${gap.deviceId} [${reasons}]`);
        }
    }
    for (const a of plan.redactedAccounts) {
        const idShort = a.identitySha256 ? a.identitySha256.slice(0, 12) : '-';
        console.log(`  - ${a.email} [${a.acctId}] pwd=${a.hasPassword} 2fa=${a.has2fa} rt=${a.hasRt} dev=${a.deviceId || '-'} schema=v${a.schemaVersion || 1} id=${idShort} cfx=${a.camoufoxVersion || '-'} sid=${a.loginCookieCount} good=${a.goodCookieCount} exit=${a.exitSn || '-'}`);
    }
    if (out.apply) {
        console.log(`Applied: ${out.apply.appliedAccounts} accounts, ${out.apply.appliedDevices} devices`);
    }
    if (out.verify) {
        console.log(`Verify: ok=${out.verify.ok} checked=${out.verify.totalChecked} mismatches=${out.verify.mismatchCount}`);
    }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    main().catch((err) => {
        console.error(err?.message || String(err));
        process.exit(1);
    });
}
