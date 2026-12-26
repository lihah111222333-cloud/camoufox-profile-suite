// SPDX-License-Identifier: AGPL-3.0-or-later
// Unified write-first local 0600 Outbox for Account Vault ingest & device snapshots.
// Guarantees zero credential/event/snapshot loss across Mac <-> tp5 offline periods,
// deterministic idempotency keys & clientEventIds, strict 409 conflict quarantine,
// and local protection against downgrading storage-state.good.json with empty cookies.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { FORBIDDEN_EVENT_SECRET_KEYS } from '../../ops/cloud-server/account-vault-contract.mjs';
import { resolveAccountProfilesDir, resolveVaultClientStateDir } from './state-dir.mjs';

const CONFLICT_ERROR_CODES = new Set([
    'vault_version_conflict',
    'vault_identity_drift',
    'vault_lease_revoked',
    'vault_good_state_downgrade',
    'lease_revoked',
]);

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
    '__Secure-3PSIDCC',
]);

const GOOGLE_AUTH_DOMAIN_RE = /(^|\.)(google\.com|youtube\.com)$/i;

let vaultClientModPromise = null;

function normalizeEmail(raw) {
    return String(raw || '').trim().toLowerCase();
}

function sha256Hex(input) {
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ''), 'utf8');
    return crypto.createHash('sha256').update(buf).digest('hex');
}

function canonicalizeValue(value) {
    if (Array.isArray(value)) {
        return value.map((v) => canonicalizeValue(v));
    }
    if (value && typeof value === 'object') {
        const out = {};
        for (const key of Object.keys(value).sort()) {
            if (value[key] !== undefined) {
                out[key] = canonicalizeValue(value[key]);
            }
        }
        return out;
    }
    return value;
}

function canonicalJson(value) {
    return JSON.stringify(canonicalizeValue(value));
}

function sanitizeFileSegment(raw) {
    return String(raw || '').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 96) || 'item';
}

function ensurePrivateDir(dirPath) {
    fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(dirPath, 0o700); } catch { /* ignore */ }
}

function writePrivateJsonAtomic(filePath, data) {
    const dir = path.dirname(filePath);
    ensurePrivateDir(dir);
    const tmpPath = path.join(
        dir,
        `.${path.basename(filePath)}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`
    );
    try {
        fs.writeFileSync(tmpPath, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
        try { fs.chmodSync(tmpPath, 0o600); } catch { /* ignore */ }
        fs.renameSync(tmpPath, filePath);
        try { fs.chmodSync(filePath, 0o600); } catch { /* ignore */ }
    } finally {
        if (fs.existsSync(tmpPath)) {
            try { fs.rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
        }
    }
}

function readJsonSafe(filePath) {
    if (!filePath || !fs.existsSync(filePath)) return null;
    try {
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
        return null;
    }
}

export function redactVaultOutboxError(input) {
    let text = String(input || '');
    text = text
        .replace(/cfx_m_[A-Za-z0-9_-]+/gi, 'cfx_m_<redacted>')
        .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer <redacted>')
        .replace(/eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, 'jwt.<redacted>')
        .replace(/1\/\/[A-Za-z0-9_-]+/g, '1//<redacted>')
        .replace(/ya29\.[A-Za-z0-9_.-]+/g, 'ya29.<redacted>')
        .replace(/otpauth:\/\/[^\s"'`]+/gi, 'otpauth://<redacted>')
        .replace(/((?:socks5h?|https?):\/\/[^:\s"'`/@]+:)([^@\s"'`]+)(@)/gi, '$1<redacted>$3')
        .replace(
            /(\b(?:SID|HSID|SSID|APISID|SAPISID|LSID|SIDCC|__Secure-[13]P(?:SID|APISID|SIDTS|SIDCC))\s*=\s*)([^\s"';,&}\]]+)/g,
            '$1<redacted>'
        );
    const secretKeys = new Set([
        ...FORBIDDEN_EVENT_SECRET_KEYS,
        'passwd',
        'totp_code',
        'machineToken',
        'machine_token',
        'knockToken',
        'knock_token',
    ]);
    for (const key of secretKeys) {
        const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const quotedRe = new RegExp(`(["']?${escaped}["']?\\s*[:=]\\s*["'])([^"']*)(["'])`, 'gi');
        text = text.replace(quotedRe, '$1<redacted>$3');
        const bareRe = new RegExp(`(["']?${escaped}["']?\\s*[:=]\\s*)(?!["']|<redacted>)([^"',;\\s}\\]]+)`, 'gi');
        text = text.replace(bareRe, '$1<redacted>');
    }
    return text.slice(0, 600);
}

function countValidGoogleLoginCookies(storageState, nowMs = Date.now()) {
    if (!storageState || typeof storageState !== 'object') return 0;
    const cookies = Array.isArray(storageState)
        ? storageState
        : (Array.isArray(storageState.cookies) ? storageState.cookies : []);
    const nowSec = nowMs / 1000;
    const seen = new Set();
    for (const c of cookies) {
        const name = String(c?.name || '').trim();
        if (!name || !GOOGLE_LOGIN_COOKIE_NAMES.has(name)) continue;
        if (c?.value === undefined || c?.value === null || String(c.value) === '') continue;
        const rawDomain = String(c?.domain || '').trim().toLowerCase();
        if (rawDomain && !GOOGLE_AUTH_DOMAIN_RE.test(rawDomain)) continue;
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

function resolveBaseStateDir(stateDir = null) {
    if (stateDir && typeof stateDir === 'object') {
        if (stateDir.stateDir) return path.resolve(String(stateDir.stateDir));
        return resolveVaultClientStateDir(stateDir.env || process.env);
    }
    if (typeof stateDir === 'string' && stateDir.trim()) {
        return path.resolve(stateDir.trim());
    }
    return resolveVaultClientStateDir(process.env);
}

export function resolveOutboxDir(stateDir = null) {
    return path.join(resolveBaseStateDir(stateDir), 'account-outbox');
}

export function resolveOutboxConflictsDir(stateDir = null) {
    return path.join(resolveOutboxDir(stateDir), 'conflicts');
}

function readVaultConfigReadOnly(baseStateDir) {
    const cfgPath = path.join(baseStateDir, 'vault-client.json');
    const parsed = readJsonSafe(cfgPath);
    if (!parsed) return null;
    const mode = String(parsed.mode || '').trim().toLowerCase();
    const serverUrl = String(parsed.serverUrl || '').trim();
    return { mode, serverUrl, raw: parsed };
}

async function resolveVaultClientIfServerMode({ stateDir = null, vaultClient = null } = {}) {
    if (vaultClient) return { client: vaultClient, serverMode: true };
    const baseStateDir = resolveBaseStateDir(stateDir);
    const cfg = readVaultConfigReadOnly(baseStateDir);
    if (!cfg || cfg.mode !== 'server' || !cfg.serverUrl) {
        return { client: null, serverMode: false };
    }
    if (!vaultClientModPromise) {
        vaultClientModPromise = import('../../fingerprint/src/transport/account-vault-client.mjs');
    }
    const mod = await vaultClientModPromise;
    const factory = mod.createAccountVaultClient || mod.createVaultClient;
    if (typeof factory !== 'function') {
        return { client: null, serverMode: false };
    }
    const client = factory({ stateDir: baseStateDir });
    return { client, serverMode: true };
}

function ensureEventClientId(email, ev, idx) {
    if (!ev || typeof ev !== 'object') return ev;
    const existing = String(ev.clientEventId || ev.client_event_id || '').trim();
    if (existing) {
        return { ...ev, clientEventId: existing };
    }
    const seed = {
        email: normalizeEmail(email),
        idx,
        eventType: String(ev.eventType || ev.event_type || ev.event || ev.stage || ''),
        stage: String(ev.stage || ''),
        occurredAt: String(ev.occurredAt || ev.occurred_at || ev.ts || ev.at || ''),
        payload: ev.payload ?? ev.payloadJson ?? null,
    };
    return {
        ...ev,
        clientEventId: `obx_evt_${sha256Hex(canonicalJson(seed)).slice(0, 32)}`,
    };
}

function ensurePhoneUsageClientId(email, pu, idx) {
    if (!pu || typeof pu !== 'object') return pu;
    const existing = String(pu.clientEventId || pu.client_event_id || '').trim();
    if (existing) {
        return { ...pu, clientEventId: existing };
    }
    const seed = {
        email: normalizeEmail(email),
        idx,
        phoneE164: String(pu.phoneE164 || pu.phone_e164 || pu.phone || pu.number || ''),
        kind: String(pu.kind || pu.type || ''),
        deviceId: String(pu.deviceId || pu.device_id || ''),
        occurredAt: String(pu.occurredAt || pu.occurred_at || pu.ts || pu.at || ''),
        detail: pu.detail ?? null,
    };
    return {
        ...pu,
        clientEventId: `obx_phone_${sha256Hex(canonicalJson(seed)).slice(0, 32)}`,
    };
}

function normalizeIngestPayload(rawPayload = {}) {
    const cloned = JSON.parse(JSON.stringify(rawPayload && typeof rawPayload === 'object' ? rawPayload : {}));
    const email = normalizeEmail(cloned.email || cloned.account?.email || '');
    if (email) cloned.email = email;

    if (cloned.event && typeof cloned.event === 'object' && !Array.isArray(cloned.event)) {
        cloned.event = ensureEventClientId(email, cloned.event, 0);
    }
    if (Array.isArray(cloned.events)) {
        cloned.events = cloned.events.map((ev, idx) => ensureEventClientId(email, ev, idx));
    }
    if (Array.isArray(cloned.phoneUsage)) {
        cloned.phoneUsage = cloned.phoneUsage.map((pu, idx) => ensurePhoneUsageClientId(email, pu, idx));
    } else if (cloned.phoneUsage && typeof cloned.phoneUsage === 'object') {
        cloned.phoneUsage = ensurePhoneUsageClientId(email, cloned.phoneUsage, 0);
    }
    return cloned;
}

function computeIngestIdempotencyKey(payload = {}) {
    const email = normalizeEmail(payload.email || payload.account?.email || '');
    const creds = payload.credentials && typeof payload.credentials === 'object'
        ? {
            passwordHash: payload.credentials.password ? sha256Hex(payload.credentials.password) : '',
            totpHash: (payload.credentials.totpSecret || payload.credentials.totp_secret)
                ? sha256Hex(payload.credentials.totpSecret || payload.credentials.totp_secret)
                : '',
            otpHash: (payload.credentials.otpauthUri || payload.credentials.otpauth_uri)
                ? sha256Hex(payload.credentials.otpauthUri || payload.credentials.otpauth_uri)
                : '',
            sourceVia: String(payload.credentials.sourceVia || payload.credentials.source_via || ''),
        }
        : null;
    const oauth = payload.oauthToken && typeof payload.oauthToken === 'object'
        ? {
            provider: String(payload.oauthToken.provider || 'antigravity'),
            rtHash: (payload.oauthToken.refreshToken || payload.oauthToken.refresh_token)
                ? sha256Hex(payload.oauthToken.refreshToken || payload.oauthToken.refresh_token)
                : '',
            atHash: (payload.oauthToken.accessToken || payload.oauthToken.access_token)
                ? sha256Hex(payload.oauthToken.accessToken || payload.oauthToken.access_token)
                : '',
            eligibility: String(payload.oauthToken.eligibility || ''),
            projectId: String(payload.oauthToken.projectId || payload.oauthToken.project_id || ''),
        }
        : null;
    const hashInput = {
        kind: 'ingest',
        email,
        acctId: String(payload.acctId || ''),
        rotate: Boolean(payload.rotate),
        accountPatch: payload.accountPatch || payload.account || null,
        creds,
        oauth,
        event: payload.event || null,
        events: Array.isArray(payload.events) ? payload.events : null,
        phoneUsage: payload.phoneUsage || null,
    };
    return `ing_${sha256Hex(canonicalJson(hashInput)).slice(0, 40)}`;
}

function computeSnapshotIdempotencyKey(payload = {}) {
    const deviceId = String(payload.deviceId || '').trim();
    const accountIdOrEmail = normalizeEmail(payload.accountIdOrEmail || payload.email || '');
    const hashInput = {
        kind: 'device_snapshot',
        deviceId,
        accountIdOrEmail,
        specSha: payload.profileSpec ? sha256Hex(canonicalJson(payload.profileSpec)) : '',
        stateSha: payload.storageState ? sha256Hex(canonicalJson(payload.storageState)) : '',
        goodSha: payload.goodStorageState ? sha256Hex(canonicalJson(payload.goodStorageState)) : '',
        identitySha256: String(payload.identitySha256 || ''),
        baseRevision: payload.baseRevision ?? payload.expectedRevision ?? null,
        storageMode: String(payload.storageMode || 'snapshot'),
    };
    return `snap_${sha256Hex(canonicalJson(hashInput)).slice(0, 40)}`;
}

function isConflictError(err) {
    if (!err) return false;
    const status = Number(err.status ?? err.statusCode ?? 0);
    const code = String(err.code || '').trim();
    return status === 409 || CONFLICT_ERROR_CODES.has(code);
}

function checkLocalGoodStateDowngrade(payload) {
    if (!payload || typeof payload !== 'object') return null;
    if (payload.goodStorageState === null || payload.goodStorageState === undefined) return null;

    const incomingGoodCount = countValidGoogleLoginCookies(payload.goodStorageState);
    if (incomingGoodCount > 0) return null;

    const deviceId = String(payload.deviceId || '').trim();
    const candidates = [];
    if (payload.profileDir) {
        candidates.push(path.join(path.resolve(String(payload.profileDir)), 'storage-state.good.json'));
    }
    if (payload.profilesDir && deviceId) {
        candidates.push(path.join(path.resolve(String(payload.profilesDir)), deviceId, 'storage-state.good.json'));
    }
    if (deviceId && !payload.profileDir && !payload.profilesDir) {
        candidates.push(path.join(resolveAccountProfilesDir(), deviceId, 'storage-state.good.json'));
    }

    for (const goodPath of candidates) {
        const localGood = readJsonSafe(goodPath);
        if (!localGood) continue;
        const localGoodCount = countValidGoogleLoginCookies(localGood);
        if (localGoodCount > 0) {
            return {
                code: 'vault_good_state_downgrade',
                error: `Refused to push empty-cookie snapshot as goodStorageState while stronger local storage-state.good.json exists (${localGoodCount} login cookies)`,
                localGoodCount,
                incomingGoodCount,
            };
        }
    }
    return null;
}

function normalizeDeviceSnapshotPayload(rawPayload = {}) {
    const cloned = JSON.parse(JSON.stringify(rawPayload && typeof rawPayload === 'object' ? rawPayload : {}));
    const deviceId = String(cloned.deviceId || cloned.profileId || '').trim();
    if (deviceId) cloned.deviceId = deviceId;
    const acct = String(cloned.accountIdOrEmail || cloned.email || cloned.accountId || '').trim();
    if (acct && !cloned.accountIdOrEmail) cloned.accountIdOrEmail = acct;

    // If caller only passed profileDir without pre-loaded spec/state, read clean device files
    if (cloned.profileDir && cloned.profileSpec === undefined && cloned.storageState === undefined && cloned.goodStorageState === undefined) {
        const dir = path.resolve(String(cloned.profileDir));
        const rawSpec = readJsonSafe(path.join(dir, 'profile.json'));
        if (rawSpec) {
            delete rawSpec.profileDir;
            delete rawSpec.storageStatePath;
            cloned.profileSpec = rawSpec;
        }
        const rawState = readJsonSafe(path.join(dir, 'storage-state.json'));
        if (rawState) cloned.storageState = rawState;
        const rawGood = readJsonSafe(path.join(dir, 'storage-state.good.json'));
        if (rawGood) cloned.goodStorageState = rawGood;
    }

    if (cloned.profileSpec && typeof cloned.profileSpec === 'object') {
        delete cloned.profileSpec.profileDir;
        delete cloned.profileSpec.storageStatePath;
    }

    return cloned;
}

function moveToConflicts({ filePath, record, err, conflictsDir }) {
    ensurePrivateDir(conflictsDir);
    const conflictPath = path.join(conflictsDir, path.basename(filePath));
    const code = String(err?.code || 'vault_version_conflict');
    const redactedErr = redactVaultOutboxError(err?.message || err || code);
    const updated = {
        ...record,
        status: 'conflict',
        conflict: true,
        conflictCode: code,
        conflictStatus: Number(err?.status ?? err?.statusCode ?? 409) || 409,
        conflictError: redactedErr,
        conflictAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
    };
    writePrivateJsonAtomic(conflictPath, updated);
    try { fs.rmSync(filePath, { force: true }); } catch { /* ignore */ }
    return { conflictFile: conflictPath, code, error: redactedErr };
}

async function dispatchIngest(vaultClient, payload) {
    if (!vaultClient || typeof vaultClient.ingestAccount !== 'function') {
        throw Object.assign(new Error('vaultClient.ingestAccount is not available'), { code: 'vault_not_configured' });
    }
    const email = normalizeEmail(payload.email || payload.account?.email || '');
    const eventsList = Array.isArray(payload.events)
        ? payload.events
        : (payload.event ? [payload.event] : []);
    const phoneList = Array.isArray(payload.phoneUsage)
        ? payload.phoneUsage
        : (payload.phoneUsage ? [payload.phoneUsage] : []);

    const primaryReq = {
        ...payload,
        ...(email ? { email } : {}),
    };
    if (payload.account && !payload.accountPatch) {
        const patch = { ...payload.account };
        delete patch.email;
        primaryReq.accountPatch = patch;
    }
    if (eventsList.length > 0 && !primaryReq.event) {
        primaryReq.event = eventsList[0];
    }
    if (Array.isArray(payload.phoneUsage)) {
        if (phoneList.length > 0) primaryReq.phoneUsage = phoneList[0];
        else delete primaryReq.phoneUsage;
    }

    const firstResp = await vaultClient.ingestAccount(primaryReq);

    for (let i = 1; i < eventsList.length; i += 1) {
        await vaultClient.ingestAccount({
            email,
            acctId: payload.acctId,
            event: eventsList[i],
            historicalEventOnly: true,
            ...(payload.machineId ? { machineId: payload.machineId } : {}),
        });
    }
    for (let i = 1; i < phoneList.length; i += 1) {
        await vaultClient.ingestAccount({
            email,
            acctId: payload.acctId,
            phoneUsage: phoneList[i],
            historicalEventOnly: true,
            ...(payload.machineId ? { machineId: payload.machineId } : {}),
        });
    }

    return firstResp;
}

async function dispatchDeviceSnapshot(vaultClient, payload) {
    if (!vaultClient || typeof vaultClient.pushDeviceBundle !== 'function') {
        throw Object.assign(new Error('vaultClient.pushDeviceBundle is not available'), { code: 'vault_not_configured' });
    }
    const deviceId = String(payload.deviceId || '').trim();
    if (!deviceId) {
        throw Object.assign(new Error('deviceId is required for device_snapshot'), { status: 400, code: 'vault_invalid_input' });
    }
    const bundleBody = { ...payload };
    delete bundleBody.profileDir;
    delete bundleBody.profilesDir;
    return vaultClient.pushDeviceBundle(deviceId, bundleBody);
}

export function enqueueOutboxItem(item, { stateDir = null } = {}) {
    if (!item || typeof item !== 'object') {
        throw new TypeError('enqueueOutboxItem requires an item object');
    }
    const kind = String(item.kind || item.type || 'ingest').trim().toLowerCase();
    if (kind !== 'ingest' && kind !== 'device_snapshot') {
        throw new Error(`Unsupported outbox item kind: ${kind}`);
    }

    const rawPayload = item.payload && typeof item.payload === 'object' ? item.payload : item;
    const normalizedPayload = kind === 'ingest'
        ? normalizeIngestPayload(rawPayload)
        : normalizeDeviceSnapshotPayload(rawPayload);

    const explicitKey = String(item.idempotencyKey || rawPayload.idempotencyKey || '').trim();
    const idempotencyKey = sanitizeFileSegment(
        explicitKey || (kind === 'ingest'
            ? computeIngestIdempotencyKey(normalizedPayload)
            : computeSnapshotIdempotencyKey(normalizedPayload))
    );

    const outboxDir = resolveOutboxDir(stateDir);
    const conflictsDir = resolveOutboxConflictsDir(stateDir);
    ensurePrivateDir(outboxDir);
    ensurePrivateDir(conflictsDir);

    const filePath = path.join(outboxDir, `${idempotencyKey}.json`);
    const existing = readJsonSafe(filePath);
    const nowIso = new Date().toISOString();

    const email = normalizeEmail(
        item.email || normalizedPayload.email || normalizedPayload.accountIdOrEmail || normalizedPayload.account?.email || ''
    ) || null;
    const deviceId = String(item.deviceId || normalizedPayload.deviceId || '').trim() || null;

    const record = {
        idempotencyKey,
        kind,
        status: 'pending',
        email,
        deviceId,
        attempts: Number(existing?.attempts || 0),
        lastError: existing?.lastError || null,
        createdAt: existing?.createdAt || item.createdAt || nowIso,
        updatedAt: nowIso,
        payload: normalizedPayload,
    };

    writePrivateJsonAtomic(filePath, record);
    return {
        queued: true,
        duplicate: Boolean(existing),
        idempotencyKey,
        filePath,
        kind,
        email,
        deviceId,
        record,
    };
}

export async function pushOrEnqueueIngest(payload, { stateDir = null, vaultClient = null, log = null } = {}) {
    const enqueued = enqueueOutboxItem({ kind: 'ingest', payload }, { stateDir });
    const { client, serverMode } = await resolveVaultClientIfServerMode({ stateDir, vaultClient });
    if (!serverMode || !client) {
        return {
            ok: false,
            pushed: false,
            queued: true,
            mode: 'local',
            idempotencyKey: enqueued.idempotencyKey,
            error: null,
        };
    }

    const conflictsDir = resolveOutboxConflictsDir(stateDir);
    try {
        const response = await dispatchIngest(client, enqueued.record.payload);
        try { fs.rmSync(enqueued.filePath, { force: true }); } catch { /* ignore */ }
        return {
            ok: true,
            pushed: true,
            queued: false,
            idempotencyKey: enqueued.idempotencyKey,
            response,
        };
    } catch (err) {
        if (isConflictError(err)) {
            const moved = moveToConflicts({
                filePath: enqueued.filePath,
                record: enqueued.record,
                err,
                conflictsDir,
            });
            log?.(`[vault-outbox] ingest conflict quarantined (${moved.code}): ${moved.error}`);
            return {
                ok: false,
                pushed: false,
                queued: false,
                conflict: true,
                code: moved.code,
                error: moved.error,
                idempotencyKey: enqueued.idempotencyKey,
                conflictFile: moved.conflictFile,
            };
        }
        const redactedErr = redactVaultOutboxError(err?.message || err);
        const updated = {
            ...enqueued.record,
            attempts: Number(enqueued.record.attempts || 0) + 1,
            lastError: redactedErr,
            updatedAt: new Date().toISOString(),
        };
        try { writePrivateJsonAtomic(enqueued.filePath, updated); } catch { /* ignore */ }
        log?.(`[vault-outbox] ingest queued for retry (${enqueued.idempotencyKey}): ${redactedErr}`);
        return {
            ok: false,
            pushed: false,
            queued: true,
            idempotencyKey: enqueued.idempotencyKey,
            error: redactedErr,
        };
    }
}

export async function pushOrEnqueueDeviceSnapshot(payload, { stateDir = null, vaultClient = null, log = null } = {}) {
    const normalized = normalizeDeviceSnapshotPayload(payload);
    const downgrade = checkLocalGoodStateDowngrade(normalized);
    if (downgrade) {
        log?.(`[vault-outbox] ${downgrade.error}`);
        return {
            ok: false,
            pushed: false,
            queued: false,
            conflict: true,
            refused: true,
            code: downgrade.code,
            error: downgrade.error,
        };
    }

    const enqueued = enqueueOutboxItem({ kind: 'device_snapshot', payload: normalized }, { stateDir });
    const { client, serverMode } = await resolveVaultClientIfServerMode({ stateDir, vaultClient });
    if (!serverMode || !client) {
        return {
            ok: false,
            pushed: false,
            queued: true,
            mode: 'local',
            idempotencyKey: enqueued.idempotencyKey,
            error: null,
        };
    }

    const conflictsDir = resolveOutboxConflictsDir(stateDir);
    try {
        const response = await dispatchDeviceSnapshot(client, enqueued.record.payload);
        try { fs.rmSync(enqueued.filePath, { force: true }); } catch { /* ignore */ }
        return {
            ok: true,
            pushed: true,
            queued: false,
            idempotencyKey: enqueued.idempotencyKey,
            response,
        };
    } catch (err) {
        if (isConflictError(err)) {
            const moved = moveToConflicts({
                filePath: enqueued.filePath,
                record: enqueued.record,
                err,
                conflictsDir,
            });
            log?.(`[vault-outbox] snapshot conflict quarantined (${moved.code}): ${moved.error}`);
            return {
                ok: false,
                pushed: false,
                queued: false,
                conflict: true,
                code: moved.code,
                error: moved.error,
                idempotencyKey: enqueued.idempotencyKey,
                conflictFile: moved.conflictFile,
            };
        }
        const redactedErr = redactVaultOutboxError(err?.message || err);
        const updated = {
            ...enqueued.record,
            attempts: Number(enqueued.record.attempts || 0) + 1,
            lastError: redactedErr,
            updatedAt: new Date().toISOString(),
        };
        try { writePrivateJsonAtomic(enqueued.filePath, updated); } catch { /* ignore */ }
        log?.(`[vault-outbox] snapshot queued for retry (${enqueued.idempotencyKey}): ${redactedErr}`);
        return {
            ok: false,
            pushed: false,
            queued: true,
            idempotencyKey: enqueued.idempotencyKey,
            error: redactedErr,
        };
    }
}

function readTopLevelJsonFilesFifo(dirPath) {
    if (!dirPath || !fs.existsSync(dirPath)) return [];
    let entries = [];
    try {
        entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch {
        return [];
    }
    const items = [];
    for (const ent of entries) {
        if (!ent.isFile()) continue;
        const name = ent.name;
        if (!name.endsWith('.json') || name.startsWith('.') || name.includes('.tmp-')) continue;
        const fp = path.join(dirPath, name);
        const record = readJsonSafe(fp);
        if (!record) continue;
        items.push({ filePath: fp, fileName: name, record });
    }
    items.sort((a, b) => {
        const ca = String(a.record.createdAt || '');
        const cb = String(b.record.createdAt || '');
        if (ca !== cb) return ca.localeCompare(cb);
        return a.fileName.localeCompare(b.fileName);
    });
    return items;
}

function summarizeRecord(filePath, record) {
    return {
        idempotencyKey: record.idempotencyKey || path.basename(filePath, '.json'),
        kind: record.kind || 'ingest',
        status: record.status || (record.conflict ? 'conflict' : 'pending'),
        email: record.email || null,
        deviceId: record.deviceId || null,
        attempts: Number(record.attempts || 0),
        lastError: record.lastError || record.conflictError || null,
        conflict: Boolean(record.conflict),
        conflictCode: record.conflictCode || null,
        conflictAt: record.conflictAt || null,
        createdAt: record.createdAt || null,
        updatedAt: record.updatedAt || null,
        filePath,
    };
}

export function listOutboxItems({ stateDir = null, includeConflicts = true } = {}) {
    const outboxDir = resolveOutboxDir(stateDir);
    const conflictsDir = resolveOutboxConflictsDir(stateDir);
    const pending = readTopLevelJsonFilesFifo(outboxDir).map(({ filePath, record }) => summarizeRecord(filePath, record));
    const conflicts = includeConflicts
        ? readTopLevelJsonFilesFifo(conflictsDir).map(({ filePath, record }) => summarizeRecord(filePath, record))
        : [];
    return {
        outboxDir,
        conflictsDir,
        pending,
        conflicts,
    };
}

export async function flushVaultOutbox({ stateDir = null, vaultClient = null, dryRun = false, log = null } = {}) {
    const outboxDir = resolveOutboxDir(stateDir);
    const conflictsDir = resolveOutboxConflictsDir(stateDir);
    const pendingFiles = readTopLevelJsonFilesFifo(outboxDir);
    const existingConflicts = readTopLevelJsonFilesFifo(conflictsDir);

    if (dryRun) {
        return {
            flushed: 0,
            pending: pendingFiles.length,
            conflicts: existingConflicts.length,
            skipped: pendingFiles.length,
            errors: [],
            dryRun: true,
        };
    }

    if (pendingFiles.length === 0) {
        return {
            flushed: 0,
            pending: 0,
            conflicts: existingConflicts.length,
            skipped: 0,
            errors: [],
        };
    }

    const { client, serverMode } = await resolveVaultClientIfServerMode({ stateDir, vaultClient });
    if (!serverMode || !client) {
        return {
            flushed: 0,
            pending: pendingFiles.length,
            conflicts: existingConflicts.length,
            skipped: pendingFiles.length,
            errors: [],
        };
    }

    let flushed = 0;
    let remainingPending = 0;
    let newConflicts = 0;
    let skipped = 0;
    const errors = [];

    for (const { filePath, record } of pendingFiles) {
        if (!fs.existsSync(filePath)) continue;
        const kind = String(record.kind || 'ingest').trim().toLowerCase();
        try {
            if (kind === 'device_snapshot') {
                const downgrade = checkLocalGoodStateDowngrade(record.payload);
                if (downgrade) {
                    const err = Object.assign(new Error(downgrade.error), {
                        status: 409,
                        code: downgrade.code,
                    });
                    moveToConflicts({ filePath, record, err, conflictsDir });
                    newConflicts += 1;
                    log?.(`[vault-outbox] flush quarantined downgrade (${record.idempotencyKey}): ${downgrade.error}`);
                    continue;
                }
                await dispatchDeviceSnapshot(client, record.payload);
            } else if (kind === 'ingest') {
                await dispatchIngest(client, record.payload);
            } else {
                skipped += 1;
                remainingPending += 1;
                continue;
            }
            try { fs.rmSync(filePath, { force: true }); } catch { /* ignore */ }
            flushed += 1;
        } catch (err) {
            if (isConflictError(err)) {
                const moved = moveToConflicts({ filePath, record, err, conflictsDir });
                newConflicts += 1;
                log?.(`[vault-outbox] flush conflict quarantined (${moved.code}): ${moved.error}`);
            } else {
                const redactedErr = redactVaultOutboxError(err?.message || err);
                const updated = {
                    ...record,
                    attempts: Number(record.attempts || 0) + 1,
                    lastError: redactedErr,
                    updatedAt: new Date().toISOString(),
                };
                try { writePrivateJsonAtomic(filePath, updated); } catch { /* ignore */ }
                remainingPending += 1;
                errors.push({
                    idempotencyKey: record.idempotencyKey,
                    kind,
                    email: record.email || null,
                    deviceId: record.deviceId || null,
                    error: redactedErr,
                });
            }
        }
    }

    return {
        flushed,
        pending: remainingPending,
        conflicts: existingConflicts.length + newConflicts,
        skipped,
        errors,
    };
}

export default {
    resolveOutboxDir,
    resolveOutboxConflictsDir,
    redactVaultOutboxError,
    enqueueOutboxItem,
    pushOrEnqueueIngest,
    pushOrEnqueueDeviceSnapshot,
    flushVaultOutbox,
    listOutboxItems,
};
