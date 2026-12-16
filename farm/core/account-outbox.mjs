// SPDX-License-Identifier: AGPL-3.0-or-later
// Local 0600 write-ahead Outbox queue for Account Pool server synchronization.
// Ensures signup/ops scripts NEVER lose credentials when server/network/knockd is unreachable,
// while supporting deterministic idempotent enqueue + exponential backoff flush.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { FORBIDDEN_EVENT_SECRET_KEYS } from '../../ops/cloud-server/account-vault-contract.mjs';

export const OUTBOX_BACKOFF_MS = Object.freeze([5_000, 15_000, 45_000, 120_000, 300_000]);

export function resolveDefaultOutboxStateDir(env = process.env) {
    if (env.CAMOUFOX_VAULT_STATE_DIR) return path.resolve(env.CAMOUFOX_VAULT_STATE_DIR);
    if (env.GMAIL_CREATOR_STATE_DIR) return path.resolve(env.GMAIL_CREATOR_STATE_DIR);
    return path.join(os.homedir(), '.local', 'state', 'gmail-account-creator');
}

export function resolveOutboxDirs({ outboxDir = null, stateDir = null, env = process.env } = {}) {
    const root = outboxDir
        ? path.resolve(outboxDir)
        : (stateDir
            ? path.join(path.resolve(stateDir), 'account-outbox')
            : (env.CAMOUFOX_ACCOUNT_OUTBOX_DIR
                ? path.resolve(env.CAMOUFOX_ACCOUNT_OUTBOX_DIR)
                : path.join(resolveDefaultOutboxStateDir(env), 'account-outbox')));
    return {
        root,
        pendingDir: path.join(root, 'pending'),
        syncedDir: path.join(root, 'synced'),
    };
}

function ensurePrivateDir(dirPath) {
    fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(dirPath, 0o700); } catch { /* ignore */ }
}

function writePrivateJsonAtomic(filePath, data) {
    ensurePrivateDir(path.dirname(filePath));
    const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
    try { fs.chmodSync(tmpPath, 0o600); } catch { /* ignore */ }
    fs.renameSync(tmpPath, filePath);
    try { fs.chmodSync(filePath, 0o600); } catch { /* ignore */ }
}

export function redactOutboxText(input) {
    let text = String(input || '');
    text = text
        .replace(/cfx_m_[A-Za-z0-9_-]+/g, 'cfx_m_<redacted>')
        .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer <redacted>')
        .replace(/eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, 'jwt.<redacted>')
        .replace(/1\/\/[A-Za-z0-9_-]+/g, '1//<redacted>')
        .replace(/ya29\.[A-Za-z0-9_.-]+/g, 'ya29.<redacted>')
        .replace(/otpauth:\/\/[^\s"']+/gi, 'otpauth://<redacted>')
        .replace(/((?:socks5h?|https?):\/\/[^:\s"'`/@]+:)([^@\s"'`]+)(@)/gi, '$1<redacted>$3')
        .replace(
            /(\b(?:SID|HSID|SSID|APISID|SAPISID|LSID|SIDCC|__Secure-[13]P(?:SID|APISID|SIDTS|SIDCC))\s*=\s*)([^\s"';,&}\]]+)/g,
            '$1<redacted>'
        );
    for (const key of FORBIDDEN_EVENT_SECRET_KEYS) {
        const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const quotedRe = new RegExp(`(["']?${escaped}["']?\\s*[:=]\\s*["'])([^"']*)(["'])`, 'gi');
        text = text.replace(quotedRe, '$1<redacted>$3');
        const unquotedRe = new RegExp(`(\\b${escaped}\\s*[:=]\\s*)(?!["']|<redacted>)([^"',\\s;}]+)`, 'gi');
        text = text.replace(unquotedRe, '$1<redacted>');
    }
    return text.slice(0, 500);
}

function canonicalizeForHash(value) {
    if (Array.isArray(value)) return value.map((v) => canonicalizeForHash(v));
    if (!value || typeof value !== 'object') return value;
    const out = {};
    for (const k of Object.keys(value).sort()) {
        if (value[k] !== undefined) out[k] = canonicalizeForHash(value[k]);
    }
    return out;
}

function sha256Hex(value) {
    return crypto.createHash('sha256').update(String(value ?? ''), 'utf8').digest('hex');
}

function stableNormalizePayloadForKey(payload = {}) {
    const email = String(payload.email || '').trim().toLowerCase();
    const rawTotp = payload.credentials?.totpSecret || payload.credentials?.totp_secret || '';
    const rawOtp = payload.credentials?.otpauthUri || payload.credentials?.otpauth_uri || '';
    const creds = payload.credentials && typeof payload.credentials === 'object'
        ? {
            passwordHash: payload.credentials.password ? sha256Hex(payload.credentials.password) : '',
            totpHash: rawTotp ? sha256Hex(rawTotp) : '',
            otpHash: rawOtp ? sha256Hex(rawOtp) : '',
            sourceVia: String(payload.credentials.sourceVia || payload.credentials.source_via || payload.credentials.via || ''),
        }
        : null;
    const rawRt = payload.oauthToken?.refreshToken || payload.oauthToken?.refresh_token || '';
    const rawAt = payload.oauthToken?.accessToken || payload.oauthToken?.access_token || '';
    const rawId = payload.oauthToken?.idToken || payload.oauthToken?.id_token || '';
    const oauth = payload.oauthToken && typeof payload.oauthToken === 'object'
        ? {
            provider: String(payload.oauthToken.provider || 'antigravity'),
            rtHash: rawRt ? sha256Hex(rawRt) : '',
            atHash: rawAt ? sha256Hex(rawAt) : '',
            idHash: rawId ? sha256Hex(rawId) : '',
            eligibility: String(payload.oauthToken.eligibility || ''),
            projectId: String(payload.oauthToken.projectId || payload.oauthToken.project_id || ''),
        }
        : null;
    const event = payload.event && typeof payload.event === 'object'
        ? {
            clientEventId: String(payload.event.clientEventId || payload.event.client_event_id || ''),
            eventType: String(payload.event.eventType || payload.event.event_type || ''),
            stage: String(payload.event.stage || ''),
            occurredAt: String(payload.event.occurredAt || payload.event.occurred_at || ''),
            payload: canonicalizeForHash(payload.event.payload || payload.event.payloadJson || null),
        }
        : null;
    const phoneUsage = payload.phoneUsage && typeof payload.phoneUsage === 'object'
        ? {
            clientEventId: String(payload.phoneUsage.clientEventId || payload.phoneUsage.client_event_id || ''),
            phoneE164: String(payload.phoneUsage.phoneE164 || payload.phoneUsage.phone_e164 || payload.phoneUsage.phone || ''),
            kind: String(payload.phoneUsage.kind || ''),
            occurredAt: String(payload.phoneUsage.occurredAt || payload.phoneUsage.occurred_at || ''),
        }
        : null;
    return {
        email,
        acctId: String(payload.acctId || ''),
        rotate: Boolean(payload.rotate),
        creds,
        oauth,
        event,
        accountPatch: canonicalizeForHash(payload.accountPatch || null),
        phoneUsage,
    };
}

export function buildIdempotencyKey(payload = {}) {
    if (payload.idempotencyKey && /^[a-zA-Z0-9._:-]{8,128}$/.test(String(payload.idempotencyKey))) {
        return String(payload.idempotencyKey);
    }
    const normalized = stableNormalizePayloadForKey(payload);
    return 'obx_' + sha256Hex(JSON.stringify(normalized)).slice(0, 40);
}

function sanitizeSafeFileName(key) {
    return String(key || '').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 96);
}

export function computeBackoffMs(attempts) {
    const idx = Math.max(0, Math.min(OUTBOX_BACKOFF_MS.length - 1, Number(attempts || 1) - 1));
    return OUTBOX_BACKOFF_MS[idx];
}

function stripSecretsFromReceipt(payload = {}) {
    return {
        email: String(payload.email || '').trim().toLowerCase(),
        acctId: payload.acctId || null,
        hasCredentials: Boolean(
            payload.credentials && (
                payload.credentials.password
                || payload.credentials.totpSecret
                || payload.credentials.totp_secret
                || payload.credentials.otpauthUri
                || payload.credentials.otpauth_uri
            )
        ),
        hasOauthToken: Boolean(payload.oauthToken && (payload.oauthToken.refreshToken || payload.oauthToken.refresh_token)),
        eventType: payload.event?.eventType || payload.event?.event_type || null,
        hasAccountPatch: Boolean(payload.accountPatch),
        hasPhoneUsage: Boolean(payload.phoneUsage),
    };
}

export function enqueueAccountIngest(payload, {
    outboxDir = null,
    stateDir = null,
    idempotencyKey = null,
    force = false,
    nowMs = Date.now(),
    env = process.env,
} = {}) {
    if (!payload || typeof payload !== 'object') {
        throw new TypeError('enqueueAccountIngest requires a payload object');
    }
    const email = String(payload.email || '').trim().toLowerCase();
    if (!email) {
        throw Object.assign(new Error('enqueueAccountIngest requires payload.email'), { code: 'OUTBOX_NO_EMAIL' });
    }

    const dirs = resolveOutboxDirs({ outboxDir, stateDir, env });
    ensurePrivateDir(dirs.pendingDir);
    ensurePrivateDir(dirs.syncedDir);

    const key = sanitizeSafeFileName(idempotencyKey || buildIdempotencyKey(payload));
    const pendingPath = path.join(dirs.pendingDir, `${key}.json`);
    const syncedPath = path.join(dirs.syncedDir, `${key}.json`);

    if (!force && fs.existsSync(syncedPath)) {
        return { queued: false, alreadySynced: true, duplicate: true, idempotencyKey: key, filePath: syncedPath };
    }
    if (!force && fs.existsSync(pendingPath)) {
        return { queued: true, alreadySynced: false, duplicate: true, idempotencyKey: key, filePath: pendingPath };
    }

    const nowIso = new Date(nowMs).toISOString();
    const record = {
        idempotencyKey: key,
        status: 'pending',
        email,
        attempts: 0,
        nextRetryAt: nowIso,
        lastError: null,
        createdAt: nowIso,
        updatedAt: nowIso,
        payload: {
            ...payload,
            email,
            event: payload.event
                ? {
                    ...payload.event,
                    clientEventId: payload.event.clientEventId || key,
                }
                : undefined,
            phoneUsage: payload.phoneUsage
                ? {
                    ...payload.phoneUsage,
                    clientEventId: payload.phoneUsage.clientEventId || `${key}:phone`,
                }
                : undefined,
        },
    };
    writePrivateJsonAtomic(pendingPath, record);
    return { queued: true, alreadySynced: false, duplicate: false, idempotencyKey: key, filePath: pendingPath };
}

function isValidOutboxEntryObject(parsed, { requirePayload = false } = {}) {
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false;
    if (typeof parsed.idempotencyKey !== 'string') return false;
    const rawKey = parsed.idempotencyKey.trim();
    if (!rawKey || rawKey === '.' || rawKey === '..' || !/[A-Za-z0-9]/.test(rawKey)) return false;
    const safeKey = sanitizeSafeFileName(rawKey);
    if (!safeKey || safeKey === '.' || safeKey === '..' || !/[A-Za-z0-9]/.test(safeKey)) return false;
    if (requirePayload) {
        if (!parsed.payload || typeof parsed.payload !== 'object' || Array.isArray(parsed.payload)) {
            return false;
        }
        const email = String(parsed.payload.email || parsed.email || '').trim();
        if (!email) return false;
    } else if (typeof parsed.email !== 'string' || !parsed.email.trim()) {
        return false;
    }
    return true;
}

function readJsonDir(dirPath, { requirePayload = false } = {}) {
    if (!fs.existsSync(dirPath)) return [];
    const out = [];
    for (const name of fs.readdirSync(dirPath)) {
        if (!name.endsWith('.json') || name.includes('.tmp-')) continue;
        const fp = path.join(dirPath, name);
        try {
            const parsed = JSON.parse(fs.readFileSync(fp, 'utf8'));
            if (isValidOutboxEntryObject(parsed, { requirePayload })) {
                out.push({ filePath: fp, entry: parsed });
            }
        } catch {
            // Skip malformed file without crashing queue
        }
    }
    out.sort((a, b) => String(a.entry.createdAt || '').localeCompare(String(b.entry.createdAt || '')));
    return out;
}

export function listOutboxEntries({
    outboxDir = null,
    stateDir = null,
    includeSynced = false,
    redactPayloads = true,
    env = process.env,
} = {}) {
    const dirs = resolveOutboxDirs({ outboxDir, stateDir, env });
    const pending = readJsonDir(dirs.pendingDir, { requirePayload: true }).map(({ filePath, entry }) => ({
        filePath,
        ...(redactPayloads
            ? {
                idempotencyKey: entry.idempotencyKey,
                status: entry.status,
                email: entry.email,
                attempts: entry.attempts,
                nextRetryAt: entry.nextRetryAt,
                lastError: entry.lastError,
                createdAt: entry.createdAt,
                updatedAt: entry.updatedAt,
                summary: stripSecretsFromReceipt(entry.payload),
            }
            : entry),
    }));
    const synced = includeSynced
        ? readJsonDir(dirs.syncedDir, { requirePayload: false }).map(({ filePath, entry }) => ({ filePath, ...entry }))
        : [];
    return { pending, synced, dirs };
}

export async function flushOutbox({
    outboxDir = null,
    stateDir = null,
    vaultClient = null,
    ingestFn = null,
    force = false,
    limit = 100,
    nowMs = Date.now(),
    onlyKey = null,
    env = process.env,
} = {}) {
    const sender = ingestFn || (vaultClient && typeof vaultClient.ingestAccount === 'function'
        ? (payload) => vaultClient.ingestAccount(payload)
        : null);
    if (!sender) {
        throw Object.assign(new Error('flushOutbox requires vaultClient.ingestAccount or ingestFn'), { code: 'OUTBOX_NO_SENDER' });
    }

    const dirs = resolveOutboxDirs({ outboxDir, stateDir, env });
    ensurePrivateDir(dirs.pendingDir);
    ensurePrivateDir(dirs.syncedDir);

    const items = readJsonDir(dirs.pendingDir, { requirePayload: true });
    const filtered = onlyKey
        ? items.filter((x) => x.entry.idempotencyKey === sanitizeSafeFileName(onlyKey))
        : items;

    let attempted = 0;
    let synced = 0;
    let failed = 0;
    let skippedBackoff = 0;
    const results = [];

    for (const { filePath, entry } of filtered) {
        if (attempted >= limit) break;
        if (!fs.existsSync(filePath)) continue;
        const receiptPath = path.join(dirs.syncedDir, `${sanitizeSafeFileName(entry.idempotencyKey)}.json`);
        if (!force && fs.existsSync(receiptPath)) {
            try { fs.unlinkSync(filePath); } catch { /* ignore */ }
            continue;
        }
        const nextRetryMs = entry.nextRetryAt ? Date.parse(entry.nextRetryAt) : 0;
        if (!force && Number.isFinite(nextRetryMs) && nextRetryMs > nowMs) {
            skippedBackoff += 1;
            continue;
        }
        attempted += 1;
        try {
            const resp = await sender(entry.payload, entry);
            const syncedAt = new Date(nowMs).toISOString();
            writePrivateJsonAtomic(receiptPath, {
                idempotencyKey: entry.idempotencyKey,
                status: 'synced',
                email: entry.email,
                attempts: Number(entry.attempts || 0) + 1,
                createdAt: entry.createdAt,
                syncedAt,
                accountId: resp?.accountId || null,
                idempotentReplay: Boolean(resp?.idempotentReplay),
                summary: stripSecretsFromReceipt(entry.payload),
            });
            try { fs.unlinkSync(filePath); } catch { /* ignore */ }
            synced += 1;
            results.push({
                idempotencyKey: entry.idempotencyKey,
                email: entry.email,
                ok: true,
                idempotentReplay: Boolean(resp?.idempotentReplay),
            });
        } catch (err) {
            const attempts = Number(entry.attempts || 0) + 1;
            const backoffMs = computeBackoffMs(attempts);
            const updated = {
                ...entry,
                attempts,
                nextRetryAt: new Date(nowMs + backoffMs).toISOString(),
                lastError: redactOutboxText(err?.message || err),
                updatedAt: new Date(nowMs).toISOString(),
            };
            writePrivateJsonAtomic(filePath, updated);
            failed += 1;
            results.push({
                idempotencyKey: entry.idempotencyKey,
                email: entry.email,
                ok: false,
                attempts,
                nextRetryAt: updated.nextRetryAt,
                error: updated.lastError,
            });
        }
    }

    return {
        totalPending: items.length,
        remainingPending: Math.max(0, items.length - synced),
        attempted,
        synced,
        failed,
        skippedBackoff,
        results,
    };
}

export async function enqueueAndTryFlush(payload, opts = {}) {
    const enqueued = enqueueAccountIngest(payload, opts);
    if (!enqueued.queued) {
        return { ...enqueued, flush: { attempted: 0, synced: 0, failed: 0, skippedBackoff: 0 } };
    }
    if (!opts.vaultClient && !opts.ingestFn) {
        return { ...enqueued, flush: null };
    }
    const flush = await flushOutbox({
        ...opts,
        force: true,
        onlyKey: enqueued.idempotencyKey,
    });
    return { ...enqueued, flush };
}

export function createAccountOutbox({ outboxDir = null, stateDir = null, vaultClient = null, ingestFn = null, env = process.env } = {}) {
    return {
        dirs: resolveOutboxDirs({ outboxDir, stateDir, env }),
        enqueue: (payload, opts = {}) => enqueueAccountIngest(payload, { outboxDir, stateDir, env, ...opts }),
        list: (opts = {}) => listOutboxEntries({ outboxDir, stateDir, env, ...opts }),
        flush: (opts = {}) => flushOutbox({ outboxDir, stateDir, vaultClient, ingestFn, env, ...opts }),
        enqueueAndTryFlush: (payload, opts = {}) => enqueueAndTryFlush(payload, { outboxDir, stateDir, vaultClient, ingestFn, env, ...opts }),
    };
}

export default {
    OUTBOX_BACKOFF_MS,
    resolveDefaultOutboxStateDir,
    resolveOutboxDirs,
    redactOutboxText,
    buildIdempotencyKey,
    computeBackoffMs,
    enqueueAccountIngest,
    listOutboxEntries,
    flushOutbox,
    enqueueAndTryFlush,
    createAccountOutbox,
};
