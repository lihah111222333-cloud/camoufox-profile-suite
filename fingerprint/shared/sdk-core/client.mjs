// SPDX-License-Identifier: AGPL-3.0-or-later
// Pure ESM Cloud Browser S2S client & webhook signature utilities.
// Zero third-party dependencies, zero Node-only built-ins (runs in Node 20+ and modern browsers).

const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

const textEncoder = new TextEncoder();

function rotr32(value, bits) {
    return (value >>> bits) | (value << (32 - bits));
}

function toUtf8Bytes(input) {
    if (input instanceof Uint8Array) return input;
    return textEncoder.encode(String(input ?? ''));
}

function sha256Bytes(messageBytes) {
    const len = messageBytes.length;
    const bitLenHi = Math.floor(len / 0x20000000);
    const bitLenLo = (len << 3) >>> 0;
    const paddedLen = Math.ceil((len + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(messageBytes);
    padded[len] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(paddedLen - 8, bitLenHi, false);
    view.setUint32(paddedLen - 4, bitLenLo, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;

    const w = new Uint32Array(64);

    for (let offset = 0; offset < paddedLen; offset += 64) {
        for (let i = 0; i < 16; i += 1) {
            w[i] = view.getUint32(offset + i * 4, false);
        }
        for (let i = 16; i < 64; i += 1) {
            const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
            const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
        }

        let a = h0;
        let b = h1;
        let c = h2;
        let d = h3;
        let e = h4;
        let f = h5;
        let g = h6;
        let h = h7;

        for (let i = 0; i < 64; i += 1) {
            const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const ch = (e & f) ^ (~e & g);
            const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
            const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const temp2 = (S0 + maj) >>> 0;

            h = g;
            g = f;
            f = e;
            e = (d + temp1) >>> 0;
            d = c;
            c = b;
            b = a;
            a = (temp1 + temp2) >>> 0;
        }

        h0 = (h0 + a) >>> 0;
        h1 = (h1 + b) >>> 0;
        h2 = (h2 + c) >>> 0;
        h3 = (h3 + d) >>> 0;
        h4 = (h4 + e) >>> 0;
        h5 = (h5 + f) >>> 0;
        h6 = (h6 + g) >>> 0;
        h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    outView.setUint32(0, h0, false);
    outView.setUint32(4, h1, false);
    outView.setUint32(8, h2, false);
    outView.setUint32(12, h3, false);
    outView.setUint32(16, h4, false);
    outView.setUint32(20, h5, false);
    outView.setUint32(24, h6, false);
    outView.setUint32(28, h7, false);
    return out;
}

function bytesToHex(bytes) {
    let hex = '';
    for (let i = 0; i < bytes.length; i += 1) {
        hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
}

export function hmacSha256Hex(secret, payload) {
    const blockSize = 64;
    let keyBytes = toUtf8Bytes(secret);
    if (keyBytes.length > blockSize) {
        keyBytes = sha256Bytes(keyBytes);
    }
    const keyBlock = new Uint8Array(blockSize);
    keyBlock.set(keyBytes);

    const ipad = new Uint8Array(blockSize);
    const opad = new Uint8Array(blockSize);
    for (let i = 0; i < blockSize; i += 1) {
        ipad[i] = keyBlock[i] ^ 0x36;
        opad[i] = keyBlock[i] ^ 0x5c;
    }

    const msgBytes = toUtf8Bytes(payload);
    const inner = new Uint8Array(blockSize + msgBytes.length);
    inner.set(ipad, 0);
    inner.set(msgBytes, blockSize);
    const innerHash = sha256Bytes(inner);

    const outer = new Uint8Array(blockSize + 32);
    outer.set(opad, 0);
    outer.set(innerHash, blockSize);
    return bytesToHex(sha256Bytes(outer));
}

function timingSafeEqualHex(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    if (a.length !== b.length || a.length === 0) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i += 1) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
}

export class CloudBrowserSdkError extends Error {
    constructor(message, { status = 0, code = 'cloud_browser_sdk_error', details = null } = {}) {
        super(message);
        this.name = 'CloudBrowserSdkError';
        this.status = status;
        this.code = code;
        this.details = details;
    }
}

export function normalizeHttpBaseUrl(rawUrl, label = 'baseUrl') {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) {
        throw new CloudBrowserSdkError(`${label} is required`, { code: 'invalid_base_url' });
    }
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw new CloudBrowserSdkError(`${label} must be a valid http(s) URL`, { code: 'invalid_base_url' });
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new CloudBrowserSdkError(`${label} only supports http: or https: protocol`, { code: 'invalid_base_url' });
    }
    return trimmed.replace(/\/+$/, '');
}

export function assertValidHttpUrl(rawUrl, label = 'url') {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) {
        throw new CloudBrowserSdkError(`${label} is required`, { code: 'invalid_url' });
    }
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw new CloudBrowserSdkError(`${label} must be a valid http(s) URL`, { code: 'invalid_url' });
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new CloudBrowserSdkError(`${label} only supports http: or https: protocol`, { code: 'invalid_url' });
    }
    return parsed.href;
}

export function buildViewerUrl(baseUrl, launchTicket, { embed = false, extraParams = null } = {}) {
    const cleanBase = normalizeHttpBaseUrl(baseUrl, 'baseUrl');
    const ticket = String(launchTicket || '').trim();
    if (!ticket) {
        throw new CloudBrowserSdkError('launchTicket is required', { code: 'invalid_launch_ticket' });
    }
    const qs = new URLSearchParams();
    qs.set('ticket', ticket);
    if (embed) {
        qs.set('embed', '1');
    }
    if (extraParams && typeof extraParams === 'object') {
        for (const [key, value] of Object.entries(extraParams)) {
            if (value === undefined || value === null || value === '') continue;
            if (key === 'ticket' || key === 'embed') continue;
            qs.set(String(key), String(value));
        }
    }
    return `${cleanBase}/viewer.html?${qs.toString()}`;
}

export function signWebhookPayload({ rawBody, secret, timestamp = null } = {}) {
    const cleanSecret = String(secret || '');
    if (!cleanSecret) {
        throw new CloudBrowserSdkError('webhook secret is required', { code: 'invalid_webhook_secret' });
    }
    const bodyText = rawBody instanceof Uint8Array
        ? new TextDecoder().decode(rawBody)
        : String(rawBody ?? '');
    const ts = timestamp !== undefined && timestamp !== null && String(timestamp).trim() !== ''
        ? String(timestamp).trim()
        : '';
    const message = ts ? `${ts}.${bodyText}` : bodyText;
    return `sha256=${hmacSha256Hex(cleanSecret, message)}`;
}

export const WEBHOOK_SIGNATURE_HEADER = 'x-camoufox-signature-256';
export const WEBHOOK_TIMESTAMP_HEADER = 'x-camoufox-timestamp';

function readHeaderCaseInsensitive(headers, targetName) {
    if (!headers || typeof headers !== 'object') return null;
    const targetLower = String(targetName || '').toLowerCase();
    if (!targetLower) return null;

    if (typeof headers.get === 'function') {
        const val = headers.get(targetName) ?? headers.get(targetLower);
        if (val !== null && val !== undefined && String(val).trim() !== '') {
            return String(val).trim();
        }
        return null;
    }

    if (Array.isArray(headers)) {
        for (const entry of headers) {
            if (!Array.isArray(entry) || entry.length < 2) continue;
            if (String(entry[0] || '').toLowerCase() === targetLower) {
                const val = String(entry[1] ?? '').trim();
                if (val) return val;
            }
        }
        return null;
    }

    for (const [key, rawVal] of Object.entries(headers)) {
        if (String(key).toLowerCase() !== targetLower) continue;
        if (Array.isArray(rawVal)) {
            const first = rawVal.find((item) => item !== null && item !== undefined && String(item).trim() !== '');
            return first !== undefined ? String(first).trim() : null;
        }
        if (rawVal !== null && rawVal !== undefined && String(rawVal).trim() !== '') {
            return String(rawVal).trim();
        }
    }
    return null;
}

/**
 * Constant-time HMAC-SHA256 webhook signature verifier.
 * Supports:
 *  - Direct `headers` object / Fetch `Headers` instance (case-insensitive extraction of
 *    `X-Camoufox-Signature-256` and `X-Camoufox-Timestamp`)
 *  - Explicit `signatureHeader` (`sha256=<hex>`, bare `<64hex>`, or `t=<ts>,v1=<64hex>`) + optional `timestamp`
 *  - Replay window validation via `toleranceSec` (or alias `maxSkewSec`)
 */
export function verifyWebhookSignature({
    rawBody,
    headers = null,
    signatureHeader = null,
    secret,
    timestamp = null,
    toleranceSec = null,
    maxSkewSec = null,
    nowSec = Math.floor(Date.now() / 1000)
} = {}) {
    const cleanSecret = String(secret || '');
    const resolvedSigHeader = (signatureHeader !== null && signatureHeader !== undefined && String(signatureHeader).trim() !== '')
        ? String(signatureHeader).trim()
        : (readHeaderCaseInsensitive(headers, WEBHOOK_SIGNATURE_HEADER) || '');
    const resolvedTimestamp = (timestamp !== null && timestamp !== undefined && String(timestamp).trim() !== '')
        ? String(timestamp).trim()
        : readHeaderCaseInsensitive(headers, WEBHOOK_TIMESTAMP_HEADER);

    if (!cleanSecret || !resolvedSigHeader || rawBody === undefined || rawBody === null) {
        return false;
    }

    let providedHex = '';
    let effectiveTimestamp = resolvedTimestamp;

    if (/^sha256=[0-9a-f]{64}$/i.test(resolvedSigHeader)) {
        providedHex = resolvedSigHeader.slice('sha256='.length).toLowerCase();
    } else if (/^[0-9a-f]{64}$/i.test(resolvedSigHeader)) {
        providedHex = resolvedSigHeader.toLowerCase();
    } else if (resolvedSigHeader.includes('v1=')) {
        const parts = resolvedSigHeader.split(',').map((p) => p.trim());
        for (const part of parts) {
            if (part.startsWith('t=') && !effectiveTimestamp) {
                effectiveTimestamp = part.slice(2).trim();
            } else if (part.startsWith('v1=')) {
                providedHex = part.slice(3).trim().toLowerCase();
            }
        }
    }

    if (!/^[0-9a-f]{64}$/.test(providedHex)) {
        return false;
    }

    const effectiveSkew = (toleranceSec !== null && toleranceSec !== undefined)
        ? toleranceSec
        : maxSkewSec;
    if (effectiveTimestamp !== null && Number.isFinite(Number(effectiveSkew)) && Number(effectiveSkew) > 0) {
        const parsedTs = Number(effectiveTimestamp);
        if (!Number.isFinite(parsedTs) || Math.abs(nowSec - parsedTs) > Number(effectiveSkew)) {
            return false;
        }
    }

    const bodyText = rawBody instanceof Uint8Array
        ? new TextDecoder().decode(rawBody)
        : String(rawBody);
    const signingInput = effectiveTimestamp !== null ? `${effectiveTimestamp}.${bodyText}` : bodyText;
    const expectedHex = hmacSha256Hex(cleanSecret, signingInput);
    return timingSafeEqualHex(providedHex, expectedHex);
}

function resolveReturnedViewerUrl(cleanBase, payload) {
    if (!payload || typeof payload !== 'object') return payload;
    if (typeof payload.viewerUrl === 'string' && payload.viewerUrl.startsWith('/')) {
        return {
            ...payload,
            viewerUrl: `${cleanBase}${payload.viewerUrl}`
        };
    }
    return payload;
}

function isPlainObject(value) {
    return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function encodeFilterQuery(filters, allowedKeys) {
    if (!filters || typeof filters !== 'object') return '';
    const qs = new URLSearchParams();
    for (const key of allowedKeys) {
        const raw = filters[key];
        if (raw === undefined || raw === null) continue;
        if (typeof raw === 'boolean') {
            qs.set(key, raw ? 'true' : 'false');
            continue;
        }
        if (raw instanceof Date) {
            if (Number.isNaN(raw.getTime())) {
                throw new CloudBrowserSdkError(`${key} must be a valid Date`, { code: 'invalid_query_param' });
            }
            qs.set(key, raw.toISOString());
            continue;
        }
        if (key === 'limit' || key === 'offset') {
            if (raw === '') continue;
            const num = Number(raw);
            if (!Number.isFinite(num) || num < 0) {
                throw new CloudBrowserSdkError(`${key} must be a non-negative finite number`, {
                    code: 'invalid_query_param'
                });
            }
            qs.set(key, String(Math.trunc(num)));
            continue;
        }
        const text = String(raw).trim();
        if (!text) continue;
        qs.set(key, text);
    }
    const serialized = qs.toString();
    return serialized ? `?${serialized}` : '';
}

export function createCloudBrowserClient({
    baseUrl,
    s2sToken,
    tenantId = undefined,
    fetchImpl = globalThis.fetch,
    defaultHeaders = {}
} = {}) {
    const cleanBase = normalizeHttpBaseUrl(baseUrl, 'baseUrl');
    const cleanToken = String(s2sToken || '').trim();
    if (!cleanToken) {
        throw new CloudBrowserSdkError('s2sToken is required', { code: 'invalid_s2s_token' });
    }
    const rawExplicitTenantId = tenantId !== undefined && tenantId !== null ? String(tenantId).trim() : '';
    const explicitTenantId = rawExplicitTenantId && rawExplicitTenantId !== '*' ? rawExplicitTenantId : null;
    const cleanTenantId = explicitTenantId || 'default';
    if (typeof fetchImpl !== 'function') {
        throw new CloudBrowserSdkError('fetchImpl is required in environments without global fetch', {
            code: 'fetch_unavailable'
        });
    }

    function resolveQueryTenantId(overrideTenantId) {
        if (overrideTenantId !== undefined && overrideTenantId !== null) {
            const trimmed = String(overrideTenantId).trim();
            if (!trimmed || trimmed === '*') return null;
            return trimmed;
        }
        return explicitTenantId;
    }

    async function requestJson(method, apiPath, body = undefined) {
        const normalizedPath = apiPath.startsWith('/') ? apiPath : `/${apiPath}`;
        const headers = {
            Accept: 'application/json',
            Authorization: `Bearer ${cleanToken}`,
            ...defaultHeaders
        };
        const init = { method, headers };
        if (body !== undefined) {
            headers['Content-Type'] = 'application/json; charset=utf-8';
            init.body = JSON.stringify(body);
        }

        const res = await fetchImpl(`${cleanBase}${normalizedPath}`, init);
        const text = typeof res.text === 'function' ? await res.text() : '';
        let data = null;
        if (text) {
            try {
                data = JSON.parse(text);
            } catch {
                data = { rawText: text };
            }
        }
        if (!res.ok) {
            const msg = data?.error || data?.message || `Cloud BaaS request failed (${res.status})`;
            throw new CloudBrowserSdkError(msg, {
                status: res.status,
                code: data?.code || 'cloud_baas_request_failed',
                details: data
            });
        }
        return data;
    }

    async function createSession(params = {}) {
        const payload = {
            tenantId: cleanTenantId,
            executionPolicy: 'cloud_only',
            ...params
        };
        if (payload.startUrl !== undefined && payload.startUrl !== null && payload.startUrl !== '') {
            payload.startUrl = assertValidHttpUrl(payload.startUrl, 'startUrl');
        }
        if (payload.metadata !== undefined && payload.metadata !== null) {
            if (!isPlainObject(payload.metadata)) {
                throw new CloudBrowserSdkError('metadata must be a plain object', { code: 'invalid_metadata' });
            }
            payload.metadata = { ...payload.metadata };
        }
        const result = await requestJson('POST', '/api/cloud/v1/sessions', payload);
        return resolveReturnedViewerUrl(cleanBase, result);
    }

    async function openEphemeral(params = {}) {
        return createSession({
            ...params,
            sessionMode: 'ephemeral',
            executionPolicy: 'cloud_only'
        });
    }

    async function openPersistent(params = {}) {
        const subjectId = String(params?.subjectId || '').trim();
        if (!subjectId) {
            throw new CloudBrowserSdkError('subjectId is required for persistent cloud sessions', {
                code: 'invalid_subject_id'
            });
        }
        return createSession({
            ...params,
            subjectId,
            sessionMode: 'persistent',
            executionPolicy: 'cloud_only'
        });
    }

    async function refreshTicket(sessionId, { embed } = {}) {
        const cleanId = String(sessionId || '').trim();
        if (!cleanId) {
            throw new CloudBrowserSdkError('sessionId is required', { code: 'invalid_session_id' });
        }
        const body = embed !== undefined ? { embed: Boolean(embed) } : {};
        const result = await requestJson('POST', `/api/cloud/v1/sessions/${encodeURIComponent(cleanId)}/ticket`, body);
        return resolveReturnedViewerUrl(cleanBase, result);
    }

    async function getSession(sessionId) {
        const cleanId = String(sessionId || '').trim();
        if (!cleanId) {
            throw new CloudBrowserSdkError('sessionId is required', { code: 'invalid_session_id' });
        }
        return requestJson('GET', `/api/cloud/v1/sessions/${encodeURIComponent(cleanId)}`);
    }

    async function stopSession(sessionId, { reason, promoteOnClose } = {}) {
        const cleanId = String(sessionId || '').trim();
        if (!cleanId) {
            throw new CloudBrowserSdkError('sessionId is required', { code: 'invalid_session_id' });
        }
        const cleanReason = reason !== undefined && reason !== null && String(reason).trim() !== ''
            ? String(reason).trim()
            : '';
        const suffix = cleanReason ? `?reason=${encodeURIComponent(cleanReason)}` : '';
        if (promoteOnClose !== undefined && promoteOnClose !== null) {
            let normalizedPromote;
            if (typeof promoteOnClose === 'boolean') {
                normalizedPromote = promoteOnClose;
            } else if (isPlainObject(promoteOnClose)) {
                normalizedPromote = { ...promoteOnClose };
            } else {
                throw new CloudBrowserSdkError('promoteOnClose must be a boolean or plain object', {
                    code: 'invalid_promote_on_close'
                });
            }
            const body = {
                ...(cleanReason ? { reason: cleanReason } : {}),
                promoteOnClose: normalizedPromote
            };
            return requestJson('DELETE', `/api/cloud/v1/sessions/${encodeURIComponent(cleanId)}${suffix}`, body);
        }
        return requestJson('DELETE', `/api/cloud/v1/sessions/${encodeURIComponent(cleanId)}${suffix}`);
    }

    async function promoteSession(sessionId, { subjectId, subjectLabel, metadata, onlyOnCallback } = {}) {
        const cleanId = String(sessionId || '').trim();
        if (!cleanId) {
            throw new CloudBrowserSdkError('sessionId is required', { code: 'invalid_session_id' });
        }
        const cleanSubjectId = String(subjectId || '').trim();
        if (!cleanSubjectId) {
            throw new CloudBrowserSdkError('subjectId is required for promoteSession', {
                code: 'invalid_subject_id'
            });
        }
        const body = { subjectId: cleanSubjectId };
        if (subjectLabel !== undefined && subjectLabel !== null && String(subjectLabel).trim() !== '') {
            body.subjectLabel = String(subjectLabel).trim();
        }
        if (metadata !== undefined && metadata !== null) {
            if (!isPlainObject(metadata)) {
                throw new CloudBrowserSdkError('metadata must be a plain object', { code: 'invalid_metadata' });
            }
            body.metadata = { ...metadata };
        }
        if (onlyOnCallback !== undefined && onlyOnCallback !== null) {
            body.onlyOnCallback = Boolean(onlyOnCallback);
        }
        return requestJson('POST', `/api/cloud/v1/sessions/${encodeURIComponent(cleanId)}/promote`, body);
    }

    async function listSessions(filters = {}) {
        const effectiveTenantId = resolveQueryTenantId(filters?.tenantId);
        const queryInput = {
            ...(filters && typeof filters === 'object' ? filters : {}),
            tenantId: effectiveTenantId
        };
        const qs = encodeFilterQuery(queryInput, [
            'tenantId',
            'subjectId',
            'operatorId',
            'status',
            'sessionMode',
            'callbackCaptured',
            'promoted',
            'from',
            'to',
            'limit',
            'offset'
        ]);
        return requestJson('GET', `/api/cloud/v1/sessions${qs}`);
    }

    async function listEnvironments(filters = {}) {
        const effectiveTenantId = resolveQueryTenantId(filters?.tenantId);
        const queryInput = {
            ...(filters && typeof filters === 'object' ? filters : {}),
            tenantId: effectiveTenantId
        };
        const qs = encodeFilterQuery(queryInput, [
            'tenantId',
            'subjectId',
            'search',
            'includeDeleted',
            'limit',
            'offset'
        ]);
        return requestJson('GET', `/api/cloud/v1/environments${qs}`);
    }

    async function getEnvironment(subjectId, opts = {}) {
        const cleanSubjectId = String(subjectId || '').trim();
        if (!cleanSubjectId) {
            throw new CloudBrowserSdkError('subjectId is required', { code: 'invalid_subject_id' });
        }
        const effectiveTenantId = resolveQueryTenantId(opts?.tenantId);
        const qs = encodeFilterQuery({ tenantId: effectiveTenantId }, ['tenantId']);
        return requestJson('GET', `/api/cloud/v1/environments/${encodeURIComponent(cleanSubjectId)}${qs}`);
    }

    async function deleteEnvironment(subjectId, opts = {}) {
        const cleanSubjectId = String(subjectId || '').trim();
        if (!cleanSubjectId) {
            throw new CloudBrowserSdkError('subjectId is required', { code: 'invalid_subject_id' });
        }
        const effectiveTenantId = resolveQueryTenantId(opts?.tenantId);
        const qs = encodeFilterQuery({ tenantId: effectiveTenantId }, ['tenantId']);
        return requestJson('DELETE', `/api/cloud/v1/environments/${encodeURIComponent(cleanSubjectId)}${qs}`);
    }

    async function getStats(filters = {}) {
        const effectiveTenantId = resolveQueryTenantId(filters?.tenantId);
        const queryInput = {
            ...(filters && typeof filters === 'object' ? filters : {}),
            tenantId: effectiveTenantId
        };
        const qs = encodeFilterQuery(queryInput, ['tenantId', 'operatorId', 'from', 'to']);
        return requestJson('GET', `/api/cloud/v1/stats${qs}`);
    }

    return {
        baseUrl: cleanBase,
        tenantId: cleanTenantId,
        requestJson,
        createSession,
        openEphemeral,
        openPersistent,
        refreshTicket,
        getSession,
        stopSession,
        promoteSession,
        listSessions,
        listEnvironments,
        getEnvironment,
        deleteEnvironment,
        getStats,
        buildViewerUrl: (launchTicket, opts = {}) => buildViewerUrl(cleanBase, launchTicket, opts)
    };
}
