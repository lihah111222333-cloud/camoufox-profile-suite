// SPDX-License-Identifier: AGPL-3.0-or-later
// Envelope encryption (AES-256-GCM + AAD), Zstd+AEAD blob framing, HMAC fingerprinting,
// TOTP code generation, and secret-key sanitization/redaction for Account Vault.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import {
    FORBIDDEN_EVENT_SECRET_KEYS,
    VAULT_ERROR_CODES,
    buildVaultAad
} from './account-vault-contract.mjs';

const HEX_64_RE = /^[a-f0-9]{64}$/i;
const GCM_IV_LEN = 12;
const GCM_TAG_LEN = 16;
const DEK_LEN = 32;
const WRAPPED_DEK_LEN = GCM_IV_LEN + GCM_TAG_LEN + DEK_LEN;

const FORBIDDEN_KEY_SET = new Set(
    FORBIDDEN_EVENT_SECRET_KEYS.map((k) => String(k).toLowerCase())
);

function assertValidHex64(value, label) {
    const str = String(value || '').trim().toLowerCase();
    if (!HEX_64_RE.test(str)) {
        throw new Error(`${label} must be a 64-character hex string (32 bytes)`);
    }
    return str;
}

function normalizeKekRing(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw new Error('Invalid KEK ring object');
    }
    const activeVersion = Number(raw.activeVersion);
    if (!Number.isInteger(activeVersion) || activeVersion < 1) {
        throw new Error('KEK ring activeVersion must be a positive integer');
    }
    if (!raw.keys || typeof raw.keys !== 'object' || Array.isArray(raw.keys)) {
        throw new Error('KEK ring keys map is required');
    }
    const keys = {};
    for (const [verKey, hexVal] of Object.entries(raw.keys)) {
        const verNum = Number(verKey);
        if (!Number.isInteger(verNum) || verNum < 1) {
            throw new Error(`Invalid KEK version key: ${verKey}`);
        }
        keys[verNum] = assertValidHex64(hexVal, `KEK v${verNum}`);
    }
    if (!keys[activeVersion]) {
        throw new Error(`KEK ring missing activeVersion key: ${activeVersion}`);
    }
    const pepper = raw.pepper
        ? assertValidHex64(raw.pepper, 'KEK ring pepper')
        : crypto
            .createHmac('sha256', Buffer.from(keys[activeVersion], 'hex'))
            .update('camoufox-vault-pepper-v1')
            .digest('hex');
    return { activeVersion, keys, pepper };
}

function getKekKeyBuffer(kekRing, version) {
    const ring = normalizeKekRing(kekRing);
    const ver = Number(version);
    const hex = ring.keys[ver];
    if (!hex) {
        throw Object.assign(new Error(`KEK version ${ver} not found in key ring`), {
            statusCode: 500,
            code: 'vault_kek_version_missing'
        });
    }
    return Buffer.from(hex, 'hex');
}

function buildPayloadAad(aadParts) {
    // Payload AAD binds table + entityId + recordId across KEK rotations
    // so rewrapDek can rotate KEK version without re-encrypting large blobs.
    return buildVaultAad({
        table: aadParts?.table || '',
        entityId: aadParts?.entityId || '',
        recordId: aadParts?.recordId || '',
        kekVersion: 0
    });
}

function buildWrapAad(aadParts, kekVersion) {
    return buildVaultAad({
        table: `${String(aadParts?.table || '')}:dek`,
        entityId: aadParts?.entityId || '',
        recordId: aadParts?.recordId || '',
        kekVersion
    });
}

function wrapDek(kekBuf, dekBuf, aadParts, kekVersion) {
    const iv = crypto.randomBytes(GCM_IV_LEN);
    const cipher = crypto.createCipheriv('aes-256-gcm', kekBuf, iv);
    cipher.setAAD(buildWrapAad(aadParts, kekVersion));
    const enc = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([iv, tag, enc]);
}

function unwrapDek(kekBuf, wrappedDek, aadParts, kekVersion) {
    const buf = Buffer.isBuffer(wrappedDek) ? wrappedDek : Buffer.from(wrappedDek || '');
    if (buf.length !== WRAPPED_DEK_LEN) {
        throw new Error('Invalid wrapped DEK length');
    }
    const iv = buf.subarray(0, GCM_IV_LEN);
    const tag = buf.subarray(GCM_IV_LEN, GCM_IV_LEN + GCM_TAG_LEN);
    const enc = buf.subarray(GCM_IV_LEN + GCM_TAG_LEN);
    const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, iv);
    decipher.setAAD(buildWrapAad(aadParts, kekVersion));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]);
}

export function generateKekRing({ version = 1 } = {}) {
    const ver = Number(version);
    if (!Number.isInteger(ver) || ver < 1) {
        throw new Error('version must be a positive integer');
    }
    return {
        activeVersion: ver,
        keys: {
            [ver]: crypto.randomBytes(32).toString('hex')
        },
        pepper: crypto.randomBytes(32).toString('hex')
    };
}

export function writeKekRingFile(filePath, ring) {
    if (!filePath || typeof filePath !== 'string') {
        throw new Error('filePath is required');
    }
    const normalized = normalizeKekRing(ring);
    const resolved = path.resolve(filePath);
    const dir = path.dirname(resolved);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${resolved}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
    const payload = JSON.stringify(normalized, null, 2) + '\n';
    try {
        fs.writeFileSync(tmp, payload, { encoding: 'utf8', mode: 0o600 });
        fs.chmodSync(tmp, 0o600);
        fs.renameSync(tmp, resolved);
    } catch (err) {
        try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
        throw err;
    }
    return resolved;
}

export function loadKekRing(filePath, { strictPermissions = true } = {}) {
    if (!filePath || typeof filePath !== 'string') {
        throw new Error('KEK ring filePath is required');
    }
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) {
        throw new Error(`KEK ring file not found: ${resolved}`);
    }
    const stat = fs.statSync(resolved);
    if (!stat.isFile()) {
        throw new Error(`KEK ring path is not a regular file: ${resolved}`);
    }
    if (strictPermissions !== false && process.platform !== 'win32') {
        const mode = stat.mode & 0o777;
        const isRootReadOnlyGroup = stat.uid === 0 && mode === 0o440;
        if ((mode & 0o077) !== 0 && !isRootReadOnlyGroup) {
            throw new Error(
                `Insecure KEK file permissions on ${resolved} (mode=${mode.toString(8)}, expected 0600, 0400, or root-owned 0440)`
            );
        }
    }
    const rawText = fs.readFileSync(resolved, 'utf8').trim();
    if (!rawText) {
        throw new Error(`KEK ring file is empty: ${resolved}`);
    }
    if (HEX_64_RE.test(rawText)) {
        return normalizeKekRing({
            activeVersion: 1,
            keys: { 1: rawText.toLowerCase() }
        });
    }
    let parsed;
    try {
        parsed = JSON.parse(rawText);
    } catch (err) {
        throw new Error(`Failed to parse KEK ring JSON: ${err.message}`);
    }
    return normalizeKekRing(parsed);
}

export function sealField(kekRing, plaintext, aadParts) {
    const ring = normalizeKekRing(kekRing);
    const kekVersion = ring.activeVersion;
    const kekBuf = getKekKeyBuffer(ring, kekVersion);
    const dek = crypto.randomBytes(DEK_LEN);
    const iv = crypto.randomBytes(GCM_IV_LEN);
    const plainBuf = Buffer.isBuffer(plaintext)
        ? plaintext
        : Buffer.from(String(plaintext ?? ''), 'utf8');

    const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
    cipher.setAAD(buildPayloadAad(aadParts));
    const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
    const authTag = cipher.getAuthTag();
    const wrappedDek = wrapDek(kekBuf, dek, aadParts, kekVersion);
    dek.fill(0);

    return {
        ciphertext,
        iv,
        authTag,
        wrappedDek,
        kekVersion
    };
}

export function openField(kekRing, sealed, aadParts) {
    if (!sealed || typeof sealed !== 'object') {
        throw new Error('Sealed record is required');
    }
    const ring = normalizeKekRing(kekRing);
    const kekVersion = Number(sealed.kekVersion ?? sealed.kek_version);
    const kekBuf = getKekKeyBuffer(ring, kekVersion);
    const wrappedDek = sealed.wrappedDek ?? sealed.wrapped_dek;
    const iv = Buffer.isBuffer(sealed.iv) ? sealed.iv : Buffer.from(sealed.iv || '');
    const authTag = Buffer.isBuffer(sealed.authTag ?? sealed.auth_tag)
        ? (sealed.authTag ?? sealed.auth_tag)
        : Buffer.from((sealed.authTag ?? sealed.auth_tag) || '');
    const ciphertext = Buffer.isBuffer(sealed.ciphertext)
        ? sealed.ciphertext
        : Buffer.from(sealed.ciphertext || '');

    if (iv.length !== GCM_IV_LEN) throw new Error('Invalid GCM IV length');
    if (authTag.length !== GCM_TAG_LEN) throw new Error('Invalid GCM authTag length');

    const dek = unwrapDek(kekBuf, wrappedDek, aadParts, kekVersion);
    try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', dek, iv);
        decipher.setAAD(buildPayloadAad(aadParts));
        decipher.setAuthTag(authTag);
        return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } finally {
        dek.fill(0);
    }
}

export function rewrapDek(kekRing, wrappedDek, oldKekVersion, targetKekVersion, aadParts) {
    const ring = normalizeKekRing(kekRing);
    const oldVer = Number(oldKekVersion);
    const nextVer = Number(targetKekVersion);
    const oldKekBuf = getKekKeyBuffer(ring, oldVer);
    const nextKekBuf = getKekKeyBuffer(ring, nextVer);
    const dek = unwrapDek(oldKekBuf, wrappedDek, aadParts, oldVer);
    try {
        const nextWrapped = wrapDek(nextKekBuf, dek, aadParts, nextVer);
        return {
            wrappedDek: nextWrapped,
            kekVersion: nextVer
        };
    } finally {
        dek.fill(0);
    }
}

export function sealBlobBuffer(kekRing, rawBuf, aadParts) {
    const input = Buffer.isBuffer(rawBuf)
        ? rawBuf
        : (rawBuf instanceof Uint8Array
            ? Buffer.from(rawBuf)
            : Buffer.from(String(rawBuf ?? ''), 'utf8'));
    const contentSha256 = crypto.createHash('sha256').update(input).digest('hex');
    const compressed = zlib.zstdCompressSync(input);
    const sealed = sealField(kekRing, compressed, aadParts);
    return {
        cipherBuf: sealed.ciphertext,
        iv: sealed.iv,
        authTag: sealed.authTag,
        wrappedDek: sealed.wrappedDek,
        kekVersion: sealed.kekVersion,
        rawBytes: input.length,
        cipherBytes: sealed.ciphertext.length,
        contentSha256
    };
}

export const DEFAULT_MAX_BLOB_DECOMPRESS_BYTES = 32 * 1024 * 1024;

export function openBlobBuffer(kekRing, sealedBlob, aadParts, { maxOutputLength = DEFAULT_MAX_BLOB_DECOMPRESS_BYTES } = {}) {
    if (!sealedBlob || typeof sealedBlob !== 'object') {
        throw new Error('Sealed blob descriptor is required');
    }
    const compressed = openField(kekRing, {
        ciphertext: sealedBlob.cipherBuf ?? sealedBlob.ciphertext,
        iv: sealedBlob.iv,
        authTag: sealedBlob.authTag ?? sealedBlob.auth_tag,
        wrappedDek: sealedBlob.wrappedDek ?? sealedBlob.wrapped_dek,
        kekVersion: sealedBlob.kekVersion ?? sealedBlob.kek_version
    }, aadParts);
    const limit = Number.isInteger(Number(maxOutputLength)) && Number(maxOutputLength) > 0
        ? Number(maxOutputLength)
        : DEFAULT_MAX_BLOB_DECOMPRESS_BYTES;
    const rawBuf = zlib.zstdDecompressSync(compressed, { maxOutputLength: limit });
    const expectedSha = sealedBlob.contentSha256 ?? sealedBlob.content_sha256;
    if (expectedSha) {
        const actualSha = crypto.createHash('sha256').update(rawBuf).digest('hex');
        if (actualSha !== String(expectedSha).toLowerCase()) {
            throw new Error('Decrypted blob SHA-256 integrity mismatch');
        }
    }
    return rawBuf;
}

export function hmacFingerprint(kekRing, plaintext) {
    const ring = normalizeKekRing(kekRing);
    const pepperBuf = Buffer.from(ring.pepper, 'hex');
    const data = Buffer.isBuffer(plaintext)
        ? plaintext
        : Buffer.from(String(plaintext ?? ''), 'utf8');
    return crypto.createHmac('sha256', pepperBuf).update(data).digest('hex');
}

function base32Decode(input) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let secret = String(input || '').trim();
    if (secret.startsWith('otpauth://')) {
        try {
            secret = new URL(secret).searchParams.get('secret') || '';
        } catch {
            secret = '';
        }
    }
    const clean = secret.toUpperCase().replace(/[\s-]+/g, '').replace(/=+$/, '');
    if (!clean || !/^[A-Z2-7]+$/.test(clean)) {
        throw Object.assign(new Error('Invalid TOTP secret: non-Base32 characters'), {
            statusCode: 400,
            code: VAULT_ERROR_CODES.INVALID_INPUT
        });
    }
    let bits = '';
    for (const ch of clean) {
        const idx = alphabet.indexOf(ch);
        if (idx >= 0) {
            bits += idx.toString(2).padStart(5, '0');
        }
    }
    const bytes = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) {
        bytes.push(Number.parseInt(bits.slice(i, i + 8), 2));
    }
    return Buffer.from(bytes);
}

export function generateTotpCode(base32Secret, { nowMs = Date.now(), stepSec = 30, digits = 6 } = {}) {
    const key = base32Decode(base32Secret);
    if (!key.length) {
        throw Object.assign(new Error('Invalid TOTP secret'), {
            statusCode: 400,
            code: VAULT_ERROR_CODES.INVALID_INPUT
        });
    }
    const period = Math.max(1, Number(stepSec) || 30);
    const numDigits = Math.max(4, Math.min(10, Number(digits) || 6));
    const epochSec = Math.floor(Number(nowMs) / 1000);
    const counter = Math.floor(epochSec / period);
    const remainingSec = period - (epochSec % period);

    const counterBuf = Buffer.alloc(8);
    counterBuf.writeBigUInt64BE(BigInt(counter));
    const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary =
        ((hmac[offset] & 0x7f) << 24) |
        ((hmac[offset + 1] & 0xff) << 16) |
        ((hmac[offset + 2] & 0xff) << 8) |
        (hmac[offset + 3] & 0xff);
    const mod = 10 ** numDigits;
    const code = String(binary % mod).padStart(numDigits, '0');
    return {
        code,
        remainingSec,
        periodSec: period
    };
}

function findForbiddenKey(node, seen = new WeakSet()) {
    if (!node || typeof node !== 'object') return null;
    if (seen.has(node)) return null;
    seen.add(node);
    if (Array.isArray(node)) {
        for (const item of node) {
            const hit = findForbiddenKey(item, seen);
            if (hit) return hit;
        }
        return null;
    }
    for (const [k, v] of Object.entries(node)) {
        if (FORBIDDEN_KEY_SET.has(String(k).toLowerCase())) {
            return k;
        }
        const hit = findForbiddenKey(v, seen);
        if (hit) return hit;
    }
    return null;
}

export function assertNoSecretKeys(obj) {
    const hit = findForbiddenKey(obj);
    if (hit) {
        throw Object.assign(
            new Error(`Forbidden secret field rejected in payload: ${hit}`),
            {
                statusCode: 400,
                code: VAULT_ERROR_CODES.SECRET_REJECTED
            }
        );
    }
    return true;
}

export function stripSecretKeys(obj, seen = new WeakSet()) {
    if (obj === null || obj === undefined || typeof obj !== 'object') return obj;
    if (seen.has(obj)) return undefined;
    seen.add(obj);
    if (Array.isArray(obj)) {
        return obj.map((item) => stripSecretKeys(item, seen));
    }
    if (obj instanceof Date) {
        return new Date(obj.getTime());
    }
    const out = {};
    for (const [k, v] of Object.entries(obj)) {
        if (FORBIDDEN_KEY_SET.has(String(k).toLowerCase())) continue;
        out[k] = stripSecretKeys(v, seen);
    }
    return out;
}

export function redactText(text) {
    if (text === null || text === undefined) return '';
    let s = String(text);
    s = s.replace(/cfx_m_[A-Za-z0-9_-]+/gi, 'cfx_m_[REDACTED]');
    s = s.replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]');
    s = s.replace(/1\/\/0[A-Za-z0-9_-]{8,}/g, '[REDACTED_RT]');
    s = s.replace(/ya29\.[A-Za-z0-9._-]{8,}/g, '[REDACTED_AT]');
    s = s.replace(/otpauth:\/\/[^\s"']+/gi, 'otpauth://[REDACTED]');
    s = s.replace(/([a-z][a-z0-9+.-]*:\/\/)([^:@\s/]+):([^@\s/]+)@/gi, '$1[REDACTED]:[REDACTED]@');
    s = s.replace(
        /"(password|totpSecret|totp_secret|otpauthUri|otpauth_uri|refresh_token|refreshToken|access_token|accessToken|id_token|idToken|apiKey|api_key|kek|dek|leaseToken|lease_token)"(\s*:\s*)"[^"]*"/gi,
        '"$1"$2"[REDACTED]"'
    );
    s = s.replace(
        /\b(password|totpSecret|totp_secret|otpauthUri|otpauth_uri|refresh_token|refreshToken|access_token|accessToken|id_token|idToken|apiKey|api_key|kek|dek|leaseToken|lease_token)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}\]"']+)/gi,
        '$1$2[REDACTED]'
    );
    return s;
}
