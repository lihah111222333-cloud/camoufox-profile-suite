// SPDX-License-Identifier: AGPL-3.0-or-later
// Unit tests for Account Vault envelope encryption, KEK rotation, Zstd+AEAD blobs,
// secret-key sanitization, and TOTP generation (strictly synthetic test vectors).

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { VAULT_ERROR_CODES } from '../ops/cloud-server/account-vault-contract.mjs';
import { createAccountVaultBlobStore } from '../ops/cloud-server/account-vault-blobs.mjs';
import {
    assertNoSecretKeys,
    generateKekRing,
    generateTotpCode,
    hmacFingerprint,
    loadKekRing,
    openBlobBuffer,
    openField,
    redactText,
    rewrapDek,
    sealBlobBuffer,
    sealField,
    stripSecretKeys,
    writeKekRingFile
} from '../ops/cloud-server/account-vault-crypto.mjs';

function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('AES-256-GCM sealField/openField roundtrip, AAD cross-row tamper rejection, and wrong KEK rejection', () => {
    const ring = generateKekRing({ version: 1 });
    const otherRing = generateKekRing({ version: 1 });
    const secret = 'SynthPass!987654';
    const aadA = {
        table: 'account_credentials',
        entityId: 'acct-uuid-alpha',
        recordId: 'cred-uuid-1',
        kekVersion: 1
    };

    const sealed = sealField(ring, secret, aadA);
    assert.equal(sealed.kekVersion, 1);
    assert.equal(sealed.iv.length, 12);
    assert.equal(sealed.authTag.length, 16);
    assert.ok(sealed.wrappedDek.length > 32);
    assert.equal(sealed.ciphertext.toString('utf8').includes(secret), false);

    const opened = openField(ring, sealed, aadA);
    assert.equal(opened.toString('utf8'), secret);

    // Cross-row AAD tamper: moving row A ciphertext to account B or record 2 must fail
    assert.throws(() =>
        openField(ring, sealed, { ...aadA, entityId: 'acct-uuid-beta' })
    );
    assert.throws(() =>
        openField(ring, sealed, { ...aadA, recordId: 'cred-uuid-2' })
    );
    assert.throws(() =>
        openField(ring, sealed, { ...aadA, table: 'account_oauth_tokens' })
    );

    // Wrong KEK must fail
    assert.throws(() => openField(otherRing, sealed, aadA));

    // Ciphertext / authTag tamper must fail
    const badCipher = {
        ...sealed,
        ciphertext: Buffer.from(sealed.ciphertext)
    };
    badCipher.ciphertext[0] ^= 0xff;
    assert.throws(() => openField(ring, badCipher, aadA));
});

test('KEK v1 -> v2 rewrapDek rotates key version without re-encrypting field ciphertext or blob bytes', () => {
    const ringV1 = generateKekRing({ version: 1 });
    const v2KeyHex = crypto.randomBytes(32).toString('hex');
    const ringV12 = {
        activeVersion: 2,
        keys: {
            1: ringV1.keys[1],
            2: v2KeyHex
        },
        pepper: ringV1.pepper
    };
    const ringV2Only = {
        activeVersion: 2,
        keys: {
            2: v2KeyHex
        },
        pepper: ringV1.pepper
    };

    // 1) Field rewrap
    const fieldAad = {
        table: 'account_credentials',
        entityId: 'acct-uuid-rot',
        recordId: 'cred-uuid-rot'
    };
    const sealedField = sealField(ringV1, 'SynthPass!RotateMe', fieldAad);
    assert.equal(sealedField.kekVersion, 1);

    const rewrappedField = rewrapDek(ringV12, sealedField.wrappedDek, 1, 2, fieldAad);
    assert.equal(rewrappedField.kekVersion, 2);

    // Old ciphertext bytes unchanged, opened with v2-only ring
    const openedWithV2 = openField(
        ringV2Only,
        {
            ciphertext: sealedField.ciphertext,
            iv: sealedField.iv,
            authTag: sealedField.authTag,
            wrappedDek: rewrappedField.wrappedDek,
            kekVersion: rewrappedField.kekVersion
        },
        fieldAad
    );
    assert.equal(openedWithV2.toString('utf8'), 'SynthPass!RotateMe');

    // v1-only ring can no longer open rewrapped record
    assert.throws(() =>
        openField(
            ringV1,
            {
                ciphertext: sealedField.ciphertext,
                iv: sealedField.iv,
                authTag: sealedField.authTag,
                wrappedDek: rewrappedField.wrappedDek,
                kekVersion: rewrappedField.kekVersion
            },
            fieldAad
        )
    );

    // 2) Blob rewrap (cipherBuf untouched!)
    const blobAad = {
        table: 'device_snapshots',
        entityId: 'acct-rot01',
        recordId: 'snap-uuid-rot'
    };
    const rawPayload = Buffer.from(
        JSON.stringify({
            cookies: [
                { name: 'SID', value: 'FAKE_SID_ROTATE_001' },
                { name: 'HSID', value: 'FAKE_HSID_ROTATE_002' }
            ]
        }),
        'utf8'
    );
    const sealedBlob = sealBlobBuffer(ringV1, rawPayload, blobAad);
    assert.equal(sealedBlob.kekVersion, 1);

    const rewrappedBlob = rewrapDek(ringV12, sealedBlob.wrappedDek, 1, 2, blobAad);
    assert.equal(rewrappedBlob.kekVersion, 2);

    const openedBlob = openBlobBuffer(
        ringV2Only,
        {
            cipherBuf: sealedBlob.cipherBuf,
            iv: sealedBlob.iv,
            authTag: sealedBlob.authTag,
            wrappedDek: rewrappedBlob.wrappedDek,
            kekVersion: rewrappedBlob.kekVersion,
            contentSha256: sealedBlob.contentSha256
        },
        blobAad
    );
    assert.deepEqual(openedBlob, rawPayload);
});

test('Zstd+AEAD blob roundtrip, content-addressed 0600 disk layout, and zero plaintext on disk', () => {
    const tmp = makeTempDir('vault-blob-test-');
    try {
        const blobDir = path.join(tmp, 'blobs');
        const store = createAccountVaultBlobStore({ blobDir });
        const ring = generateKekRing({ version: 1 });

        const fakeCookie = 'FAKE_SID_TOKEN_ALPHA_001';
        const rawJson = JSON.stringify({
            cookies: Array.from({ length: 15 }, (_, idx) => ({
                name: idx === 0 ? 'SID' : `COOKIE_${idx}`,
                value: `${fakeCookie}_${idx}`,
                domain: '.google.com'
            })),
            origins: [{ origin: 'https://accounts.google.com', localStorage: [] }]
        });
        const rawBuf = Buffer.from(rawJson, 'utf8');
        const aad = {
            table: 'device_snapshots',
            entityId: 'acct-alpha001',
            recordId: 'snap-001'
        };

        const sealed = sealBlobBuffer(ring, rawBuf, aad);
        assert.equal(sealed.rawBytes, rawBuf.length);
        assert.ok(sealed.cipherBytes > 0);
        assert.match(sealed.contentSha256, /^[a-f0-9]{64}$/);

        const cipherSha = crypto.createHash('sha256').update(sealed.cipherBuf).digest('hex');
        const putRes = store.putBlob(cipherSha, sealed.cipherBuf);
        assert.equal(putRes.blobKey, `${cipherSha.slice(0, 2)}/${cipherSha}.zst.enc`);
        assert.equal(store.hasBlob(putRes.blobKey), true);
        assert.equal(fs.statSync(putRes.path).mode & 0o777, 0o600);

        // Raw file bytes on disk MUST NOT contain plaintext cookie or JSON keys
        const diskBytes = fs.readFileSync(putRes.path);
        assert.equal(diskBytes.toString('utf8').includes(fakeCookie), false);
        assert.equal(diskBytes.toString('latin1').includes(fakeCookie), false);
        assert.equal(diskBytes.toString('utf8').includes('accounts.google.com'), false);

        const loadedCipher = store.getBlob(putRes.blobKey);
        const decrypted = openBlobBuffer(
            ring,
            {
                cipherBuf: loadedCipher,
                iv: sealed.iv,
                authTag: sealed.authTag,
                wrappedDek: sealed.wrappedDek,
                kekVersion: sealed.kekVersion,
                contentSha256: sealed.contentSha256
            },
            aad
        );
        assert.deepEqual(decrypted, rawBuf);

        // Tampered contentSha256 fails integrity check
        assert.throws(
            () =>
                openBlobBuffer(
                    ring,
                    {
                        cipherBuf: loadedCipher,
                        iv: sealed.iv,
                        authTag: sealed.authTag,
                        wrappedDek: sealed.wrappedDek,
                        kekVersion: sealed.kekVersion,
                        contentSha256: '0'.repeat(64)
                    },
                    aad
                ),
            /SHA-256/i
        );

        // Path traversal rejected
        assert.throws(() => store.blobPathForKey('../escape.zst.enc'));
        assert.equal(store.deleteBlob(putRes.blobKey), true);
        assert.equal(store.hasBlob(putRes.blobKey), false);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('KEK ring file persistence enforces 0600 permissions and supports raw 64-hex fallback', () => {
    const tmp = makeTempDir('vault-kek-test-');
    try {
        const ring = generateKekRing({ version: 1 });
        const keyFile = path.join(tmp, 'master.key');
        writeKekRingFile(keyFile, ring);
        assert.equal(fs.statSync(keyFile).mode & 0o777, 0o600);

        const loaded = loadKekRing(keyFile);
        assert.deepEqual(loaded, ring);

        // World-readable permission must be rejected in strict mode
        fs.chmodSync(keyFile, 0o644);
        assert.throws(() => loadKekRing(keyFile), /Insecure KEK file permissions/);
        const nonStrict = loadKekRing(keyFile, { strictPermissions: false });
        assert.deepEqual(nonStrict, ring);

        // Raw 64-hex file support
        const rawHexFile = path.join(tmp, 'raw.key');
        const hex = crypto.randomBytes(32).toString('hex');
        fs.writeFileSync(rawHexFile, `${hex}\n`, { mode: 0o600 });
        const loadedRaw = loadKekRing(rawHexFile);
        assert.equal(loadedRaw.activeVersion, 1);
        assert.equal(loadedRaw.keys[1], hex);
        assert.match(loadedRaw.pepper, /^[a-f0-9]{64}$/);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('assertNoSecretKeys, stripSecretKeys, hmacFingerprint, redactText, and generateTotpCode', () => {
    // assertNoSecretKeys & stripSecretKeys
    assert.equal(assertNoSecretKeys({ stage: 'ready', exit: 'SN01', nested: { ok: true } }), true);
    for (const badPayload of [
        { password: 'SynthPass!987654' },
        { nested: { totpSecret: 'JBSWY3DPEHPK3PXP' } },
        { arr: [{ refresh_token: '1//0gSyntheticRefreshToken999' }] },
        { cookies: [{ name: 'SID', value: 'FAKE_SID_TOKEN_ALPHA_001' }] }
    ]) {
        assert.throws(
            () => assertNoSecretKeys(badPayload),
            (err) => err?.code === VAULT_ERROR_CODES.SECRET_REJECTED && err?.statusCode === 400
        );
    }

    const stripped = stripSecretKeys({
        email: 'synthetic-alpha@example.test',
        password: 'SynthPass!987654',
        nested: {
            stage: 'final',
            totp_secret: 'JBSWY3DPEHPK3PXP',
            otpauthUri: 'otpauth://totp/Google:a?secret=JBSWY3DPEHPK3PXP'
        },
        items: [{ ok: true, refresh_token: '1//0gSyntheticRefreshToken999' }]
    });
    assert.deepEqual(stripped, {
        email: 'synthetic-alpha@example.test',
        nested: { stage: 'final' },
        items: [{ ok: true }]
    });

    // hmacFingerprint
    const ring = generateKekRing({ version: 1 });
    const otherRing = generateKekRing({ version: 1 });
    const fp1 = hmacFingerprint(ring, 'SynthPass!987654');
    const fp2 = hmacFingerprint(ring, 'SynthPass!987654');
    const fpDiff = hmacFingerprint(ring, 'OtherPass!123');
    const fpOtherPepper = hmacFingerprint(otherRing, 'SynthPass!987654');
    assert.match(fp1, /^[a-f0-9]{64}$/);
    assert.equal(fp1, fp2);
    assert.notEqual(fp1, fpDiff);
    assert.notEqual(fp1, fpOtherPepper);

    // redactText
    const rawMsg =
        'Failed Bearer cfx_m_aabbccdd_SecretPart999 rt=1//0gSyntheticRefreshToken999 ' +
        'proxy=socks5://u:ProxySecret99@127.0.0.1:1080 password=SynthPass!987654 ' +
        'uri=otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP';
    const redacted = redactText(rawMsg);
    for (const leaked of [
        'SecretPart999',
        '1//0gSyntheticRefreshToken999',
        'ProxySecret99',
        'SynthPass!987654',
        'JBSWY3DPEHPK3PXP'
    ]) {
        assert.equal(redacted.includes(leaked), false, `redactText leaked ${leaked}`);
    }

    // generateTotpCode: RFC 6238 SHA1 vector (secret "12345678901234567890" -> GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
    const rfc = generateTotpCode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', { nowMs: 59_000, stepSec: 30, digits: 8 });
    assert.equal(rfc.code, '94287082');
    assert.equal(rfc.periodSec, 30);
    assert.equal(rfc.remainingSec, 1);

    const six = generateTotpCode('JBSWY3DPEHPK3PXP', { nowMs: 1_700_000_000_000 });
    assert.match(six.code, /^\d{6}$/);
    assert.equal(six.periodSec, 30);
    assert.ok(six.remainingSec >= 1 && six.remainingSec <= 30);

    const fromUri = generateTotpCode(
        'otpauth://totp/Google:synthetic@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Google',
        { nowMs: 1_700_000_000_000 }
    );
    assert.equal(fromUri.code, six.code);

    assert.throws(() => generateTotpCode('0189!@#$'));
    assert.throws(() => generateTotpCode('A'));
});
