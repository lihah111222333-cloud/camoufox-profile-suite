// SPDX-License-Identifier: AGPL-3.0-or-later
// Content-addressed encrypted blob storage on disk (<blobDir>/<sha256[0..2]>/<sha256>.zst.enc)

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const SHA256_RE = /^[a-f0-9]{64}$/i;
const BLOB_KEY_RE = /^([a-f0-9]{2})\/([a-f0-9]{64})\.zst\.enc$/i;

export function createAccountVaultBlobStore({ blobDir }) {
    if (!blobDir || typeof blobDir !== 'string') {
        throw new Error('blobDir is required');
    }
    const rootDir = path.resolve(blobDir);
    fs.mkdirSync(rootDir, { recursive: true, mode: 0o700 });

    function normalizeBlobKey(rawKey) {
        let key = String(rawKey || '').trim().replace(/^blobs\//, '');
        if (SHA256_RE.test(key)) {
            const hex = key.toLowerCase();
            key = `${hex.slice(0, 2)}/${hex}.zst.enc`;
        }
        const match = BLOB_KEY_RE.exec(key);
        if (!match) {
            throw new Error(`Invalid blobKey format: ${rawKey}`);
        }
        const prefix = match[1].toLowerCase();
        const sha = match[2].toLowerCase();
        if (sha.slice(0, 2) !== prefix) {
            throw new Error(`Mismatched blobKey prefix: ${rawKey}`);
        }
        return `${prefix}/${sha}.zst.enc`;
    }

    function blobPathForKey(blobKey) {
        const normalized = normalizeBlobKey(blobKey);
        const resolved = path.resolve(rootDir, normalized);
        if (!resolved.startsWith(rootDir + path.sep)) {
            throw new Error(`Path traversal rejected for blobKey: ${blobKey}`);
        }
        return resolved;
    }

    function putBlob(contentSha256, cipherBuf) {
        const sha = String(contentSha256 || '').trim().toLowerCase();
        if (!SHA256_RE.test(sha)) {
            throw new Error('putBlob requires a valid 64-char hex sha256');
        }
        const buf = Buffer.isBuffer(cipherBuf)
            ? cipherBuf
            : (cipherBuf instanceof Uint8Array ? Buffer.from(cipherBuf) : null);
        if (!buf) {
            throw new Error('putBlob requires a Buffer or Uint8Array');
        }
        const blobKey = `${sha.slice(0, 2)}/${sha}.zst.enc`;
        const targetPath = blobPathForKey(blobKey);
        const existedBefore = fs.existsSync(targetPath);
        const subDir = path.dirname(targetPath);
        fs.mkdirSync(subDir, { recursive: true, mode: 0o700 });

        const tmpPath = `${targetPath}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
        try {
            fs.writeFileSync(tmpPath, buf, { mode: 0o600 });
            fs.chmodSync(tmpPath, 0o600);
            fs.renameSync(tmpPath, targetPath);
        } catch (err) {
            try { fs.rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
            throw err;
        }
        return {
            blobKey,
            path: targetPath,
            bytes: buf.length,
            created: !existedBefore
        };
    }

    function getBlob(blobKey) {
        const targetPath = blobPathForKey(blobKey);
        if (!fs.existsSync(targetPath)) {
            throw Object.assign(new Error(`Blob not found: ${blobKey}`), {
                statusCode: 404,
                code: 'vault_blob_not_found'
            });
        }
        return fs.readFileSync(targetPath);
    }

    function hasBlob(blobKey) {
        try {
            const targetPath = blobPathForKey(blobKey);
            return fs.existsSync(targetPath) && fs.statSync(targetPath).isFile();
        } catch {
            return false;
        }
    }

    function deleteBlob(blobKey) {
        const targetPath = blobPathForKey(blobKey);
        if (!fs.existsSync(targetPath)) return false;
        fs.rmSync(targetPath, { force: true });
        return true;
    }

    return {
        blobDir: rootDir,
        putBlob,
        getBlob,
        hasBlob,
        deleteBlob,
        blobPathForKey
    };
}
