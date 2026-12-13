#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Generate / rotate 0600 KEK ring file for Account Vault Server Store,
// with optional 2-of-3 GF(256) Shamir split shares or passphrase-encrypted cold backup.
// Security rule: NEVER prints raw KEK or pepper to stdout unless
// BOTH --show-once-for-cold-backup AND process.stdout.isTTY are true.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { pathToFileURL } from 'node:url';

// GF(256) arithmetic with AES irreducible polynomial 0x11b
function gfMul(a, b) {
    let x = a & 0xff;
    let y = b & 0xff;
    let res = 0;
    for (let i = 0; i < 8; i += 1) {
        if (y & 1) res ^= x;
        const hi = x & 0x80;
        x = (x << 1) & 0xff;
        if (hi) x ^= 0x1b;
        y >>= 1;
    }
    return res;
}

const GF_INV = (() => {
    const inv = new Uint8Array(256);
    for (let a = 1; a < 256; a += 1) {
        for (let b = 1; b < 256; b += 1) {
            if (gfMul(a, b) === 1) {
                inv[a] = b;
                break;
            }
        }
    }
    return inv;
})();

export function splitSecret2of3(secretBuf) {
    const buf = Buffer.isBuffer(secretBuf) ? secretBuf : Buffer.from(secretBuf, 'utf8');
    const coeff = crypto.randomBytes(buf.length);
    const shares = [1, 2, 3].map((x) => {
        const out = Buffer.alloc(buf.length);
        for (let i = 0; i < buf.length; i += 1) {
            out[i] = buf[i] ^ gfMul(coeff[i], x);
        }
        return { x, dataHex: out.toString('hex') };
    });
    return shares;
}

export function combineShares2of3(shares) {
    if (!Array.isArray(shares) || shares.length < 2) {
        throw new Error('At least 2 shares are required');
    }
    const [s1, s2] = shares;
    const x1 = Number(s1?.x);
    const x2 = Number(s2?.x);
    if (!Number.isInteger(x1) || !Number.isInteger(x2) || x1 < 1 || x1 > 255 || x2 < 1 || x2 > 255 || x1 === x2) {
        throw new Error('Distinct valid integer share indices (1..255) required');
    }
    const h1 = String(s1?.dataHex || '');
    const h2 = String(s2?.dataHex || '');
    if (!/^[0-9a-f]+$/i.test(h1) || !/^[0-9a-f]+$/i.test(h2) || h1.length % 2 !== 0 || h2.length % 2 !== 0) {
        throw new Error('Invalid hex payload in share');
    }
    const b1 = Buffer.from(h1, 'hex');
    const b2 = Buffer.from(h2, 'hex');
    if (b1.length !== b2.length || b1.length === 0) throw new Error('Share lengths do not match');
    const denomInv = GF_INV[x1 ^ x2];
    const l1 = gfMul(x2, denomInv);
    const l2 = gfMul(x1, denomInv);
    const out = Buffer.alloc(b1.length);
    for (let i = 0; i < b1.length; i += 1) {
        out[i] = gfMul(b1[i], l1) ^ gfMul(b2[i], l2);
    }
    return out;
}

export function createKekRingPayload({ existingRing = null, rotate = false } = {}) {
    if (existingRing && !rotate) {
        throw Object.assign(new Error('KEK ring file already exists (pass --rotate to add a new version)'), {
            code: 'KEK_ALREADY_EXISTS',
        });
    }
    if (existingRing && rotate) {
        const keys = { ...(existingRing.keys || {}) };
        const existingVersions = Object.keys(keys)
            .map((k) => Number(k))
            .filter((n) => Number.isInteger(n) && n > 0);
        const maxVersion = Math.max(Number(existingRing.activeVersion || 1), ...existingVersions, 0);
        const nextVersion = maxVersion + 1;
        keys[String(nextVersion)] = crypto.randomBytes(32).toString('hex');
        return {
            activeVersion: nextVersion,
            keys,
            pepper: existingRing.pepper || crypto.randomBytes(32).toString('hex'),
            createdAt: existingRing.createdAt || new Date().toISOString(),
            rotatedAt: new Date().toISOString(),
        };
    }
    return {
        activeVersion: 1,
        keys: {
            '1': crypto.randomBytes(32).toString('hex'),
        },
        pepper: crypto.randomBytes(32).toString('hex'),
        createdAt: new Date().toISOString(),
    };
}

function writePrivateAtomic(filePath, content, mode = 0o600) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmp, content, { mode: 0o600 });
    try { fs.chmodSync(tmp, 0o600); } catch { /* ignore */ }
    fs.renameSync(tmp, filePath);
    try { fs.chmodSync(filePath, mode); } catch { /* ignore */ }
}

export function encryptColdBackup(ring, passphrase) {
    if (!passphrase || passphrase.length < 12) {
        throw new Error('Cold backup passphrase must be at least 12 characters');
    }
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const scryptParams = { N: 16384, r: 8, p: 1 };
    const key = crypto.scryptSync(passphrase, salt, 32, scryptParams);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const plaintext = Buffer.from(JSON.stringify(ring), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    key.fill(0);
    return {
        format: 'camoufox-vault-kek-backup-v1',
        kdf: 'scrypt',
        scryptParams,
        saltHex: salt.toString('hex'),
        ivHex: iv.toString('hex'),
        authTagHex: authTag.toString('hex'),
        ciphertextB64: ciphertext.toString('base64'),
        activeVersion: ring.activeVersion,
        createdAt: new Date().toISOString(),
    };
}

export function decryptColdBackup(envelope, passphrase) {
    const salt = Buffer.from(envelope.saltHex, 'hex');
    const iv = Buffer.from(envelope.ivHex, 'hex');
    const authTag = Buffer.from(envelope.authTagHex, 'hex');
    const ciphertext = Buffer.from(envelope.ciphertextB64, 'base64');
    const scryptParams = envelope?.scryptParams && typeof envelope.scryptParams === 'object'
        ? {
            N: Number(envelope.scryptParams.N) || 16384,
            r: Number(envelope.scryptParams.r) || 8,
            p: Number(envelope.scryptParams.p) || 1,
        }
        : { N: 16384, r: 8, p: 1 };
    const key = crypto.scryptSync(passphrase, salt, 32, scryptParams);
    try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAuthTag(authTag);
        const pt = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        return JSON.parse(pt.toString('utf8'));
    } finally {
        key.fill(0);
    }
}

function parseCliArgs(argv = process.argv.slice(2)) {
    const opts = {
        out: '/etc/camoufox-vault/master.key',
        rotate: false,
        readonly: false,
        splitSharesDir: '',
        coldBackupOut: '',
        passphraseFile: '',
        showOnceForColdBackup: false,
        help: false,
    };
    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') opts.help = true;
        else if (arg === '--out' && argv[i + 1]) opts.out = argv[++i];
        else if (arg === '--rotate') opts.rotate = true;
        else if (arg === '--readonly') opts.readonly = true;
        else if (arg === '--split-shares-dir' && argv[i + 1]) opts.splitSharesDir = argv[++i];
        else if (arg === '--cold-backup-out' && argv[i + 1]) opts.coldBackupOut = argv[++i];
        else if (arg === '--passphrase-file' && argv[i + 1]) opts.passphraseFile = argv[++i];
        else if (arg === '--show-once-for-cold-backup') opts.showOnceForColdBackup = true;
    }
    return opts;
}

async function resolvePassphrase(opts) {
    if (opts.passphraseFile) {
        const absPass = path.resolve(opts.passphraseFile);
        const st = fs.statSync(absPass);
        if ((st.mode & 0o077) !== 0) {
            throw new Error(`Passphrase file permissions too wide (${(st.mode & 0o777).toString(8)}); chmod 600 ${absPass} first`);
        }
        return fs.readFileSync(absPass, 'utf8').trim();
    }
    if (!process.stdin.isTTY) {
        throw new Error('--cold-backup-out requires --passphrase-file <0600-file> in non-interactive mode');
    }
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    try {
        const p1 = (await rl.question('Enter cold-backup passphrase (>=12 chars): ')).trim();
        const p2 = (await rl.question('Confirm passphrase: ')).trim();
        if (p1 !== p2) throw new Error('Passphrases do not match');
        return p1;
    } finally {
        rl.close();
    }
}

async function main() {
    const opts = parseCliArgs();
    if (opts.help) {
        console.log(`Usage: node ops/scripts/vault-ops/init-master-key.mjs --out <path> [options]
Options:
  --out <path>                      Target KEK ring file (default: /etc/camoufox-vault/master.key, mode 0600)
  --rotate                          Add next kek_version to existing KEK ring while keeping old versions
  --readonly                        Chmod target file to 0400 after writing
  --split-shares-dir <dir>          Write 2-of-3 Shamir shares (0600) to <dir> for offline custody
  --cold-backup-out <file>          Write scrypt+AES-256-GCM encrypted cold backup JSON
  --passphrase-file <file>          Passphrase file for --cold-backup-out
  --show-once-for-cold-backup       Print raw KEK JSON ONCE (TTY ONLY; refuses piped/log output)`);
        return;
    }

    if (opts.showOnceForColdBackup && !process.stdout.isTTY) {
        throw new Error('Refusing --show-once-for-cold-backup when stdout is NOT a TTY (prevents leaking KEK to logs/pipes)');
    }

    const absOut = path.resolve(opts.out);
    const existing = fs.existsSync(absOut) ? JSON.parse(fs.readFileSync(absOut, 'utf8')) : null;
    const ring = createKekRingPayload({ existingRing: existing, rotate: opts.rotate });
    const mode = opts.readonly ? 0o400 : 0o600;
    writePrivateAtomic(absOut, JSON.stringify(ring, null, 2) + '\n', mode);

    console.log(`OK: KEK ring written to ${absOut} (activeVersion=${ring.activeVersion}, versions=${Object.keys(ring.keys).join(',')}, mode=${mode.toString(8)})`);

    if (opts.splitSharesDir) {
        const sharesDir = path.resolve(opts.splitSharesDir);
        const shares = splitSecret2of3(Buffer.from(JSON.stringify(ring), 'utf8'));
        for (const share of shares) {
            const sp = path.join(sharesDir, `kek-v${ring.activeVersion}-share-${share.x}-of-3.json`);
            writePrivateAtomic(sp, JSON.stringify({
                format: 'camoufox-vault-shamir-2of3-v1',
                activeVersion: ring.activeVersion,
                x: share.x,
                threshold: 2,
                total: 3,
                dataHex: share.dataHex,
                createdAt: new Date().toISOString(),
            }, null, 2) + '\n', 0o600);
        }
        console.log(`OK: Wrote 3 Shamir 2-of-3 shares to ${sharesDir} (distribute across separate offline media; NEVER store with DB/Blob backups)`);
    }

    if (opts.coldBackupOut) {
        const pass = await resolvePassphrase(opts);
        const enc = encryptColdBackup(ring, pass);
        const absBak = path.resolve(opts.coldBackupOut);
        writePrivateAtomic(absBak, JSON.stringify(enc, null, 2) + '\n', 0o600);
        console.log(`OK: Encrypted cold backup written to ${absBak}`);
    }

    if (opts.showOnceForColdBackup) {
        console.warn('\n⚠ WARNING: Displaying raw KEK ring ONCE for offline cold backup. Clear terminal scrollback immediately after copying!\n');
        console.log(JSON.stringify(ring, null, 2));
    }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    main().catch((err) => {
        console.error(err?.message || String(err));
        process.exit(1);
    });
}
