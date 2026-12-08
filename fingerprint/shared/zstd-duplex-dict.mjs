// SPDX-License-Identifier: AGPL-3.0-or-later
// Shared bidirectional Zstd self-learning dictionary trainer, xfrpc NDAD0001
// atomic persistence layer, and duplex HTTP payload codec.
// Modeled on xfrpc-ios/src/plugins/zstd/auto_dict.h & duplex_dict.h and built
// on Node's native node:zlib Zstd dictionary API.

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

export const AUTO_DICT_META_MAGIC = Buffer.from('NDAD0001', 'ascii');
export const AUTO_DICT_META_BYTES = 48; // "NDAD0001"(8) + gen(4) + len(4) + sha256(32)
export const AUTO_DICT_MIN_BYTES = 32;
export const AUTO_DICT_DEFAULT_BYTES = 32 * 1024;
export const AUTO_DICT_MAX_BYTES = 128 * 1024; // 131,072 bytes (matches xfrpc AUTO_DICT_MAX_BYTES)
export const AUTO_DICT_RING_CAP = 128 * 1024; // 128 KiB circular sample ring
export const AUTO_DICT_COLLAPSE_GUARD_MIN = 2048;
export const AUTO_DICT_COLLAPSE_FLOOR = 1024;
export const DEFAULT_MAX_OUTPUT_BYTES = 8 * 1024 * 1024; // 8 MiB zip-bomb guard
export const DEFAULT_MAX_SYNC_ARCHIVE_BYTES = 128 * 1024 * 1024; // 128 MiB binary archive frame guard

// Binary wire frame for zero-base64 Bidirectional Profile Sync (CFXS)
export const SYNC_FRAME_CONTENT_TYPE = 'application/x-camoufox-sync';
export const SYNC_FRAME_MAGIC = Buffer.from('CFXS', 'ascii');
export const SYNC_FRAME_FLAG_META_ZSTD = 0x01;
export const SYNC_FRAME_FLAG_META_ZSTD_DICT = 0x02;
export const SYNC_FRAME_FLAG_HAS_ARCHIVE = 0x04;

const AD_HT_BITS = 13;
const AD_HT_SIZE = 1 << AD_HT_BITS; // 8192
const AD_HT_MASK = AD_HT_SIZE - 1;
const AD_HT_PROBE_MAX = 8;
const AD_MAX_CANDS = 2048;
const AD_PHRASE_MIN_LEN = 12;
const AD_PHRASE_MAX_LEN = 256;
const AD_DMER_LEN = 8;
const AD_DMER_BITS = 14;
const AD_DMER_SIZE = 1 << AD_DMER_BITS; // 16384
const AD_DMER_MIN_MATCH = 16;
const AD_BLOOM_MIN_BYTES = 16384;

const ZSTD_C_COMPRESSION_LEVEL = zlib.constants?.ZSTD_c_compressionLevel ?? 100;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

let cachedZstdCliPath = undefined;
let atomicTmpSeq = 0;

function toBuffer(input) {
    if (Buffer.isBuffer(input)) return input;
    if (input instanceof Uint8Array) return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
    if (typeof input === 'string') return Buffer.from(input, 'utf8');
    return Buffer.alloc(0);
}

export function sha256HexBuffer(buf) {
    return crypto.createHash('sha256').update(buf).digest('hex');
}

function normalizeSha256(raw) {
    const s = String(raw || '').trim().toLowerCase();
    return SHA256_HEX_RE.test(s) ? s : '';
}

function findZstdCli() {
    if (cachedZstdCliPath !== undefined) return cachedZstdCliPath;
    const candidates = [
        process.env.ZSTD_BIN,
        '/usr/bin/zstd',
        '/usr/local/bin/zstd',
        '/opt/homebrew/bin/zstd',
        'zstd'
    ].filter(Boolean);
    for (const bin of candidates) {
        try {
            execFileSync(bin, ['--version'], { stdio: 'pipe', timeout: 2000 });
            cachedZstdCliPath = bin;
            return bin;
        } catch {
            // try next
        }
    }
    cachedZstdCliPath = null;
    return null;
}

function popcount32(x) {
    x = x - ((x >>> 1) & 0x55555555);
    x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
    return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

/**
 * Faithful port of auto_dict_is_incompressible() from xfrpc-ios/src/plugins/zstd/auto_dict.h.
 * Rejects already-compressed/media formats, TLS application_data records, and high-entropy payloads.
 */
export function autoDictIsIncompressible(input) {
    const buf = toBuffer(input);
    const len = buf.length;
    if (len < 16) return false;

    const b0 = buf[0];
    const b1 = buf[1];
    const b2 = buf[2];
    const b3 = buf[3];

    if (b0 === 0x28 && b1 === 0xb5 && b2 === 0x2f && b3 === 0xfd) return true; // Zstd
    if (b0 === 0x1f && b1 === 0x8b && b2 === 0x08) return true; // Gzip
    if (b0 === 0x89 && b1 === 0x50 && b2 === 0x4e && b3 === 0x47) return true; // PNG
    if (b0 === 0x50 && b1 === 0x4b && b2 === 0x03 && b3 === 0x04) return true; // ZIP
    if (b0 === 0xff && b1 === 0xd8 && b2 === 0xff) return true; // JPEG
    if (
        b0 === 0x52 && b1 === 0x49 && b2 === 0x46 && b3 === 0x46 &&
        buf[8] === 0x57 && buf[9] === 0x45 && buf[10] === 0x42 && buf[11] === 0x50
    ) {
        return true; // RIFF....WEBP
    }
    // TLS 1.2 / 1.3 application_data record
    if (len >= 32 && b0 === 0x17 && b1 === 0x03 && (b2 === 0x03 || b2 === 0x01)) {
        const rl = (buf[3] << 8) | buf[4];
        if (rl >= 16 && rl <= 16640) return true;
    }
    if (len < 128) return false;

    // Distinct upper-6-bit byte classes over 128 sampled bytes (two 32-bit bitmasks = 64 classes)
    let loMask = 0;
    let hiMask = 0;
    const off0 = len >= 136 ? 8 : 0;
    const off1 = len - 64;
    for (let i = 0; i < 64; i += 1) {
        const c0 = buf[off0 + i] >>> 2;
        if (c0 < 32) loMask |= 1 << c0;
        else hiMask |= 1 << (c0 - 32);

        const c1 = buf[off1 + i] >>> 2;
        if (c1 < 32) loMask |= 1 << c1;
        else hiMask |= 1 << (c1 - 32);
    }
    return popcount32(loMask) + popcount32(hiMask) >= 50;
}

function sampleLooksOpaque(buf) {
    if (autoDictIsIncompressible(buf)) return true;
    if (buf.length < 64 || buf.length >= 128) return false;
    let loMask = 0;
    let hiMask = 0;
    for (let i = 0; i < 64; i += 1) {
        const c = buf[i] >>> 2;
        if (c < 32) loMask |= 1 << c;
        else hiMask |= 1 << (c - 32);
    }
    return popcount32(loMask) + popcount32(hiMask) >= 36;
}

// ---------------------------------------------------------------------------
// xfrpc NDAD0001 48-byte metadata codec & atomic persistence
// ---------------------------------------------------------------------------

export function encodeXfrpcAutoDictMeta({ gen, dict = null, len = 0, sha256 = null } = {}) {
    const cleanGen = Number(gen);
    if (!Number.isInteger(cleanGen) || cleanGen <= 0 || cleanGen > 0xffffffff) {
        throw new Error(`Invalid NDAD0001 generation: ${gen}`);
    }
    const dictBuf = dict ? toBuffer(dict) : null;
    const dictLen = dictBuf ? dictBuf.length : Number(len);
    if (!Number.isInteger(dictLen) || dictLen <= 0 || dictLen > AUTO_DICT_MAX_BYTES) {
        throw new Error(`Invalid NDAD0001 dictionary length: ${dictLen}`);
    }

    let shaBytes;
    if (Buffer.isBuffer(sha256) && sha256.length === 32) {
        shaBytes = sha256;
    } else if (typeof sha256 === 'string' && SHA256_HEX_RE.test(sha256.trim())) {
        shaBytes = Buffer.from(sha256.trim().toLowerCase(), 'hex');
    } else if (dictBuf) {
        shaBytes = crypto.createHash('sha256').update(dictBuf).digest();
    } else {
        throw new Error('NDAD0001 metadata requires either dict Buffer or 32-byte/64-hex sha256');
    }

    const out = Buffer.alloc(AUTO_DICT_META_BYTES);
    AUTO_DICT_META_MAGIC.copy(out, 0);
    out.writeUInt32LE(cleanGen >>> 0, 8);
    out.writeUInt32LE(dictLen >>> 0, 12);
    shaBytes.copy(out, 16, 0, 32);
    return out;
}

export function decodeXfrpcAutoDictMeta(buf) {
    const b = toBuffer(buf);
    if (b.length !== AUTO_DICT_META_BYTES) {
        throw new Error(`Invalid NDAD0001 metadata size: expected ${AUTO_DICT_META_BYTES}, got ${b.length}`);
    }
    if (!b.subarray(0, 8).equals(AUTO_DICT_META_MAGIC)) {
        throw new Error('Invalid NDAD0001 metadata magic header');
    }
    const gen = b.readUInt32LE(8);
    const len = b.readUInt32LE(12);
    if (gen === 0 || len === 0 || len > AUTO_DICT_MAX_BYTES) {
        throw new Error(`Invalid NDAD0001 metadata fields: gen=${gen}, len=${len}`);
    }
    const sha256Bytes = Buffer.from(b.subarray(16, 48));
    return {
        magic: 'NDAD0001',
        gen,
        len,
        sha256: sha256Bytes.toString('hex'),
        sha256Bytes
    };
}

function writeFileAtomic(dir, finalName, data) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    atomicTmpSeq = (atomicTmpSeq + 1) >>> 0;
    const tmpName = `.${finalName}.${process.pid}.${atomicTmpSeq}.tmp`;
    const tmpPath = path.join(dir, tmpName);
    const finalPath = path.join(dir, finalName);
    let fd = -1;
    try {
        fd = fs.openSync(tmpPath, 'wx', 0o600);
        fs.writeFileSync(fd, data);
        try { fs.fsyncSync(fd); } catch {}
        fs.closeSync(fd);
        fd = -1;
        fs.renameSync(tmpPath, finalPath);
    } catch (err) {
        if (fd >= 0) {
            try { fs.closeSync(fd); } catch {}
        }
        try { fs.rmSync(tmpPath, { force: true }); } catch {}
        throw err;
    }
}

export function persistXfrpcAutoDict(dir, { gen, dict, sha256 = null, trainer = null }, { prefix = 'tx' } = {}) {
    if (!dir) return false;
    const dictBuf = toBuffer(dict);
    if (dictBuf.length === 0 || dictBuf.length > AUTO_DICT_MAX_BYTES) return false;
    const actualSha = sha256 ? normalizeSha256(sha256) : sha256HexBuffer(dictBuf);
    const metaBuf = encodeXfrpcAutoDictMeta({ gen, dict: dictBuf, sha256: actualSha });
    writeFileAtomic(dir, `${prefix}.dict`, dictBuf);
    writeFileAtomic(dir, `${prefix}.meta`, metaBuf);
    if (trainer) {
        try {
            writeFileAtomic(
                dir,
                `${prefix}.info.json`,
                Buffer.from(JSON.stringify({ gen, size: dictBuf.length, sha256: actualSha, trainer }) + '\n', 'utf8')
            );
        } catch {
            // optional sidecar metadata only
        }
    }
    return true;
}

export function loadXfrpcAutoDict(dir, { prefix = 'tx', maxBytes = AUTO_DICT_MAX_BYTES } = {}) {
    if (!dir) return null;
    const metaPath = path.join(dir, `${prefix}.meta`);
    const dictPath = path.join(dir, `${prefix}.dict`);
    try {
        if (!fs.existsSync(metaPath) || !fs.existsSync(dictPath)) return null;
        const metaRaw = fs.readFileSync(metaPath);
        const meta = decodeXfrpcAutoDictMeta(metaRaw);
        if (meta.len > maxBytes || meta.len > AUTO_DICT_MAX_BYTES) return null;
        const dictBuf = fs.readFileSync(dictPath);
        if (dictBuf.length !== meta.len) return null;
        const actualSha = sha256HexBuffer(dictBuf);
        if (actualSha !== meta.sha256) return null;
        let trainer = 'xfrpc-auto-dict';
        const infoPath = path.join(dir, `${prefix}.info.json`);
        try {
            if (fs.existsSync(infoPath)) {
                const info = JSON.parse(fs.readFileSync(infoPath, 'utf8'));
                if (info?.sha256 === actualSha && typeof info?.trainer === 'string' && info.trainer) {
                    trainer = info.trainer;
                }
            }
        } catch {
            // ignore optional sidecar
        }
        return {
            gen: meta.gen,
            size: dictBuf.length,
            sha256: actualSha,
            dict: dictBuf,
            trainer
        };
    } catch {
        return null;
    }
}

// ---------------------------------------------------------------------------
// Fast Pure-JS Streaming Phrase / d-mer Dictionary Trainer (xfrpc auto_dict.h)
// ---------------------------------------------------------------------------

function hashBytes32(buf, off, len) {
    // 64-bit split into two 32-bit FNV/Murmur-mixed lanes for fast JS SMI math
    let h1 = (0x811c9dc5 ^ len) >>> 0;
    let h2 = (0x9e3779b1 ^ (len << 7)) >>> 0;
    const end = off + len;
    let i = off;
    while (i + 4 <= end) {
        const w = (buf[i] | (buf[i + 1] << 8) | (buf[i + 2] << 16) | (buf[i + 3] << 24)) >>> 0;
        h1 = Math.imul(h1 ^ w, 0x01000193) >>> 0;
        h2 = Math.imul(h2 ^ ((w >>> 16) | (w << 16)), 0x85ebca6b) >>> 0;
        i += 4;
    }
    while (i < end) {
        const b = buf[i++];
        h1 = Math.imul(h1 ^ b, 0x01000193) >>> 0;
        h2 = Math.imul(h2 ^ (b * 31), 0x85ebca6b) >>> 0;
    }
    h1 ^= h1 >>> 16;
    h1 = Math.imul(h1, 0x85ebca6b) >>> 0;
    h1 ^= h1 >>> 13;
    h2 ^= h2 >>> 16;
    h2 = Math.imul(h2, 0xc2b2ae35) >>> 0;
    h2 ^= h2 >>> 16;
    return [h1 || 1, h2 || 1];
}

function hash8Pair(buf, off) {
    const lo = (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
    const hi = (buf[off + 4] | (buf[off + 5] << 8) | (buf[off + 6] << 16) | (buf[off + 7] << 24)) >>> 0;
    let h1 = Math.imul(lo ^ 0x9e3779b9, 0x85ebca6b) ^ Math.imul(hi, 0xc2b2ae35);
    h1 = (h1 ^ (h1 >>> 15)) >>> 0;
    let h2 = Math.imul(hi ^ 0x7f4a7c15, 0x27d4eb2d) ^ Math.imul(lo, 0x165667b1);
    h2 = (h2 ^ (h2 >>> 13)) >>> 0;
    return [h1 >>> 0, h2 >>> 0];
}

function equalsSlice(buf, offA, offB, len) {
    for (let i = 0; i < len; i += 1) {
        if (buf[offA + i] !== buf[offB + i]) return false;
    }
    return true;
}

function createShingleBloom(budgetBytes) {
    let bytes = AD_BLOOM_MIN_BYTES;
    while (bytes < Math.floor(budgetBytes / 2) && bytes < 262144) {
        bytes <<= 1;
    }
    return {
        bits: new Uint8Array(bytes),
        mask: (bytes * 8) - 1
    };
}

function bloomSet8(bloom, buf, off) {
    const [h1, h2] = hash8Pair(buf, off);
    const b1 = h1 & bloom.mask;
    const b2 = h2 & bloom.mask;
    bloom.bits[b1 >>> 3] |= 1 << (b1 & 7);
    bloom.bits[b2 >>> 3] |= 1 << (b2 & 7);
}

function bloomTest8(bloom, buf, off) {
    const [h1, h2] = hash8Pair(buf, off);
    const b1 = h1 & bloom.mask;
    const b2 = h2 & bloom.mask;
    return ((bloom.bits[b1 >>> 3] & (1 << (b1 & 7))) !== 0)
        && ((bloom.bits[b2 >>> 3] & (1 << (b2 & 7))) !== 0);
}

function bloomAddShingles(bloom, buf, off, len) {
    const end = off + len;
    for (let i = off; i + 8 <= end; i += 4) {
        bloomSet8(bloom, buf, i);
    }
}

function phraseMostlyCovered(bloom, buf, off, len) {
    if (len < AD_PHRASE_MIN_LEN) return true;
    let total = 0;
    let hits = 0;
    const end = off + len;
    for (let i = off; i + 8 <= end; i += 4) {
        total += 1;
        if (bloomTest8(bloom, buf, i)) hits += 1;
    }
    return total > 0 && hits * 10 >= total * 9; // >= 90% shingles already covered
}

function isLineDelim(c) {
    return c === 0x0a || c === 0x0d || c === 0x00;
}

function isFieldDelim(c) {
    return c === 0x2c || c === 0x3b || c === 0x7d || c === 0x5d || c === 0x3a; // , ; } ] :
}

function trainWithNativeZstd(sampleBuffers, targetBytes) {
    const zstdBin = findZstdCli();
    if (!zstdBin || sampleBuffers.length < 5) return null;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-zstd-train-'));
    try {
        const samplePaths = [];
        const maxSamples = Math.min(sampleBuffers.length, 200);
        for (let i = 0; i < maxSamples; i += 1) {
            const p = path.join(tmpDir, `s-${i}.bin`);
            fs.writeFileSync(p, sampleBuffers[i]);
            samplePaths.push(p);
        }
        const dictOut = path.join(tmpDir, 'trained.dict');
        execFileSync(
            zstdBin,
            ['--train', `--maxdict=${targetBytes}`, '-o', dictOut, ...samplePaths],
            { stdio: 'pipe', timeout: 10_000 }
        );
        if (!fs.existsSync(dictOut)) return null;
        const dict = fs.readFileSync(dictOut);
        if (dict.length < AUTO_DICT_MIN_BYTES || dict.length > AUTO_DICT_MAX_BYTES) return null;
        return dict;
    } catch {
        return null;
    } finally {
        try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
    }
}

function trainWithXfrpcAutoDict(sample, targetBytes) {
    const slen = sample.length;
    if (slen < AUTO_DICT_MIN_BYTES || targetBytes < AUTO_DICT_MIN_BYTES) {
        return null;
    }

    // Open-addressed phrase table (8192 slots)
    const htH1 = new Uint32Array(AD_HT_SIZE);
    const htH2 = new Uint32Array(AD_HT_SIZE);
    const htOff = new Uint32Array(AD_HT_SIZE);
    const htLen = new Uint16Array(AD_HT_SIZE);
    const htFreq = new Uint16Array(AD_HT_SIZE);

    function htInsert(off, len) {
        if (len < AD_PHRASE_MIN_LEN || len > AD_PHRASE_MAX_LEN || off + len > slen) return;
        const [h1, h2] = hashBytes32(sample, off, len);
        const idx = h1 & AD_HT_MASK;
        let victim = -1;
        for (let step = 0; step < AD_HT_PROBE_MAX; step += 1) {
            const slot = (idx + step) & AD_HT_MASK;
            const f = htFreq[slot];
            if (f === 0) {
                htH1[slot] = h1;
                htH2[slot] = h2;
                htOff[slot] = off;
                htLen[slot] = len;
                htFreq[slot] = 1;
                return;
            }
            if (htH1[slot] === h1 && htH2[slot] === h2 && htLen[slot] === len && equalsSlice(sample, htOff[slot], off, len)) {
                if (f < 0xffff) htFreq[slot] = f + 1;
                htOff[slot] = off; // most recent occurrence for recency boost
                return;
            }
            if (victim === -1 && f === 1) {
                victim = slot;
            }
        }
        if (victim !== -1) {
            htH1[victim] = h1;
            htH2[victim] = h2;
            htOff[victim] = off;
            htLen[victim] = len;
            htFreq[victim] = 1;
        }
    }

    // Pass 1: Delimiter-aligned lines & sub-fields (JSON keys, HTTP headers, logs)
    let lineStart = 0;
    let fieldStart = 0;
    for (let i = 0; i < slen; i += 1) {
        const c = sample[i];
        if (isLineDelim(c)) {
            let end = i + 1;
            if (c === 0x0d && end < slen && sample[end] === 0x0a) {
                end += 1;
                i += 1;
            }
            const llen = end - lineStart;
            if (llen >= AD_PHRASE_MIN_LEN && llen <= AD_PHRASE_MAX_LEN) {
                htInsert(lineStart, llen);
            } else if (llen > AD_PHRASE_MAX_LEN) {
                for (let off = lineStart; off + 64 <= end; off += 64) {
                    const chunk = (end - off >= 128) ? 128 : (end - off);
                    htInsert(off, chunk);
                }
            }
            if (fieldStart > lineStart) {
                const flen = end - fieldStart;
                if (flen >= AD_PHRASE_MIN_LEN && flen <= 128) {
                    htInsert(fieldStart, flen);
                }
            }
            lineStart = end;
            fieldStart = end;
        } else if (isFieldDelim(c)) {
            const end = i + 1;
            const flen = end - fieldStart;
            if (flen >= AD_PHRASE_MIN_LEN && flen <= 128) {
                htInsert(fieldStart, flen);
            }
            fieldStart = end;
        }
    }
    if (slen > lineStart) {
        const llen = slen - lineStart;
        if (llen >= AD_PHRASE_MIN_LEN && llen <= AD_PHRASE_MAX_LEN) {
            htInsert(lineStart, llen);
        }
    }

    // Pass 2: Stride-aligned 32B & 64B windows
    for (let off = 0; off + 32 <= slen; off += 32) {
        htInsert(off, 32);
        if (off + 64 <= slen) htInsert(off, 64);
    }

    // Pass 3: Unaligned 8-byte d-mer anchor table + forward phrase extension (min 12..256B)
    if (slen >= AD_DMER_MIN_MATCH * 2) {
        const anchors = new Uint32Array(AD_DMER_SIZE);
        const dmerMask = AD_DMER_SIZE - 1;
        let pos = 0;
        while (pos + AD_DMER_LEN <= slen) {
            const [h1] = hash8Pair(sample, pos);
            const h = h1 & dmerMask;
            const cand = anchors[h];
            anchors[h] = pos + 1;
            if (cand !== 0) {
                const q = cand - 1;
                if (q < pos && equalsSlice(sample, q, pos, AD_DMER_LEN)) {
                    const maxExt = Math.min(slen - pos, AD_PHRASE_MAX_LEN);
                    let mlen = AD_DMER_LEN;
                    while (mlen < maxExt && sample[pos + mlen] === sample[q + mlen]) {
                        mlen += 1;
                    }
                    if (mlen >= AD_PHRASE_MIN_LEN) {
                        htInsert(q, mlen);
                        htInsert(pos, mlen);
                        const tail = pos + mlen - AD_DMER_LEN;
                        if (tail > pos && tail + AD_DMER_LEN <= slen) {
                            const [th1] = hash8Pair(sample, tail);
                            anchors[th1 & dmerMask] = tail + 1;
                        }
                        pos += mlen;
                        continue;
                    }
                }
            }
            pos += 1;
        }
    }

    // Collect recurring candidates (freq >= 2), scored by freq * (len - 4) * recency
    const cands = [];
    for (let i = 0; i < AD_HT_SIZE; i += 1) {
        const freq = htFreq[i];
        if (freq < 2) continue;
        const len = htLen[i];
        const off = htOff[i];
        const baseScore = freq * Math.max(1, len - 4);
        const recency = 128 + Math.floor((off * 128) / (slen + 1));
        cands.push({
            score: baseScore * recency,
            off,
            len,
            freq
        });
    }

    if (cands.length === 0) return null;

    cands.sort((a, b) => (b.score - a.score) || (b.len - a.len) || (b.off - a.off));
    const topCount = Math.min(cands.length, AD_MAX_CANDS);

    // Greedily select non-redundant phrases using 8-byte shingle Bloom filter
    const selBloom = createShingleBloom(targetBytes);
    const selected = [];
    let totalLen = 0;
    for (let i = 0; i < topCount && totalLen < targetBytes; i += 1) {
        const c = cands[i];
        if (totalLen + c.len > targetBytes) continue;
        if (phraseMostlyCovered(selBloom, sample, c.off, c.len)) continue;
        selected.push(c);
        totalLen += c.len;
        bloomAddShingles(selBloom, sample, c.off, c.len);
    }

    if (totalLen < AUTO_DICT_MIN_BYTES) return null;

    // Pack in REVERSE score order: highest-value phrases sit at the END of dictBuf
    // for shortest LZ77 match offsets in Zstd raw-content dictionaries!
    const dictBuf = Buffer.allocUnsafe(totalLen);
    let wpos = 0;
    for (let k = selected.length - 1; k >= 0; k -= 1) {
        const c = selected[k];
        sample.copy(dictBuf, wpos, c.off, c.off + c.len);
        wpos += c.len;
    }
    return dictBuf;
}

function hasSufficientNovelty(prevDict, nextDict) {
    if (!prevDict || prevDict.length === 0) return true;
    if (nextDict.length >= prevDict.length + Math.floor(prevDict.length / 4)) {
        return true; // >= 25% growth
    }
    const oldBloom = createShingleBloom(prevDict.length);
    bloomAddShingles(oldBloom, prevDict, 0, prevDict.length);
    let total = 0;
    let novel = 0;
    for (let i = 0; i + 8 <= nextDict.length; i += 4) {
        total += 1;
        if (!bloomTest8(oldBloom, nextDict, i)) novel += 1;
    }
    return total > 0 && novel * 100 >= total * 15; // >= 15% novel shingles
}

/**
 * Train a Zstd dictionary from sample payloads/logs.
 * Modeled on xfrpc-ios auto_dict.h with optional native `zstd --train` fast-path.
 */
export function trainAutoDict(samples, options = {}) {
    const rawList = Array.isArray(samples) ? samples : [samples];
    const filtered = [];
    let sampleBytes = 0;
    for (const item of rawList) {
        const buf = toBuffer(item);
        if (buf.length < AD_PHRASE_MIN_LEN) continue;
        if (sampleLooksOpaque(buf)) continue;
        filtered.push(buf);
        sampleBytes += buf.length;
    }

    const dictMaxBytes = Math.max(
        AUTO_DICT_MIN_BYTES,
        Math.min(AUTO_DICT_MAX_BYTES, Number(options.dictMaxBytes) || AUTO_DICT_DEFAULT_BYTES)
    );
    const gen = Number.isInteger(options.gen) && options.gen > 0 ? options.gen : 1;
    const prevDict = options.prevDict ? toBuffer(options.prevDict) : null;
    const preferNativeTrain = Boolean(options.preferNativeTrain);

    if (sampleBytes < AUTO_DICT_MIN_BYTES) {
        return null;
    }

    let dict = null;
    let trainer = 'xfrpc-auto-dict';

    if (preferNativeTrain && filtered.length >= 5) {
        const nativeDict = trainWithNativeZstd(filtered, dictMaxBytes);
        if (nativeDict) {
            dict = nativeDict;
            trainer = 'zstd-train';
        }
    }

    if (!dict) {
        const combined = filtered.length === 1 ? filtered[0] : Buffer.concat(filtered);
        dict = trainWithXfrpcAutoDict(combined, dictMaxBytes);
        trainer = 'xfrpc-auto-dict';
    }

    // Collapse guard: healthy dict (>= 2048 B) is never replaced by a collapsed one (< max(1024, cur/2))
    if (
        prevDict &&
        prevDict.length >= AUTO_DICT_COLLAPSE_GUARD_MIN &&
        (!dict || dict.length < Math.max(AUTO_DICT_COLLAPSE_FLOOR, Math.floor(prevDict.length / 2)))
    ) {
        const prevSha = sha256HexBuffer(prevDict);
        return {
            dict: prevDict,
            sha256: prevSha,
            gen,
            size: prevDict.length,
            trainer,
            sampleBytes,
            collapseGuarded: true,
            keptPrevious: true
        };
    }

    if (!dict || dict.length < AUTO_DICT_MIN_BYTES) {
        return null;
    }

    const sha256 = sha256HexBuffer(dict);
    return {
        dict,
        sha256,
        gen,
        size: dict.length,
        trainer,
        sampleBytes
    };
}

// ---------------------------------------------------------------------------
// Bidirectional Zstd Duplex Manager (TX trainer + RX LRU cache + persistence)
// ---------------------------------------------------------------------------

export function createZstdDuplexManager({
    role = 'client',
    persistDir = null,
    seedAutoDictDir = null,
    dictMaxBytes = AUTO_DICT_DEFAULT_BYTES,
    minSampleBytes = 16 * 1024,
    refreshMs = 60_000,
    compressionLevel = 3,
    maxRxDicts = null,
    maxOutputBytes = DEFAULT_MAX_OUTPUT_BYTES,
    minCompressBytes = 64,
    preferNativeTrain = false,
    requireNovelty = true
} = {}) {
    const cleanRole = role === 'server' ? 'server' : 'client';
    const cleanPersistDir = persistDir ? path.resolve(String(persistDir)) : null;
    const rxPersistDir = cleanPersistDir ? path.join(cleanPersistDir, 'rx') : null;
    const clampedDictMax = Math.max(AUTO_DICT_MIN_BYTES, Math.min(AUTO_DICT_MAX_BYTES, Number(dictMaxBytes) || AUTO_DICT_DEFAULT_BYTES));
    const clampedMinSample = Math.max(128, Number(minSampleBytes) || (16 * 1024));
    const clampedRefreshMs = Math.max(0, Number.isFinite(Number(refreshMs)) ? Number(refreshMs) : 60_000);
    const clampedLevel = Math.max(1, Math.min(19, Number(compressionLevel) || 3));
    const defaultMaxRx = cleanRole === 'server' ? 256 : 16;
    const clampedMaxRx = Math.max(1, Math.min(512, Number(maxRxDicts) || defaultMaxRx));
    const clampedMaxOut = Math.max(1024, Number(maxOutputBytes) || DEFAULT_MAX_OUTPUT_BYTES);
    const clampedMinCompress = Math.max(0, Number.isFinite(Number(minCompressBytes)) ? Number(minCompressBytes) : 64);

    // 128 KiB circular TX sample ring
    const ring = Buffer.alloc(AUTO_DICT_RING_CAP);
    let ringHead = 0;
    let ringLen = 0;
    let epochSampleBytes = 0;
    let totalSampleBytes = 0;
    let lastTrainMs = 0;
    const recentChunks = [];
    let recentChunksBytes = 0;

    // Active TX dict + small in-memory history for in-flight rotation overlap
    let txDict = null;
    let maxTxGen = 0;
    const txHistory = new Map(); // sha256 -> entry (cap 4)

    // RX dictionary LRU cache (Map insertion order = LRU order)
    const rxCache = new Map(); // sha256 -> { dict, sha256, gen, size, trainer, addedAt }
    let activeRxSha = '';
    let activeRxGen = 0;

    // Metrics
    const metrics = {
        txRawBytes: 0,
        txCompressedBytes: 0,
        txDictHits: 0,
        txPlainHits: 0,
        txIdentityHits: 0,
        txTrainCount: 0,
        txSkippedTrains: 0,
        rxRawBytes: 0,
        rxCompressedBytes: 0,
        rxDictHits: 0,
        rxPlainHits: 0,
        rxIdentityHits: 0,
        rxDictMisses: 0
    };

    function recordTxHistory(entry) {
        if (!entry) return;
        txHistory.delete(entry.sha256);
        txHistory.set(entry.sha256, entry);
        while (txHistory.size > 4) {
            const oldestKey = txHistory.keys().next().value;
            txHistory.delete(oldestKey);
        }
    }

    function loadPersistedState() {
        if (cleanPersistDir) {
            const loadedTx = loadXfrpcAutoDict(cleanPersistDir, { prefix: 'tx', maxBytes: clampedDictMax });
            if (loadedTx) {
                txDict = {
                    ...loadedTx,
                    trainedAt: new Date().toISOString()
                };
                maxTxGen = Math.max(maxTxGen, loadedTx.gen);
                recordTxHistory(txDict);
            }
        }

        if (!txDict && seedAutoDictDir) {
            const seeded = loadXfrpcAutoDict(path.resolve(String(seedAutoDictDir)), {
                prefix: 'tx',
                maxBytes: clampedDictMax
            });
            if (seeded) {
                txDict = {
                    ...seeded,
                    trainedAt: new Date().toISOString()
                };
                maxTxGen = Math.max(maxTxGen, seeded.gen);
                recordTxHistory(txDict);
                if (cleanPersistDir) {
                    try { persistXfrpcAutoDict(cleanPersistDir, txDict, { prefix: 'tx' }); } catch {}
                }
            }
        }

        if (rxPersistDir && fs.existsSync(rxPersistDir)) {
            try {
                const metaFiles = fs.readdirSync(rxPersistDir)
                    .filter((f) => f.endsWith('.meta') && !f.startsWith('.'))
                    .map((f) => {
                        const full = path.join(rxPersistDir, f);
                        let mtimeMs = 0;
                        try { mtimeMs = fs.statSync(full).mtimeMs; } catch {}
                        return { prefix: f.slice(0, -'.meta'.length), mtimeMs };
                    })
                    .sort((a, b) => a.mtimeMs - b.mtimeMs);

                for (const item of metaFiles.slice(-clampedMaxRx)) {
                    const loaded = loadXfrpcAutoDict(rxPersistDir, { prefix: item.prefix, maxBytes: AUTO_DICT_MAX_BYTES });
                    if (loaded) {
                        rxCache.set(loaded.sha256, {
                            ...loaded,
                            addedAt: new Date(item.mtimeMs || Date.now()).toISOString()
                        });
                        activeRxSha = loaded.sha256;
                        activeRxGen = loaded.gen;
                    }
                }
            } catch {
                // ignore unreadable rx cache dir
            }
        }
    }

    loadPersistedState();

    function linearizeRing() {
        if (ringLen === 0) return Buffer.alloc(0);
        if (ringLen < AUTO_DICT_RING_CAP) {
            return Buffer.from(ring.subarray(0, ringLen));
        }
        const out = Buffer.allocUnsafe(AUTO_DICT_RING_CAP);
        const tailLen = AUTO_DICT_RING_CAP - ringHead;
        ring.copy(out, 0, ringHead, AUTO_DICT_RING_CAP);
        if (ringHead > 0) {
            ring.copy(out, tailLen, 0, ringHead);
        }
        return out;
    }

    function forceTrain({ preferNative = preferNativeTrain, bypassNovelty = false } = {}) {
        if (ringLen < AUTO_DICT_MIN_BYTES) {
            metrics.txSkippedTrains += 1;
            return txDict;
        }

        const nextGen = maxTxGen + 1;
        const sampleInput = (preferNative && recentChunks.length >= 5)
            ? recentChunks
            : linearizeRing();

        const trained = trainAutoDict(sampleInput, {
            dictMaxBytes: clampedDictMax,
            gen: nextGen,
            prevDict: txDict?.dict || null,
            preferNativeTrain: preferNative
        });

        epochSampleBytes = 0;
        lastTrainMs = Date.now();

        if (!trained || trained.keptPrevious) {
            metrics.txSkippedTrains += 1;
            return txDict;
        }

        if (txDict) {
            if (txDict.sha256 === trained.sha256) {
                metrics.txSkippedTrains += 1;
                return txDict;
            }
            if (requireNovelty && !bypassNovelty && !hasSufficientNovelty(txDict.dict, trained.dict)) {
                metrics.txSkippedTrains += 1;
                return txDict;
            }
        }

        maxTxGen = nextGen;
        const published = {
            dict: trained.dict,
            sha256: trained.sha256,
            gen: maxTxGen,
            size: trained.size,
            trainer: trained.trainer,
            sampleBytes: trained.sampleBytes,
            trainedAt: new Date().toISOString()
        };
        txDict = published;
        recordTxHistory(published);
        metrics.txTrainCount += 1;

        if (cleanPersistDir) {
            try {
                persistXfrpcAutoDict(cleanPersistDir, published, { prefix: 'tx' });
            } catch {
                // never fail telemetry compression on disk persistence error
            }
        }

        return txDict;
    }

    function feedSample(input, { allowAutoTrain = true } = {}) {
        const buf = toBuffer(input);
        if (buf.length < AD_PHRASE_MIN_LEN) return false;
        if (sampleLooksOpaque(buf)) return false;

        const take = Math.min(buf.length, 64 * 1024);
        const first = AUTO_DICT_RING_CAP - ringHead;
        if (first >= take) {
            buf.copy(ring, ringHead, 0, take);
            ringHead += take;
            if (ringHead === AUTO_DICT_RING_CAP) ringHead = 0;
        } else {
            buf.copy(ring, ringHead, 0, first);
            buf.copy(ring, 0, first, take);
            ringHead = take - first;
        }
        ringLen = Math.min(AUTO_DICT_RING_CAP, ringLen + take);
        epochSampleBytes += take;
        totalSampleBytes += take;

        if (preferNativeTrain) {
            const copy = Buffer.from(buf.subarray(0, take));
            recentChunks.push(copy);
            recentChunksBytes += copy.length;
            while (recentChunks.length > 100 || recentChunksBytes > AUTO_DICT_RING_CAP) {
                const dropped = recentChunks.shift();
                if (dropped) recentChunksBytes -= dropped.length;
            }
        }

        if (allowAutoTrain && epochSampleBytes >= clampedMinSample) {
            const now = Date.now();
            if (!txDict || (now - lastTrainMs) >= clampedRefreshMs) {
                forceTrain();
            }
        }

        return true;
    }

    function registerRxDict(dictInput, { sha256 = null, gen = 1, trainer = 'remote' } = {}) {
        const dictBuf = toBuffer(dictInput);
        if (dictBuf.length === 0 || dictBuf.length > AUTO_DICT_MAX_BYTES) {
            throw Object.assign(
                new Error(`Invalid dictionary size: ${dictBuf.length} (max ${AUTO_DICT_MAX_BYTES})`),
                { code: 'ERR_ZSTD_DICT_INVALID', status: 400 }
            );
        }
        const actualSha = sha256HexBuffer(dictBuf);
        if (sha256) {
            const expected = normalizeSha256(sha256);
            if (!expected || expected !== actualSha) {
                throw Object.assign(
                    new Error(`Dictionary SHA-256 mismatch: expected ${expected || sha256}, got ${actualSha}`),
                    { code: 'ERR_ZSTD_DICT_SHA_MISMATCH', status: 400 }
                );
            }
        }
        const cleanGen = Number.isInteger(Number(gen)) && Number(gen) > 0 ? Number(gen) : 1;
        const entry = {
            dict: Buffer.from(dictBuf),
            sha256: actualSha,
            gen: cleanGen,
            size: dictBuf.length,
            trainer: String(trainer || 'remote'),
            addedAt: new Date().toISOString()
        };

        rxCache.delete(actualSha);
        rxCache.set(actualSha, entry);
        activeRxSha = actualSha;
        activeRxGen = cleanGen;

        while (rxCache.size > clampedMaxRx) {
            const evictedSha = rxCache.keys().next().value;
            rxCache.delete(evictedSha);
            if (rxPersistDir) {
                try { fs.rmSync(path.join(rxPersistDir, `${evictedSha}.dict`), { force: true }); } catch {}
                try { fs.rmSync(path.join(rxPersistDir, `${evictedSha}.meta`), { force: true }); } catch {}
                try { fs.rmSync(path.join(rxPersistDir, `${evictedSha}.info.json`), { force: true }); } catch {}
            }
        }

        if (rxPersistDir) {
            try {
                persistXfrpcAutoDict(rxPersistDir, entry, { prefix: actualSha });
            } catch {
                // ignore persistence error
            }
        }

        return {
            sha256: entry.sha256,
            gen: entry.gen,
            size: entry.size,
            trainer: entry.trainer
        };
    }

    function getDict(sha256) {
        const cleanSha = normalizeSha256(sha256);
        if (!cleanSha) return null;
        if (txDict && txDict.sha256 === cleanSha) return txDict;
        if (txHistory.has(cleanSha)) return txHistory.get(cleanSha);
        if (rxCache.has(cleanSha)) {
            const entry = rxCache.get(cleanSha);
            // Touch LRU order
            rxCache.delete(cleanSha);
            rxCache.set(cleanSha, entry);
            return entry;
        }
        return null;
    }

    function compressPayload(input, {
        preferredDictSha256 = null,
        feedToTrainer = true,
        allowDict = true,
        level = clampedLevel,
        forceDict = false
    } = {}) {
        const rawBuf = toBuffer(input);
        const rawBytes = rawBuf.length;

        if (feedToTrainer && rawBytes >= AD_PHRASE_MIN_LEN) {
            feedSample(rawBuf);
        }

        if (rawBytes === 0 || (!forceDict && (rawBytes < clampedMinCompress || autoDictIsIncompressible(rawBuf)))) {
            metrics.txRawBytes += rawBytes;
            metrics.txCompressedBytes += rawBytes;
            metrics.txIdentityHits += 1;
            return {
                body: rawBuf,
                encoding: 'identity',
                dictSha256: null,
                dictGen: 0,
                rawBytes,
                compressedBytes: rawBytes
            };
        }

        let dictEntry = null;
        if (allowDict) {
            if (preferredDictSha256) {
                dictEntry = getDict(preferredDictSha256);
            } else if (txDict) {
                dictEntry = txDict;
            }
        }

        const useLevel = Math.max(1, Math.min(19, Number(level) || clampedLevel));
        const params = { [ZSTD_C_COMPRESSION_LEVEL]: useLevel };

        let compressed;
        let encoding;
        let dictSha256 = null;
        let dictGen = 0;

        if (dictEntry) {
            compressed = zlib.zstdCompressSync(rawBuf, {
                dictionary: dictEntry.dict,
                params
            });
            encoding = 'zstd-dict';
            dictSha256 = dictEntry.sha256;
            dictGen = dictEntry.gen;
        } else {
            compressed = zlib.zstdCompressSync(rawBuf, { params });
            encoding = 'zstd';
        }

        if (!forceDict && compressed.length >= rawBytes) {
            metrics.txRawBytes += rawBytes;
            metrics.txCompressedBytes += rawBytes;
            metrics.txIdentityHits += 1;
            return {
                body: rawBuf,
                encoding: 'identity',
                dictSha256: null,
                dictGen: 0,
                rawBytes,
                compressedBytes: rawBytes
            };
        }

        metrics.txRawBytes += rawBytes;
        metrics.txCompressedBytes += compressed.length;
        if (encoding === 'zstd-dict') metrics.txDictHits += 1;
        else metrics.txPlainHits += 1;

        return {
            body: compressed,
            encoding,
            dictSha256,
            dictGen,
            rawBytes,
            compressedBytes: compressed.length
        };
    }

    function decompressPayload(input, {
        encoding = 'identity',
        dictSha256 = null,
        maxOutputBytes: overrideMaxOutput = clampedMaxOut
    } = {}) {
        const wireBuf = toBuffer(input);
        const normEnc = String(encoding || 'identity').trim().toLowerCase() || 'identity';
        const limit = Math.max(1024, Number(overrideMaxOutput) || clampedMaxOut);

        if (normEnc === 'identity') {
            if (wireBuf.length > limit) {
                throw Object.assign(
                    new Error(`Payload exceeds max output size (${limit} bytes)`),
                    { code: 'ERR_ZSTD_OUTPUT_LIMIT', status: 413 }
                );
            }
            metrics.rxRawBytes += wireBuf.length;
            metrics.rxCompressedBytes += wireBuf.length;
            metrics.rxIdentityHits += 1;
            return {
                body: wireBuf,
                encoding: 'identity',
                dictSha256: null,
                dictGen: 0,
                rawBytes: wireBuf.length,
                compressedBytes: wireBuf.length
            };
        }

        if (normEnc === 'zstd') {
            let out;
            try {
                out = zlib.zstdDecompressSync(wireBuf, { maxOutputLength: limit });
            } catch (err) {
                if (err?.code === 'ERR_BUFFER_TOO_LARGE') {
                    throw Object.assign(
                        new Error(`Decompressed Zstd payload exceeds cap (${limit} bytes)`),
                        { code: 'ERR_ZSTD_OUTPUT_LIMIT', status: 413 }
                    );
                }
                throw Object.assign(
                    new Error(`Failed to decompress Zstd payload: ${err?.message || err}`),
                    { code: 'ERR_ZSTD_DECOMPRESS_FAILED', status: 400 }
                );
            }
            metrics.rxRawBytes += out.length;
            metrics.rxCompressedBytes += wireBuf.length;
            metrics.rxPlainHits += 1;
            return {
                body: out,
                encoding: 'zstd',
                dictSha256: null,
                dictGen: 0,
                rawBytes: out.length,
                compressedBytes: wireBuf.length
            };
        }

        if (normEnc === 'zstd-dict') {
            const cleanSha = normalizeSha256(dictSha256);
            const dictEntry = cleanSha ? getDict(cleanSha) : null;
            if (!dictEntry) {
                metrics.rxDictMisses += 1;
                throw Object.assign(
                    new Error(`Missing Zstd dictionary for sha256=${cleanSha || '(empty)'}`),
                    { code: 'ERR_ZSTD_DICT_MISSING', dictSha256: cleanSha, status: 428 }
                );
            }
            let out;
            try {
                out = zlib.zstdDecompressSync(wireBuf, {
                    dictionary: dictEntry.dict,
                    maxOutputLength: limit
                });
            } catch (err) {
                if (err?.code === 'ERR_BUFFER_TOO_LARGE') {
                    throw Object.assign(
                        new Error(`Decompressed Zstd-dict payload exceeds cap (${limit} bytes)`),
                        { code: 'ERR_ZSTD_OUTPUT_LIMIT', status: 413 }
                    );
                }
                throw Object.assign(
                    new Error(`Failed to decompress Zstd-dict payload: ${err?.message || err}`),
                    { code: 'ERR_ZSTD_DECOMPRESS_FAILED', status: 400 }
                );
            }
            metrics.rxRawBytes += out.length;
            metrics.rxCompressedBytes += wireBuf.length;
            metrics.rxDictHits += 1;
            activeRxSha = dictEntry.sha256;
            activeRxGen = dictEntry.gen;
            return {
                body: out,
                encoding: 'zstd-dict',
                dictSha256: dictEntry.sha256,
                dictGen: dictEntry.gen,
                rawBytes: out.length,
                compressedBytes: wireBuf.length
            };
        }

        throw Object.assign(
            new Error(`Unsupported Content-Encoding: ${normEnc}`),
            { code: 'ERR_UNSUPPORTED_ENCODING', status: 415 }
        );
    }

    function getStats() {
        const txRatio = metrics.txRawBytes > 0
            ? Number((metrics.txCompressedBytes / metrics.txRawBytes).toFixed(4))
            : 1;
        const rxRatio = metrics.rxRawBytes > 0
            ? Number((metrics.rxCompressedBytes / metrics.rxRawBytes).toFixed(4))
            : 1;
        const totalRawBytes = metrics.txRawBytes + metrics.rxRawBytes;
        const totalCompressedBytes = metrics.txCompressedBytes + metrics.rxCompressedBytes;
        const totalRatio = totalRawBytes > 0
            ? Number((totalCompressedBytes / totalRawBytes).toFixed(4))
            : 1;

        return {
            role: cleanRole,
            txRawBytes: metrics.txRawBytes,
            txCompressedBytes: metrics.txCompressedBytes,
            txSavedBytes: Math.max(0, metrics.txRawBytes - metrics.txCompressedBytes),
            txRatio,
            txDictGen: txDict ? txDict.gen : 0,
            txDictSha256: txDict ? txDict.sha256 : null,
            txDictBytes: txDict ? txDict.size : 0,
            txDictHits: metrics.txDictHits,
            txPlainHits: metrics.txPlainHits,
            txIdentityHits: metrics.txIdentityHits,
            txTrainer: txDict ? txDict.trainer : null,
            txTrainCount: metrics.txTrainCount,
            txSkippedTrains: metrics.txSkippedTrains,
            txSampleBytes: totalSampleBytes,
            txRingBytes: ringLen,
            rxRawBytes: metrics.rxRawBytes,
            rxCompressedBytes: metrics.rxCompressedBytes,
            rxSavedBytes: Math.max(0, metrics.rxRawBytes - metrics.rxCompressedBytes),
            rxRatio,
            rxDictCount: rxCache.size,
            rxDictHits: metrics.rxDictHits,
            rxPlainHits: metrics.rxPlainHits,
            rxIdentityHits: metrics.rxIdentityHits,
            rxDictMisses: metrics.rxDictMisses,
            rxActiveDictSha256: activeRxSha || null,
            rxActiveDictGen: activeRxGen,
            totalRawBytes,
            totalCompressedBytes,
            totalSavedBytes: Math.max(0, totalRawBytes - totalCompressedBytes),
            totalRatio
        };
    }

    function getActiveRxDict() {
        if (activeRxSha && rxCache.has(activeRxSha)) {
            return rxCache.get(activeRxSha);
        }
        let last = null;
        for (const v of rxCache.values()) last = v;
        return last;
    }

    return {
        feedSample,
        forceTrain,
        registerRxDict,
        getDict,
        getTxDict: () => txDict,
        getActiveRxDict,
        listRxDicts: () => [...rxCache.values()].map((d) => ({
            sha256: d.sha256,
            gen: d.gen,
            size: d.size,
            trainer: d.trainer,
            addedAt: d.addedAt
        })),
        compressPayload,
        decompressPayload,
        getStats
    };
}

// ---------------------------------------------------------------------------
// Zero-Base64 CFXS Binary Sync Frame Codec (xfrpc zstd-dict metadata + raw .tar.zst)
// ---------------------------------------------------------------------------
// Layout:
//   [0..3]    magic "CFXS" (4B ASCII)
//   [4]       flags (1B: bit0=meta zstd, bit1=meta zstd-dict, bit2=archive present)
//   [5..36]   optional 32B raw dictSha256 (present iff bit1 is set)
//   [+0..+3]  metaLen (uint32le)
//   [+4..]    metaPayload (JSON metadata compressed via xfrpc zstd-duplex-dict / zstd / identity)
//   [+0..+3]  archiveLen (uint32le)
//   [+4..]    archivePayload (raw .tar.zst or .tar.gz binary bytes — zero base64 bloat)

export function encodeSyncBinaryFrame({
    meta,
    archiveBuffer = null,
    duplex = null,
    preferredDictSha256 = null,
    allowDict = true,
    feedToTrainer = true,
    level = 3,
    forceDict = false
} = {}) {
    if (meta === undefined || meta === null || typeof meta !== 'object') {
        throw Object.assign(
            new Error('encodeSyncBinaryFrame requires a JSON-serializable meta object'),
            { code: 'ERR_SYNC_FRAME_INVALID_META', status: 400 }
        );
    }

    const rawMetaBuf = Buffer.from(JSON.stringify(meta), 'utf8');
    const archBuf = archiveBuffer ? toBuffer(archiveBuffer) : null;
    const hasArchive = Boolean(archBuf && archBuf.length > 0);

    let metaPayload = rawMetaBuf;
    let metaEncoding = 'identity';
    let metaDictSha256 = null;
    let metaDictGen = 0;

    if (duplex && typeof duplex.compressPayload === 'function') {
        const comp = duplex.compressPayload(rawMetaBuf, {
            preferredDictSha256,
            allowDict,
            feedToTrainer,
            level,
            forceDict
        });
        metaPayload = comp.body;
        metaEncoding = comp.encoding;
        metaDictSha256 = comp.dictSha256 || null;
        metaDictGen = comp.dictGen || 0;
    } else if (rawMetaBuf.length >= 64) {
        const useLevel = Math.max(1, Math.min(19, Number(level) || 3));
        const compressed = zlib.zstdCompressSync(rawMetaBuf, {
            params: { [ZSTD_C_COMPRESSION_LEVEL]: useLevel }
        });
        if (compressed.length < rawMetaBuf.length) {
            metaPayload = compressed;
            metaEncoding = 'zstd';
        }
    }

    let flags = 0;
    let dictShaBuf = null;
    if (metaEncoding === 'zstd-dict' && metaDictSha256 && SHA256_HEX_RE.test(metaDictSha256)) {
        flags |= SYNC_FRAME_FLAG_META_ZSTD | SYNC_FRAME_FLAG_META_ZSTD_DICT;
        dictShaBuf = Buffer.from(metaDictSha256, 'hex');
    } else if (metaEncoding === 'zstd') {
        flags |= SYNC_FRAME_FLAG_META_ZSTD;
    }
    if (hasArchive) {
        flags |= SYNC_FRAME_FLAG_HAS_ARCHIVE;
    }

    const archiveLen = hasArchive ? archBuf.length : 0;
    const totalLen = 4 + 1 + (dictShaBuf ? 32 : 0) + 4 + metaPayload.length + 4 + archiveLen;
    const frame = Buffer.allocUnsafe(totalLen);

    let offset = 0;
    SYNC_FRAME_MAGIC.copy(frame, offset);
    offset += 4;
    frame[offset] = flags;
    offset += 1;
    if (dictShaBuf) {
        dictShaBuf.copy(frame, offset, 0, 32);
        offset += 32;
    }
    frame.writeUInt32LE(metaPayload.length >>> 0, offset);
    offset += 4;
    metaPayload.copy(frame, offset);
    offset += metaPayload.length;
    frame.writeUInt32LE(archiveLen >>> 0, offset);
    offset += 4;
    if (hasArchive) {
        archBuf.copy(frame, offset);
    }

    return {
        frame,
        wireBytes: frame.length,
        metaEncoding,
        metaDictSha256,
        metaDictGen,
        metaRawBytes: rawMetaBuf.length,
        metaCompressedBytes: metaPayload.length,
        archiveBytes: archiveLen
    };
}

export function decodeSyncBinaryFrame(
    frameBuf,
    {
        duplex = null,
        maxMetaBytes = DEFAULT_MAX_OUTPUT_BYTES,
        maxArchiveBytes = DEFAULT_MAX_SYNC_ARCHIVE_BYTES
    } = {}
) {
    const buf = toBuffer(frameBuf);
    const metaLimit = Math.max(1024, Number(maxMetaBytes) || DEFAULT_MAX_OUTPUT_BYTES);
    const archiveLimit = Math.max(0, Number.isFinite(Number(maxArchiveBytes)) ? Number(maxArchiveBytes) : DEFAULT_MAX_SYNC_ARCHIVE_BYTES);

    if (buf.length < 13) {
        throw Object.assign(
            new Error(`CFXS sync frame too short (${buf.length} bytes)`),
            { code: 'ERR_SYNC_FRAME_CORRUPT', status: 400 }
        );
    }
    if (!buf.subarray(0, 4).equals(SYNC_FRAME_MAGIC)) {
        throw Object.assign(
            new Error('Invalid CFXS sync frame magic header'),
            { code: 'ERR_SYNC_FRAME_MAGIC', status: 400 }
        );
    }

    const flags = buf[4];
    if ((flags & ~0x07) !== 0) {
        throw Object.assign(
            new Error(`Unsupported CFXS sync frame flags: 0x${flags.toString(16)}`),
            { code: 'ERR_SYNC_FRAME_FLAGS', status: 400 }
        );
    }

    const isMetaZstdDict = Boolean(flags & SYNC_FRAME_FLAG_META_ZSTD_DICT);
    const isMetaZstd = Boolean(flags & SYNC_FRAME_FLAG_META_ZSTD);
    const hasArchiveFlag = Boolean(flags & SYNC_FRAME_FLAG_HAS_ARCHIVE);

    if (isMetaZstdDict && !isMetaZstd) {
        throw Object.assign(
            new Error('Invalid CFXS sync frame flags: dictionary bit requires Zstd metadata bit'),
            { code: 'ERR_SYNC_FRAME_FLAGS', status: 400 }
        );
    }

    let offset = 5;
    let dictSha256 = null;
    if (isMetaZstdDict) {
        if (offset + 32 + 8 > buf.length) {
            throw Object.assign(
                new Error('Truncated CFXS sync frame dictionary header'),
                { code: 'ERR_SYNC_FRAME_CORRUPT', status: 400 }
            );
        }
        dictSha256 = buf.subarray(offset, offset + 32).toString('hex');
        offset += 32;
    }

    const metaLen = buf.readUInt32LE(offset);
    offset += 4;
    if (metaLen > metaLimit) {
        throw Object.assign(
            new Error(`CFXS metadata payload exceeds limit (${metaLimit} bytes)`),
            { code: 'ERR_ZSTD_OUTPUT_LIMIT', status: 413 }
        );
    }
    if (offset + metaLen + 4 > buf.length) {
        throw Object.assign(
            new Error('Truncated CFXS sync frame metadata section'),
            { code: 'ERR_SYNC_FRAME_CORRUPT', status: 400 }
        );
    }
    const metaPayload = buf.subarray(offset, offset + metaLen);
    offset += metaLen;

    const archiveLen = buf.readUInt32LE(offset);
    offset += 4;
    if (archiveLen > archiveLimit) {
        throw Object.assign(
            new Error(`CFXS archive payload exceeds limit (${archiveLimit} bytes)`),
            { code: 'ERR_SYNC_ARCHIVE_TOO_LARGE', status: 413 }
        );
    }
    if ((!hasArchiveFlag && archiveLen !== 0) || (hasArchiveFlag && archiveLen === 0)) {
        throw Object.assign(
            new Error('CFXS frame archive flag mismatch'),
            { code: 'ERR_SYNC_FRAME_CORRUPT', status: 400 }
        );
    }
    if (offset + archiveLen !== buf.length) {
        throw Object.assign(
            new Error(`CFXS sync frame length mismatch (expected ${offset + archiveLen}, got ${buf.length})`),
            { code: 'ERR_SYNC_FRAME_CORRUPT', status: 400 }
        );
    }

    const archiveBuffer = archiveLen > 0 ? Buffer.from(buf.subarray(offset, offset + archiveLen)) : null;
    const metaEncoding = isMetaZstdDict ? 'zstd-dict' : (isMetaZstd ? 'zstd' : 'identity');

    let metaRawBuf;
    let metaDictGen = 0;
    if (duplex && typeof duplex.decompressPayload === 'function') {
        const dec = duplex.decompressPayload(metaPayload, {
            encoding: metaEncoding,
            dictSha256,
            maxOutputBytes: metaLimit
        });
        metaRawBuf = dec.body;
        metaDictGen = dec.dictGen || 0;
    } else if (metaEncoding === 'zstd-dict') {
        throw Object.assign(
            new Error(`Missing Zstd dictionary for sha256=${dictSha256 || '(empty)'}`),
            { code: 'ERR_ZSTD_DICT_MISSING', dictSha256, status: 428 }
        );
    } else if (metaEncoding === 'zstd') {
        try {
            metaRawBuf = zlib.zstdDecompressSync(metaPayload, { maxOutputLength: metaLimit });
        } catch (err) {
            if (err?.code === 'ERR_BUFFER_TOO_LARGE') {
                throw Object.assign(
                    new Error(`Decompressed CFXS metadata exceeds cap (${metaLimit} bytes)`),
                    { code: 'ERR_ZSTD_OUTPUT_LIMIT', status: 413 }
                );
            }
            throw Object.assign(
                new Error(`Failed to decompress CFXS metadata: ${err?.message || err}`),
                { code: 'ERR_ZSTD_DECOMPRESS_FAILED', status: 400 }
            );
        }
    } else {
        metaRawBuf = Buffer.from(metaPayload);
    }

    let meta;
    try {
        meta = JSON.parse(metaRawBuf.toString('utf8'));
    } catch {
        throw Object.assign(
            new Error('Invalid JSON in CFXS sync frame metadata'),
            { code: 'ERR_SYNC_FRAME_META_JSON', status: 400 }
        );
    }

    return {
        meta,
        metaRawBuf,
        metaEncoding,
        metaDictSha256: dictSha256,
        metaDictGen,
        metaRawBytes: metaRawBuf.length,
        metaCompressedBytes: metaPayload.length,
        archiveBuffer,
        archiveBytes: archiveLen,
        wireBytes: buf.length
    };
}
