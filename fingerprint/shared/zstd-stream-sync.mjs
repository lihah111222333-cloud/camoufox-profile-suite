// SPDX-License-Identifier: AGPL-3.0-or-later
// Dynamic Streaming Zstd Compression & 16 MiB Dictionary + Long-Distance Matching (LDM) Codec
// Modeled on super-ai-tools (resident_codec.c / zstd_codec.rs / catalog.go) and xfrpc edge
// (large_dictionary.h: ZSTD_lazy + h21/c21 + s4 + m6 + t16 + windowLog=25 + LDM).
//
// Eliminates whole-package buffering ("整包压缩"):
//   - Upload:   tar -cf - | ZstdCompress(16M dict + LDM) -> CFX2 header + chunked HTTP stream
//   - Download: HTTP stream -> CFX2 header parser -> ZstdDecompress(16M dict) | SafeTarAudit | tar -xf -

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { PassThrough, Readable, Transform } from 'node:stream';
import zlib from 'node:zlib';

export const SYNC_STREAM_CONTENT_TYPE = 'application/x-camoufox-sync-stream';
export const SYNC_STREAM_MAGIC = Buffer.from('CFX2', 'ascii');

export const SYNC_STREAM_FLAG_META_ZSTD = 0x01;
export const SYNC_STREAM_FLAG_HAS_PAYLOAD = 0x02;
export const SYNC_STREAM_FLAG_PAYLOAD_DICT = 0x04;
export const SYNC_STREAM_FLAG_PAYLOAD_LDM = 0x08;

export const SYNC_LARGE_DICT_TARGET_BYTES = 16 * 1024 * 1024; // 16 MiB super-large dictionary
export const SYNC_MAX_DICT_BYTES = 16 * 1024 * 1024;          // 16 MiB hard cap
export const SYNC_LDM_WINDOW_LOG = 25;                        // 32 MiB sliding window (> 16 MiB dict + 16 MiB live history)
export const SYNC_DECOMPRESS_WINDOW_LOG_MAX = 25;             // 32 MiB max decoder window guard
export const SYNC_DEFAULT_STREAM_LEVEL = 5;
export const SYNC_DEFAULT_MAX_META_BYTES = 8 * 1024 * 1024;

// Zstd formatted dictionary magic: 0xEC30A437 (little-endian: 37 A4 30 EC)
export const ZSTD_DICT_MAGIC_LE = 0xec30a437;

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

const ZC = zlib.constants || {};
const ZSTD_c_compressionLevel = ZC.ZSTD_c_compressionLevel ?? 100;
const ZSTD_c_windowLog = ZC.ZSTD_c_windowLog ?? 101;
const ZSTD_c_hashLog = ZC.ZSTD_c_hashLog ?? 102;
const ZSTD_c_chainLog = ZC.ZSTD_c_chainLog ?? 103;
const ZSTD_c_searchLog = ZC.ZSTD_c_searchLog ?? 104;
const ZSTD_c_minMatch = ZC.ZSTD_c_minMatch ?? 105;
const ZSTD_c_targetLength = ZC.ZSTD_c_targetLength ?? 106;
const ZSTD_c_strategy = ZC.ZSTD_c_strategy ?? 107;
const ZSTD_c_enableLongDistanceMatching = ZC.ZSTD_c_enableLongDistanceMatching ?? 160;
const ZSTD_c_ldmHashLog = ZC.ZSTD_c_ldmHashLog ?? 161;
const ZSTD_c_checksumFlag = ZC.ZSTD_c_checksumFlag ?? 201;
const ZSTD_d_windowLogMax = ZC.ZSTD_d_windowLogMax ?? 100;
const ZSTD_lazy = ZC.ZSTD_lazy ?? 4;

let atomicSeq = 0;

export function normalizeDictSha256(raw) {
    const clean = String(raw || '').trim().toLowerCase();
    return SHA256_HEX_RE.test(clean) ? clean : '';
}

export function readZstdDictHeaderInfo(dictBuf) {
    if (!Buffer.isBuffer(dictBuf) || dictBuf.length < 8) {
        return { valid: false, formatted: false, dictId: 0, size: dictBuf?.length || 0 };
    }
    const magic = dictBuf.readUInt32LE(0);
    if (magic === ZSTD_DICT_MAGIC_LE) {
        const dictId = dictBuf.readUInt32LE(4);
        return {
            valid: dictId > 0 && dictBuf.length <= SYNC_MAX_DICT_BYTES,
            formatted: true,
            dictId,
            size: dictBuf.length
        };
    }
    return {
        valid: dictBuf.length >= 32 && dictBuf.length <= SYNC_MAX_DICT_BYTES,
        formatted: false,
        dictId: 0,
        size: dictBuf.length
    };
}

/**
 * Build Zstd streaming compression parameters matching super-ai-tools / xfrpc edge
 * `resident_large_dict_cparams` (ZSTD_lazy + h21/c21 + s4 + m6 + t16 + windowLog=25 + LDM).
 */
export function buildSyncZstdCompressParams({
    dictSize = 0,
    level = SYNC_DEFAULT_STREAM_LEVEL,
    windowLog = SYNC_LDM_WINDOW_LOG,
    ldm = true
} = {}) {
    const clampedLevel = Math.max(1, Math.min(19, Number(level) || SYNC_DEFAULT_STREAM_LEVEL));
    let effectiveWindowLog = Math.max(18, Math.min(25, Number(windowLog) || SYNC_LDM_WINDOW_LOG));
    if (dictSize > 0) {
        while (effectiveWindowLog < 25 && (1 << effectiveWindowLog) <= dictSize) {
            effectiveWindowLog += 1;
        }
    }

    const params = {
        [ZSTD_c_compressionLevel]: clampedLevel,
        [ZSTD_c_windowLog]: effectiveWindowLog,
        [ZSTD_c_enableLongDistanceMatching]: ldm ? 1 : 0,
        [ZSTD_c_checksumFlag]: 1
    };
    if (ldm && effectiveWindowLog >= 23) {
        params[ZSTD_c_ldmHashLog] = 20;
    }
    if (dictSize >= (1 << 20)) {
        params[ZSTD_c_hashLog] = 21;
        params[ZSTD_c_chainLog] = 21;
        params[ZSTD_c_searchLog] = 4;
        params[ZSTD_c_minMatch] = 6;
        params[ZSTD_c_targetLength] = 16;
        params[ZSTD_c_strategy] = ZSTD_lazy;
    }
    return params;
}

export function createSyncZstdCompressStream({
    dict = null,
    level = SYNC_DEFAULT_STREAM_LEVEL,
    windowLog = SYNC_LDM_WINDOW_LOG,
    ldm = true
} = {}) {
    const dictBuf = Buffer.isBuffer(dict) && dict.length > 0 ? dict : null;
    if (dictBuf && dictBuf.length > SYNC_MAX_DICT_BYTES) {
        throw Object.assign(
            new Error(`Zstd dictionary exceeds 16 MiB cap (${dictBuf.length} bytes)`),
            { code: 'ERR_SYNC_DICT_TOO_LARGE', status: 400 }
        );
    }
    const params = buildSyncZstdCompressParams({
        dictSize: dictBuf ? dictBuf.length : 0,
        level,
        windowLog,
        ldm
    });
    return zlib.createZstdCompress({
        ...(dictBuf ? { dictionary: dictBuf } : {}),
        params
    });
}

export function createSyncZstdDecompressStream({
    dict = null,
    windowLogMax = SYNC_DECOMPRESS_WINDOW_LOG_MAX,
    maxOutputBytes = 0
} = {}) {
    const dictBuf = Buffer.isBuffer(dict) && dict.length > 0 ? dict : null;
    if (dictBuf && dictBuf.length > SYNC_MAX_DICT_BYTES) {
        throw Object.assign(
            new Error(`Zstd dictionary exceeds 16 MiB cap (${dictBuf.length} bytes)`),
            { code: 'ERR_SYNC_DICT_TOO_LARGE', status: 400 }
        );
    }
    const clampedWlog = Math.max(20, Math.min(27, Number(windowLogMax) || SYNC_DECOMPRESS_WINDOW_LOG_MAX));
    const opts = {
        ...(dictBuf ? { dictionary: dictBuf } : {}),
        params: {
            [ZSTD_d_windowLogMax]: clampedWlog
        }
    };
    if (Number.isFinite(maxOutputBytes) && maxOutputBytes > 0) {
        opts.maxOutputLength = Math.trunc(maxOutputBytes);
    }
    return zlib.createZstdDecompress(opts);
}

/**
 * Encode ONLY the lightweight CFX2 stream prefix + JSON metadata envelope.
 * The dynamic browser data payload streams immediately after this header without buffering.
 */
export function encodeSyncStreamHeader({
    meta,
    hasPayloadStream = false,
    dictSha256 = null,
    ldm = true,
    metaLevel = 3
} = {}) {
    if (!meta || typeof meta !== 'object') {
        throw Object.assign(
            new Error('encodeSyncStreamHeader requires a plain metadata object'),
            { code: 'ERR_SYNC_STREAM_INVALID_META', status: 400 }
        );
    }
    const cleanDictSha = hasPayloadStream ? normalizeDictSha256(dictSha256) : '';
    if (hasPayloadStream && dictSha256 && !cleanDictSha) {
        throw Object.assign(
            new Error(`Invalid Zstd dictionary SHA-256: ${String(dictSha256)}`),
            { code: 'ERR_SYNC_STREAM_INVALID_DICT_SHA', status: 400 }
        );
    }

    const rawMetaBuf = Buffer.from(JSON.stringify(meta), 'utf8');
    let metaPayload = rawMetaBuf;
    let metaCompressed = false;
    if (rawMetaBuf.length >= 64) {
        const comp = zlib.zstdCompressSync(rawMetaBuf, {
            params: { [ZSTD_c_compressionLevel]: Math.max(1, Math.min(9, Number(metaLevel) || 3)) }
        });
        if (comp.length < rawMetaBuf.length) {
            metaPayload = comp;
            metaCompressed = true;
        }
    }

    let flags = 0;
    if (metaCompressed) flags |= SYNC_STREAM_FLAG_META_ZSTD;
    if (hasPayloadStream) {
        flags |= SYNC_STREAM_FLAG_HAS_PAYLOAD;
        if (cleanDictSha) flags |= SYNC_STREAM_FLAG_PAYLOAD_DICT;
        if (ldm) flags |= SYNC_STREAM_FLAG_PAYLOAD_LDM;
    }

    const dictBuf = cleanDictSha ? Buffer.from(cleanDictSha, 'hex') : null;
    const headerLen = 4 + 1 + (dictBuf ? 32 : 0) + 4 + metaPayload.length;
    const headerBuf = Buffer.allocUnsafe(headerLen);

    let off = 0;
    SYNC_STREAM_MAGIC.copy(headerBuf, off);
    off += 4;
    headerBuf[off] = flags;
    off += 1;
    if (dictBuf) {
        dictBuf.copy(headerBuf, off, 0, 32);
        off += 32;
    }
    headerBuf.writeUInt32LE(metaPayload.length >>> 0, off);
    off += 4;
    metaPayload.copy(headerBuf, off);

    return {
        headerBuf,
        flags,
        dictSha256: cleanDictSha || null,
        ldm: Boolean(hasPayloadStream && ldm),
        metaEncoding: metaCompressed ? 'zstd' : 'identity',
        metaRawBytes: rawMetaBuf.length,
        metaCompressedBytes: metaPayload.length
    };
}

/**
 * Combine a small CFX2 header buffer and a live compressed Readable payload stream
 * into a single backpressure-aware Readable stream with zero whole-payload buffering.
 */
export function createSyncEnvelopeReadStream({ headerBuf, payloadStream = null, onPayloadBytes = null } = {}) {
    if (!Buffer.isBuffer(headerBuf) || headerBuf.length < 9) {
        throw new Error('createSyncEnvelopeReadStream requires a valid CFX2 headerBuf');
    }
    if (!payloadStream) {
        return Readable.from([headerBuf]);
    }

    const out = new PassThrough({ highWaterMark: 64 * 1024 });
    const preErr = payloadStream.__prematureError || payloadStream.errored || null;
    if (preErr || (payloadStream.destroyed && !payloadStream.readableEnded)) {
        queueMicrotask(() => {
            if (!out.destroyed) {
                out.destroy(preErr || Object.assign(
                    new Error('Sync envelope payload stream closed prematurely'),
                    { code: 'ERR_STREAM_PREMATURE_CLOSE', status: 400 }
                ));
            }
        });
        return out;
    }

    let payloadBytes = 0;
    let cleanedUp = false;

    const cleanupSource = (err = null) => {
        if (cleanedUp) return;
        cleanedUp = true;
        if (payloadStream && !payloadStream.destroyed) {
            try {
                payloadStream.destroy(err || undefined);
            } catch {
                // ignore
            }
        }
    };

    out.once('close', () => cleanupSource());
    out.once('error', (err) => cleanupSource(err));

    payloadStream.on('data', (chunk) => {
        payloadBytes += chunk.length;
        if (typeof onPayloadBytes === 'function') {
            try { onPayloadBytes(payloadBytes, chunk.length); } catch {}
        }
        if (!out.write(chunk)) {
            payloadStream.pause();
        }
    });
    out.on('drain', () => {
        if (!payloadStream.destroyed) {
            payloadStream.resume();
        }
    });
    payloadStream.once('end', () => {
        cleanedUp = true;
        out.end();
    });
    payloadStream.once('error', (err) => {
        cleanedUp = true;
        out.destroy(err);
    });
    payloadStream.once('close', () => {
        if (!cleanedUp && !payloadStream.readableEnded) {
            cleanedUp = true;
            out.destroy(payloadStream.__prematureError || payloadStream.errored || Object.assign(
                new Error('Sync envelope payload stream closed prematurely'),
                { code: 'ERR_STREAM_PREMATURE_CLOSE', status: 400 }
            ));
        }
    });

    // Write prefix header first; if backpressured, pause payloadStream until drained
    if (!out.write(headerBuf)) {
        payloadStream.pause();
    }
    return out;
}

/**
 * Parse ONLY the CFX2 metadata header from a live incoming HTTP stream (req or res)
 * and immediately return `{ meta, hasPayloadStream, dictSha256, ldm, headerBytes, payloadStream }`
 * where `payloadStream` streams the remaining compressed bytes directly without buffering.
 */
export function readSyncStreamHeader(
    readable,
    {
        maxMetaBytes = SYNC_DEFAULT_MAX_META_BYTES,
        onBytes = null
    } = {}
) {
    const metaLimit = Math.max(1024, Number(maxMetaBytes) || SYNC_DEFAULT_MAX_META_BYTES);

    return new Promise((resolve, reject) => {
        const chunks = [];
        let buffered = 0;
        let settled = false;
        let neededHeaderBytes = 9; // min 4B magic + 1B flags + 4B metaLen
        let parsedPrefix = null;

        const detach = () => {
            readable.removeListener('data', onData);
            readable.removeListener('end', onEnd);
            readable.removeListener('error', onError);
            readable.removeListener('aborted', onAborted);
            readable.removeListener('close', onClose);
        };

        const fail = (err) => {
            if (settled) return;
            settled = true;
            detach();
            reject(err);
        };

        const tryParse = () => {
            if (!parsedPrefix) {
                if (buffered < 5) return false;
                const head5 = chunks[0].length >= 5
                    ? chunks[0].subarray(0, 5)
                    : Buffer.concat(chunks, buffered).subarray(0, 5);
                if (!head5.subarray(0, 4).equals(SYNC_STREAM_MAGIC)) {
                    fail(Object.assign(
                        new Error('Invalid CFX2 sync stream magic header'),
                        { code: 'ERR_SYNC_STREAM_MAGIC', status: 400 }
                    ));
                    return true;
                }
                const flags = head5[4];
                if ((flags & ~0x0f) !== 0) {
                    fail(Object.assign(
                        new Error(`Unsupported CFX2 sync stream flags: 0x${flags.toString(16)}`),
                        { code: 'ERR_SYNC_STREAM_FLAGS', status: 400 }
                    ));
                    return true;
                }
                const hasDict = Boolean(flags & SYNC_STREAM_FLAG_PAYLOAD_DICT);
                const fixedLen = 4 + 1 + (hasDict ? 32 : 0) + 4;
                if (buffered < fixedLen) {
                    neededHeaderBytes = fixedLen;
                    return false;
                }
                const flatFixed = Buffer.concat(chunks, buffered);
                let off = 5;
                let dictSha256 = null;
                if (hasDict) {
                    dictSha256 = flatFixed.subarray(off, off + 32).toString('hex');
                    off += 32;
                }
                const metaLen = flatFixed.readUInt32LE(off);
                off += 4;
                if (metaLen > metaLimit) {
                    fail(Object.assign(
                        new Error(`CFX2 metadata exceeds limit (${metaLen} > ${metaLimit} bytes)`),
                        { code: 'ERR_SYNC_STREAM_META_TOO_LARGE', status: 413 }
                    ));
                    return true;
                }
                parsedPrefix = {
                    flags,
                    dictSha256,
                    metaOffset: off,
                    metaLen,
                    totalHeaderBytes: off + metaLen
                };
                neededHeaderBytes = parsedPrefix.totalHeaderBytes;
            }

            if (buffered < neededHeaderBytes) return false;

            const combined = Buffer.concat(chunks, buffered);
            chunks.length = 0;
            const { flags, dictSha256, metaOffset, metaLen, totalHeaderBytes } = parsedPrefix;
            const rawMetaSlice = combined.subarray(metaOffset, totalHeaderBytes);
            const remainder = combined.subarray(totalHeaderBytes);

            let metaJsonBuf = rawMetaSlice;
            if (flags & SYNC_STREAM_FLAG_META_ZSTD) {
                try {
                    metaJsonBuf = zlib.zstdDecompressSync(rawMetaSlice, {
                        maxOutputLength: metaLimit
                    });
                } catch (err) {
                    fail(Object.assign(
                        new Error(`Failed to decompress CFX2 metadata: ${err?.message || err}`),
                        { code: 'ERR_SYNC_STREAM_META_CORRUPT', status: 400 }
                    ));
                    return true;
                }
            }

            let meta;
            try {
                meta = JSON.parse(metaJsonBuf.toString('utf8'));
            } catch (err) {
                fail(Object.assign(
                    new Error(`Invalid CFX2 metadata JSON: ${err?.message || err}`),
                    { code: 'ERR_SYNC_STREAM_META_JSON', status: 400 }
                ));
                return true;
            }

            const hasPayloadStream = Boolean(flags & SYNC_STREAM_FLAG_HAS_PAYLOAD);
            const ldm = Boolean(flags & SYNC_STREAM_FLAG_PAYLOAD_LDM);

            settled = true;
            detach();

            if (!hasPayloadStream) {
                // Drain remaining EOF cleanly without holding data
                readable.resume();
                resolve({
                    meta,
                    flags,
                    hasPayloadStream: false,
                    dictSha256: null,
                    ldm: false,
                    headerBytes: totalHeaderBytes,
                    payloadStream: null
                });
                return true;
            }

            readable.pause();
            const payloadStream = new PassThrough({ highWaterMark: 64 * 1024 });
            const sourceComplete = 'complete' in readable ? readable.complete !== false : true;
            let sourceEnded = Boolean(readable.readableEnded && sourceComplete);
            let endedNormally = false;

            const safeDestroyPayload = (err) => {
                payloadStream.__prematureError = err;
                if (payloadStream.listenerCount('error') === 0) {
                    payloadStream.on('error', () => {});
                }
                payloadStream.destroy(err);
            };

            if (remainder.length > 0) {
                payloadStream.write(remainder);
            }

            if (sourceEnded) {
                endedNormally = true;
                payloadStream.end();
            } else if (readable.destroyed) {
                safeDestroyPayload(Object.assign(
                    new Error('Sync stream closed prematurely before payload completion'),
                    { code: 'ERR_STREAM_PREMATURE_CLOSE', status: 400 }
                ));
            } else {
                const forwardData = (chunk) => {
                    if (typeof onBytes === 'function') {
                        try { onBytes(chunk.length); } catch {}
                    }
                    if (!payloadStream.write(chunk)) {
                        readable.pause();
                    }
                };
                const forwardEnd = () => {
                    endedNormally = true;
                    cleanupForward();
                    if ('complete' in readable && readable.complete === false) {
                        safeDestroyPayload(Object.assign(
                            new Error('Sync stream HTTP message truncated before completion'),
                            { code: 'ERR_STREAM_PREMATURE_CLOSE', status: 400 }
                        ));
                        return;
                    }
                    payloadStream.end();
                };
                const forwardErr = (err) => {
                    cleanupForward();
                    safeDestroyPayload(err);
                };
                const forwardAborted = () => {
                    cleanupForward();
                    safeDestroyPayload(Object.assign(
                        new Error('Sync stream aborted before completion'),
                        { code: 'ERR_STREAM_PREMATURE_CLOSE', status: 400 }
                    ));
                };
                const forwardClose = () => {
                    if (endedNormally) return;
                    cleanupForward();
                    const isComplete = Boolean(readable.readableEnded) && ('complete' in readable ? readable.complete !== false : true);
                    if (isComplete) {
                        endedNormally = true;
                        payloadStream.end();
                        return;
                    }
                    safeDestroyPayload(Object.assign(
                        new Error('Sync stream closed prematurely before completion'),
                        { code: 'ERR_STREAM_PREMATURE_CLOSE', status: 400 }
                    ));
                };
                const onPayloadDrain = () => {
                    if (!readable.destroyed) readable.resume();
                };
                const onPayloadClose = () => {
                    cleanupForward();
                    if (!readable.destroyed && !readable.readableEnded) {
                        try { readable.destroy(); } catch {}
                    }
                };
                function cleanupForward() {
                    readable.removeListener('data', forwardData);
                    readable.removeListener('end', forwardEnd);
                    readable.removeListener('error', forwardErr);
                    readable.removeListener('aborted', forwardAborted);
                    readable.removeListener('close', forwardClose);
                    payloadStream.removeListener('drain', onPayloadDrain);
                    payloadStream.removeListener('close', onPayloadClose);
                }

                readable.on('data', forwardData);
                readable.once('end', forwardEnd);
                readable.once('error', forwardErr);
                readable.once('aborted', forwardAborted);
                readable.once('close', forwardClose);
                payloadStream.on('drain', onPayloadDrain);
                payloadStream.once('close', onPayloadClose);
                readable.resume();
            }

            resolve({
                meta,
                flags,
                hasPayloadStream: true,
                dictSha256,
                ldm,
                headerBytes: totalHeaderBytes,
                payloadStream
            });
            return true;
        };

        function onData(chunk) {
            if (settled) return;
            if (typeof onBytes === 'function') {
                try { onBytes(chunk.length); } catch {}
            }
            chunks.push(chunk);
            buffered += chunk.length;
            tryParse();
        }

        function onEnd() {
            if (settled) return;
            if (!tryParse()) {
                fail(Object.assign(
                    new Error(`Truncated CFX2 sync stream header (${buffered} bytes)`),
                    { code: 'ERR_SYNC_STREAM_TRUNCATED', status: 400 }
                ));
            }
        }

        function onError(err) {
            fail(err);
        }

        function onAborted() {
            fail(Object.assign(
                new Error('CFX2 sync stream aborted while reading header'),
                { code: 'ERR_STREAM_PREMATURE_CLOSE', status: 400 }
            ));
        }

        function onClose() {
            if (settled) return;
            const isComplete = Boolean(readable.readableEnded) && ('complete' in readable ? readable.complete !== false : true);
            if (isComplete && tryParse()) return;
            fail(Object.assign(
                new Error(`CFX2 sync stream closed prematurely while reading header (${buffered} bytes)`),
                { code: 'ERR_STREAM_PREMATURE_CLOSE', status: 400 }
            ));
        }

        readable.on('data', onData);
        readable.once('end', onEnd);
        readable.once('error', onError);
        readable.once('aborted', onAborted);
        readable.once('close', onClose);
    });
}

/**
 * Byte-counting & hard-cap Transform stream (protects both upload and download pipelines
 * against oversized streams without buffering chunks).
 */
export function createByteLimitTransform({
    maxBytes = 128 * 1024 * 1024,
    errorCode = 'ERR_SYNC_STREAM_TOO_LARGE',
    errorStatus = 413,
    errorMessage = '同步数据流超过体积上限',
    computeSha256 = false,
    onChunk = null
} = {}) {
    let bytes = 0;
    const hasher = computeSha256 ? crypto.createHash('sha256') : null;
    let digestHex = '';

    const stream = new Transform({
        highWaterMark: 64 * 1024,
        transform(chunk, _enc, cb) {
            bytes += chunk.length;
            if (maxBytes > 0 && bytes > maxBytes) {
                cb(Object.assign(new Error(errorMessage), {
                    code: errorCode,
                    status: errorStatus
                }));
                return;
            }
            if (hasher) hasher.update(chunk);
            if (typeof onChunk === 'function') {
                try { onChunk(chunk.length, bytes); } catch {}
            }
            cb(null, chunk);
        },
        flush(cb) {
            if (hasher) {
                digestHex = hasher.digest('hex');
            }
            cb();
        }
    });

    stream.getBytes = () => bytes;
    stream.getSha256 = () => digestHex;
    return stream;
}

/**
 * Token-bucket pacing Transform stream for adaptive upload/download bandwidth smoothing
 * without buffering the full payload in memory.
 */
export function createRatePacedTransform({
    getRateBps = null,
    onBytes = null,
    chunkSize = 32 * 1024
} = {}) {
    let windowStartMs = Date.now();
    let windowBytes = 0;

    return new Transform({
        highWaterMark: 64 * 1024,
        transform(chunk, _enc, cb) {
            const pushSlices = async () => {
                for (let off = 0; off < chunk.length; off += chunkSize) {
                    const slice = chunk.subarray(off, Math.min(chunk.length, off + chunkSize));
                    if (typeof onBytes === 'function') {
                        try { onBytes(slice.length); } catch {}
                    }
                    this.push(slice);

                    const rateBps = typeof getRateBps === 'function' ? Number(getRateBps()) : Number(getRateBps);
                    if (Number.isFinite(rateBps) && rateBps > 0) {
                        const now = Date.now();
                        const elapsed = now - windowStartMs;
                        if (elapsed >= 1000) {
                            windowStartMs = now;
                            windowBytes = 0;
                        }
                        windowBytes += slice.length;
                        const expectedMs = Math.floor((windowBytes / rateBps) * 1000);
                        const waitMs = expectedMs - (Date.now() - windowStartMs);
                        if (waitMs > 8) {
                            await new Promise((r) => setTimeout(r, Math.min(waitMs, 250)));
                        }
                    }
                }
            };
            pushSlices().then(() => cb(), (err) => cb(err));
        }
    });
}

function writeAtomicFileSync(dir, finalName, buf) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    atomicSeq = (atomicSeq + 1) >>> 0;
    const tmpPath = path.join(dir, `.${finalName}.${process.pid}.${atomicSeq}.tmp`);
    const finalPath = path.join(dir, finalName);
    let fd = -1;
    try {
        fd = fs.openSync(tmpPath, 'wx', 0o600);
        fs.writeFileSync(fd, buf);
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

/**
 * Content-addressed 16 MiB Zstd Dictionary Catalog & Rolling Generation Store
 * (modeled on super-ai-tools zstd_codec.rs & catalog.go).
 *
 * Directory layout:
 *   <dir>/manifest.json
 *   <dir>/objects/<sha256>.zdict
 *
 * Keeps `current` + up to `maxPrevious` historical dictionaries warm so rolling
 * server re-training never disrupts in-flight client uploads or downloads.
 */
export function createSyncDictCatalog({
    dir,
    maxPrevious = 2,
    maxDictBytes = SYNC_MAX_DICT_BYTES
} = {}) {
    const rootDir = dir ? path.resolve(dir) : '';
    const objectsDir = rootDir ? path.join(rootDir, 'objects') : '';
    const manifestPath = rootDir ? path.join(rootDir, 'manifest.json') : '';

    let cachedMtimeMs = -1;
    let manifest = null;
    const loadedDicts = new Map(); // sha256 -> { sha256, size, dictId, dict: Buffer }

    function loadDictObjectFromDisk(sha256) {
        const clean = normalizeDictSha256(sha256);
        if (!clean || !objectsDir) return null;
        if (loadedDicts.has(clean)) return loadedDicts.get(clean);
        const objPath = path.join(objectsDir, `${clean}.zdict`);
        try {
            const st = fs.statSync(objPath);
            if (!st.isFile() || st.size <= 0 || st.size > maxDictBytes) return null;
            const buf = fs.readFileSync(objPath);
            const actualSha = crypto.createHash('sha256').update(buf).digest('hex');
            if (actualSha !== clean) return null;
            const info = readZstdDictHeaderInfo(buf);
            if (!info.valid) return null;
            const entry = {
                sha256: clean,
                size: buf.length,
                dictId: info.dictId,
                formatted: info.formatted,
                filePath: objPath,
                dict: buf
            };
            loadedDicts.set(clean, entry);
            return entry;
        } catch {
            return null;
        }
    }

    function reloadIfChanged({ force = false } = {}) {
        if (!manifestPath) return manifest;
        try {
            const st = fs.statSync(manifestPath);
            if (!force && st.mtimeMs === cachedMtimeMs && manifest) {
                return manifest;
            }
            const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
            if (!parsed || typeof parsed !== 'object') return manifest;

            const curSha = normalizeDictSha256(parsed.current?.sha256);
            const curEntry = curSha ? loadDictObjectFromDisk(curSha) : null;
            if (curSha && !curEntry) {
                return manifest;
            }

            const prevList = [];
            for (const item of Array.isArray(parsed.previous) ? parsed.previous : []) {
                const pSha = normalizeDictSha256(item?.sha256);
                if (!pSha || pSha === curSha) continue;
                const pEntry = loadDictObjectFromDisk(pSha);
                if (pEntry) {
                    prevList.push({
                        sha256: pEntry.sha256,
                        size: pEntry.size,
                        dictId: pEntry.dictId,
                        trainedAt: item?.trainedAt || null,
                        generation: Number(item?.generation) || 0
                    });
                }
                if (prevList.length >= maxPrevious) break;
            }

            const keepShas = new Set([
                ...(curEntry ? [curEntry.sha256] : []),
                ...prevList.map((x) => x.sha256)
            ]);
            for (const existingSha of [...loadedDicts.keys()]) {
                if (!keepShas.has(existingSha)) {
                    loadedDicts.delete(existingSha);
                }
            }

            manifest = {
                version: 1,
                scope: String(parsed.scope || 'camoufox-browser-sync'),
                generation: Number(parsed.generation) || 1,
                trainedAt: parsed.trainedAt || null,
                windowLog: Number(parsed.windowLog) || SYNC_LDM_WINDOW_LOG,
                ldm: parsed.ldm !== false,
                current: curEntry
                    ? {
                        sha256: curEntry.sha256,
                        size: curEntry.size,
                        dictId: curEntry.dictId,
                        formatted: curEntry.formatted,
                        generation: Number(parsed.generation) || 1,
                        trainedAt: parsed.trainedAt || null
                    }
                    : null,
                previous: prevList
            };
            cachedMtimeMs = st.mtimeMs;
            return manifest;
        } catch {
            return manifest;
        }
    }

    function pruneUnreferencedObjects(keepShas) {
        if (!objectsDir || !fs.existsSync(objectsDir)) return;
        try {
            for (const ent of fs.readdirSync(objectsDir, { withFileTypes: true })) {
                if (!ent.isFile() || !ent.name.endsWith('.zdict')) continue;
                const sha = ent.name.slice(0, -'.zdict'.length).toLowerCase();
                if (!keepShas.has(sha)) {
                    try { fs.rmSync(path.join(objectsDir, ent.name), { force: true }); } catch {}
                }
            }
        } catch {
            // ignore best-effort cleanup
        }
    }

    function publishDictBuffer(dictBuf, { trainedAt = new Date().toISOString(), scope = 'camoufox-browser-sync' } = {}) {
        if (!Buffer.isBuffer(dictBuf) || dictBuf.length === 0 || dictBuf.length > maxDictBytes) {
            throw Object.assign(
                new Error(`Invalid Zstd dictionary buffer length (${dictBuf?.length || 0})`),
                { code: 'ERR_SYNC_DICT_INVALID_SIZE', status: 400 }
            );
        }
        const info = readZstdDictHeaderInfo(dictBuf);
        if (!info.valid) {
            throw Object.assign(
                new Error('Invalid Zstd dictionary header or zero dictID'),
                { code: 'ERR_SYNC_DICT_INVALID_HEADER', status: 400 }
            );
        }
        const sha256 = crypto.createHash('sha256').update(dictBuf).digest('hex');

        reloadIfChanged();
        if (manifest?.current?.sha256 === sha256) {
            return getCurrent();
        }

        if (rootDir) {
            fs.mkdirSync(objectsDir, { recursive: true, mode: 0o700 });
            const objName = `${sha256}.zdict`;
            if (!fs.existsSync(path.join(objectsDir, objName))) {
                writeAtomicFileSync(objectsDir, objName, dictBuf);
            }
        }

        const nextGen = (Number(manifest?.generation) || 0) + 1;
        const nextPrev = [];
        if (manifest?.current?.sha256 && manifest.current.sha256 !== sha256) {
            nextPrev.push({
                sha256: manifest.current.sha256,
                size: manifest.current.size,
                dictId: manifest.current.dictId,
                generation: manifest.current.generation || (nextGen - 1),
                trainedAt: manifest.current.trainedAt || manifest.trainedAt || null
            });
        }
        for (const p of Array.isArray(manifest?.previous) ? manifest.previous : []) {
            if (p?.sha256 && p.sha256 !== sha256 && !nextPrev.some((x) => x.sha256 === p.sha256)) {
                nextPrev.push(p);
            }
            if (nextPrev.length >= maxPrevious) break;
        }

        const entry = {
            sha256,
            size: dictBuf.length,
            dictId: info.dictId,
            formatted: info.formatted,
            filePath: objectsDir ? path.join(objectsDir, `${sha256}.zdict`) : null,
            dict: Buffer.from(dictBuf)
        };
        loadedDicts.set(sha256, entry);

        const nextManifest = {
            version: 1,
            scope,
            generation: nextGen,
            trainedAt,
            windowLog: SYNC_LDM_WINDOW_LOG,
            ldm: true,
            current: {
                sha256,
                size: dictBuf.length,
                dictId: info.dictId,
                formatted: info.formatted,
                generation: nextGen,
                trainedAt
            },
            previous: nextPrev
        };

        if (rootDir) {
            writeAtomicFileSync(rootDir, 'manifest.json', Buffer.from(JSON.stringify(nextManifest, null, 2) + '\n', 'utf8'));
            try {
                cachedMtimeMs = fs.statSync(manifestPath).mtimeMs;
            } catch {}
            const keepShas = new Set([sha256, ...nextPrev.map((x) => x.sha256)]);
            for (const k of [...loadedDicts.keys()]) {
                if (!keepShas.has(k)) loadedDicts.delete(k);
            }
            pruneUnreferencedObjects(keepShas);
        }

        manifest = nextManifest;
        return getCurrent();
    }

    async function storeClientFetchedDictStream(expectedSha256, readableStream) {
        const cleanSha = normalizeDictSha256(expectedSha256);
        if (!cleanSha) {
            throw Object.assign(new Error('Invalid dictionary SHA-256'), { code: 'ERR_SYNC_DICT_SHA', status: 400 });
        }
        const existing = getDict(cleanSha);
        if (existing) return existing;

        const hasher = crypto.createHash('sha256');
        let total = 0;

        if (rootDir) {
            fs.mkdirSync(objectsDir, { recursive: true, mode: 0o700 });
            atomicSeq = (atomicSeq + 1) >>> 0;
            const tmpPath = path.join(objectsDir, `.${cleanSha}.zdict.${process.pid}.${atomicSeq}.tmp`);
            const finalPath = path.join(objectsDir, `${cleanSha}.zdict`);
            try {
                await new Promise((resolve, reject) => {
                    const out = fs.createWriteStream(tmpPath, { mode: 0o600 });
                    let settled = false;
                    const fail = (err) => {
                        if (settled) return;
                        settled = true;
                        try { readableStream.destroy(); } catch {}
                        try { out.destroy(); } catch {}
                        reject(err);
                    };
                    readableStream.on('data', (chunk) => {
                        total += chunk.length;
                        if (total > maxDictBytes) {
                            fail(Object.assign(
                                new Error(`Downloaded dictionary exceeds ${maxDictBytes} bytes`),
                                { code: 'ERR_SYNC_DICT_TOO_LARGE', status: 413 }
                            ));
                            return;
                        }
                        hasher.update(chunk);
                        if (!out.write(chunk)) {
                            readableStream.pause();
                        }
                    });
                    out.on('drain', () => {
                        if (!readableStream.destroyed) readableStream.resume();
                    });
                    readableStream.once('end', () => out.end());
                    readableStream.once('error', fail);
                    out.once('error', fail);
                    out.once('finish', () => {
                        if (!settled) {
                            settled = true;
                            resolve();
                        }
                    });
                });

                const actualSha = hasher.digest('hex');
                if (actualSha !== cleanSha) {
                    throw Object.assign(
                        new Error(`Dictionary SHA-256 mismatch (expected ${cleanSha}, got ${actualSha})`),
                        { code: 'ERR_SYNC_DICT_SHA_MISMATCH', status: 502 }
                    );
                }
                fs.renameSync(tmpPath, finalPath);
                return publishDictBuffer(fs.readFileSync(finalPath));
            } finally {
                try { fs.rmSync(tmpPath, { force: true }); } catch {}
            }
        }

        // In-memory only catalog (tests without disk dir)
        const memChunks = [];
        for await (const chunk of readableStream) {
            total += chunk.length;
            if (total > maxDictBytes) {
                throw Object.assign(new Error('Dictionary too large'), { code: 'ERR_SYNC_DICT_TOO_LARGE', status: 413 });
            }
            hasher.update(chunk);
            memChunks.push(chunk);
        }
        const actualSha = hasher.digest('hex');
        if (actualSha !== cleanSha) {
            throw Object.assign(new Error('Dictionary SHA-256 mismatch'), { code: 'ERR_SYNC_DICT_SHA_MISMATCH', status: 502 });
        }
        return publishDictBuffer(Buffer.concat(memChunks));
    }

    function getDict(sha256) {
        const clean = normalizeDictSha256(sha256);
        if (!clean) return null;
        reloadIfChanged();
        if (loadedDicts.has(clean)) return loadedDicts.get(clean);
        return loadDictObjectFromDisk(clean);
    }

    function getCurrent() {
        reloadIfChanged();
        if (!manifest?.current?.sha256) return null;
        return getDict(manifest.current.sha256);
    }

    function getManifest() {
        reloadIfChanged();
        if (!manifest) {
            return {
                version: 1,
                scope: 'camoufox-browser-sync',
                generation: 0,
                trainedAt: null,
                windowLog: SYNC_LDM_WINDOW_LOG,
                ldm: true,
                current: null,
                previous: []
            };
        }
        return structuredClone(manifest);
    }

    reloadIfChanged({ force: true });

    return {
        dir: rootDir || null,
        objectsDir: objectsDir || null,
        reloadIfChanged,
        getManifest,
        getCurrent,
        getDict,
        publishDictBuffer,
        storeClientFetchedDictStream
    };
}
