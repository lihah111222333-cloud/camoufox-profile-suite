// SPDX-License-Identifier: AGPL-3.0-or-later
// Streaming pure-Node.js .tar.zst extractor (requires Node.js >= 22.15 native zlib zstd).
// Handles USTAR prefix, GNU LongLink ('L'), and POSIX PAX ('x') path/size overrides
// with strict destination boundary enforcement (no path traversal).

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const BLOCK_SIZE = 512;

function readCString(buf, start, len) {
    let end = start;
    const limit = Math.min(buf.length, start + len);
    while (end < limit && buf[end] !== 0) end += 1;
    return buf.toString('utf8', start, end);
}

function parseOctalOrBase256(buf, start, len) {
    if ((buf[start] & 0x80) !== 0) {
        let val = 0n;
        for (let i = 1; i < len; i += 1) {
            val = (val << 8n) | BigInt(buf[start + i]);
        }
        return Number(val);
    }
    const raw = readCString(buf, start, len).trim();
    if (!raw) return 0;
    const parsed = Number.parseInt(raw, 8);
    if (!Number.isFinite(parsed) || parsed < 0) {
        throw new Error(`Invalid tar octal size field: "${raw}"`);
    }
    return parsed;
}

function isZeroBlock(block) {
    for (let i = 0; i < BLOCK_SIZE; i += 1) {
        if (block[i] !== 0) return false;
    }
    return true;
}

function parsePaxRecords(buf) {
    const out = {};
    const text = buf.toString('utf8');
    let idx = 0;
    while (idx < text.length) {
        const sp = text.indexOf(' ', idx);
        if (sp === -1) break;
        const len = Number.parseInt(text.slice(idx, sp), 10);
        if (!Number.isFinite(len) || len <= 0) break;
        const recordEnd = idx + len;
        const rec = text.slice(sp + 1, recordEnd).replace(/\n$/, '');
        const eq = rec.indexOf('=');
        if (eq !== -1) {
            out[rec.slice(0, eq)] = rec.slice(eq + 1);
        }
        idx = recordEnd;
    }
    return out;
}

function resolveSafeTarget(destRoot, rawEntryName, allowedTopPrefix = null) {
    const cleaned = String(rawEntryName || '')
        .replace(/\\/g, '/')
        .replace(/^\.\/+/, '')
        .replace(/\/+$/, '');
    if (!cleaned || cleaned === '.') return null;
    if (cleaned.startsWith('/') || /^[A-Za-z]:/.test(cleaned)) {
        throw new Error(`Refusing absolute tar path: "${rawEntryName}"`);
    }
    const parts = cleaned.split('/').filter(Boolean);
    if (parts.some((p) => p === '..' || p === '.')) {
        throw new Error(`Refusing unsafe tar path: "${rawEntryName}"`);
    }
    if (allowedTopPrefix && parts[0] !== allowedTopPrefix) {
        throw new Error(`Tar entry "${cleaned}" outside allowed top prefix "${allowedTopPrefix}"`);
    }
    const resolvedRoot = path.resolve(destRoot);
    const resolvedTarget = path.resolve(resolvedRoot, ...parts);
    if (resolvedTarget !== resolvedRoot && !resolvedTarget.startsWith(resolvedRoot + path.sep)) {
        throw new Error(`Tar entry escapes destination root: "${rawEntryName}"`);
    }
    return resolvedTarget;
}

/**
 * Stream-extract a `.tar.zst` archive into `destRoot`.
 * @param {string} archivePath
 * @param {string} destRoot
 * @param {{ allowedTopPrefix?: string }} [options]
 * @returns {Promise<{ files: number, dirs: number, bytes: number }>}
 */
export async function extractTarZst(archivePath, destRoot, { allowedTopPrefix = null } = {}) {
    if (typeof zlib.createZstdDecompress !== 'function') {
        throw new Error(`Node.js ${process.version} lacks native zlib.createZstdDecompress (>=22.15 required).`);
    }
    const resolvedDest = path.resolve(destRoot);
    fs.mkdirSync(resolvedDest, { recursive: true });

    const src = fs.createReadStream(archivePath, { highWaterMark: 256 * 1024 });
    const zstd = zlib.createZstdDecompress();
    src.pipe(zstd);

    let pendingChunks = [];
    let pendingLen = 0;

    // State machine across streaming chunks
    let state = 'header'; // 'header' | 'data' | 'pad' | 'done'
    let currentEntry = null;
    let currentFd = null;
    let metaChunks = null;
    let remainingData = 0;
    let remainingPad = 0;
    let nextPax = null;
    let nextGnuLongName = null;
    let zeroBlocks = 0;

    let files = 0;
    let dirs = 0;
    let bytes = 0;

    function takeBytes(n) {
        if (pendingLen < n) return null;
        if (pendingChunks.length === 1 && pendingChunks[0].length === n) {
            const out = pendingChunks[0];
            pendingChunks = [];
            pendingLen = 0;
            return out;
        }
        const out = Buffer.allocUnsafe(n);
        let copied = 0;
        while (copied < n) {
            const head = pendingChunks[0];
            const need = n - copied;
            if (head.length <= need) {
                head.copy(out, copied);
                copied += head.length;
                pendingChunks.shift();
            } else {
                head.copy(out, copied, 0, need);
                pendingChunks[0] = head.subarray(need);
                copied += need;
            }
        }
        pendingLen -= n;
        return out;
    }

    function consumeUpTo(n, onSlice) {
        let consumed = 0;
        while (consumed < n && pendingChunks.length > 0) {
            const head = pendingChunks[0];
            const need = n - consumed;
            if (head.length <= need) {
                onSlice(head);
                consumed += head.length;
                pendingChunks.shift();
            } else {
                onSlice(head.subarray(0, need));
                pendingChunks[0] = head.subarray(need);
                consumed += need;
            }
        }
        pendingLen -= consumed;
        return consumed;
    }

    function closeCurrentFile() {
        if (currentFd !== null) {
            fs.closeSync(currentFd);
            currentFd = null;
        }
    }

    try {
        for await (const chunk of zstd) {
            if (state === 'done') continue;
            if (chunk.length > 0) {
                pendingChunks.push(chunk);
                pendingLen += chunk.length;
            }

            while (state !== 'done') {
                if (state === 'header') {
                    const hdr = takeBytes(BLOCK_SIZE);
                    if (!hdr) break;
                    if (isZeroBlock(hdr)) {
                        zeroBlocks += 1;
                        if (zeroBlocks >= 2) {
                            state = 'done';
                        }
                        continue;
                    }
                    zeroBlocks = 0;

                    const rawName = readCString(hdr, 0, 100);
                    const prefix = readCString(hdr, 345, 155);
                    let entryName = prefix ? `${prefix}/${rawName}` : rawName;
                    let entrySize = parseOctalOrBase256(hdr, 124, 12);
                    const typeFlag = String.fromCharCode(hdr[156] || 0x30);

                    if (typeFlag === 'x' || typeFlag === 'g' || typeFlag === 'L') {
                        currentEntry = { typeFlag, size: entrySize };
                        metaChunks = [];
                        remainingData = entrySize;
                        remainingPad = (BLOCK_SIZE - (entrySize % BLOCK_SIZE)) % BLOCK_SIZE;
                        state = remainingData > 0 ? 'data' : (remainingPad > 0 ? 'pad' : 'header');
                        continue;
                    }

                    if (nextGnuLongName) {
                        entryName = nextGnuLongName;
                        nextGnuLongName = null;
                    }
                    if (nextPax) {
                        if (nextPax.path) entryName = nextPax.path;
                        if (nextPax.size !== undefined) {
                            const paxSize = Number.parseInt(nextPax.size, 10);
                            if (Number.isFinite(paxSize) && paxSize >= 0) entrySize = paxSize;
                        }
                        nextPax = null;
                    }

                    const targetPath = resolveSafeTarget(resolvedDest, entryName, allowedTopPrefix);
                    currentEntry = { typeFlag, size: entrySize, targetPath };
                    remainingData = entrySize;
                    remainingPad = (BLOCK_SIZE - (entrySize % BLOCK_SIZE)) % BLOCK_SIZE;

                    if (typeFlag === '5') {
                        if (targetPath) {
                            fs.mkdirSync(targetPath, { recursive: true });
                            dirs += 1;
                        }
                        state = remainingData > 0 ? 'data' : (remainingPad > 0 ? 'pad' : 'header');
                    } else if (typeFlag === '0' || typeFlag === '\0') {
                        if (targetPath) {
                            fs.mkdirSync(path.dirname(targetPath), { recursive: true });
                            currentFd = fs.openSync(targetPath, 'w');
                            files += 1;
                        }
                        if (remainingData > 0) {
                            state = 'data';
                        } else {
                            closeCurrentFile();
                            state = remainingPad > 0 ? 'pad' : 'header';
                        }
                    } else {
                        // Skip unsupported special entries (symlinks, fifos, etc.) safely
                        state = remainingData > 0 ? 'data' : (remainingPad > 0 ? 'pad' : 'header');
                    }
                } else if (state === 'data') {
                    if (pendingLen === 0) break;
                    const got = consumeUpTo(remainingData, (slice) => {
                        if (metaChunks) {
                            metaChunks.push(Buffer.from(slice));
                        } else if (currentFd !== null) {
                            fs.writeSync(currentFd, slice);
                            bytes += slice.length;
                        }
                    });
                    remainingData -= got;
                    if (remainingData === 0) {
                        if (metaChunks) {
                            const fullMeta = Buffer.concat(metaChunks);
                            metaChunks = null;
                            if (currentEntry.typeFlag === 'L') {
                                nextGnuLongName = fullMeta.toString('utf8').replace(/\0+$/, '');
                            } else if (currentEntry.typeFlag === 'x') {
                                nextPax = parsePaxRecords(fullMeta);
                            }
                        } else {
                            closeCurrentFile();
                        }
                        state = remainingPad > 0 ? 'pad' : 'header';
                    }
                } else if (state === 'pad') {
                    if (pendingLen === 0) break;
                    const skipped = consumeUpTo(remainingPad, () => {});
                    remainingPad -= skipped;
                    if (remainingPad === 0) {
                        state = 'header';
                    }
                }
            }
        }
    } finally {
        closeCurrentFile();
    }

    return { files, dirs, bytes };
}
