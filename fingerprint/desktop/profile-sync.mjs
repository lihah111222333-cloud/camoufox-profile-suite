// SPDX-License-Identifier: AGPL-3.0-or-later
// Bidirectional Profile Sync Engine for Camoufox Local Admin Studio & Cloud Studio Backend.
// Packages and restores profile metadata, resolved project/proxy bindings, and on-disk
// Firefox/Camoufox profile directories with strict archive security validation and atomic swap.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFile, spawn } from 'node:child_process';
import { PassThrough, Transform } from 'node:stream';
import { promisify } from 'node:util';
import {
    SYNC_DEFAULT_STREAM_LEVEL,
    SYNC_LDM_WINDOW_LOG,
    createSyncZstdCompressStream,
    createSyncZstdDecompressStream
} from '../shared/zstd-stream-sync.mjs';

const execFileAsync = promisify(execFile);

export const PROFILE_SYNC_FORMAT = 'camoufox-profile-sync-v1';
export const SYNC_ARCHIVE_CODEC_ZSTD = 'tar.zst';
export const SYNC_ARCHIVE_CODEC_GZIP = 'tar.gz';
export const DEFAULT_SYNC_ARCHIVE_CODEC = SYNC_ARCHIVE_CODEC_ZSTD;
export const MAX_SYNC_BUNDLE_BYTES = 128 * 1024 * 1024; // 128 MB compressed archive limit
export const MAX_SYNC_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024; // 1 GB decompressed guard against tar bombs
export const MAX_SYNC_ARCHIVE_ENTRIES = 100_000;

const ZSTD_SYNC_COMPRESSION_LEVEL = SYNC_DEFAULT_STREAM_LEVEL;
const ZSTD_SYNC_WINDOW_LOG = SYNC_LDM_WINDOW_LOG; // 32 MiB LDM window (> 16 MiB dict + 16 MiB live history)
const MAX_TAR_STREAM_RAW_BYTES = MAX_SYNC_UNCOMPRESSED_BYTES + 128 * 1024 * 1024;

export const SYNC_EXCLUDED_PATTERNS = Object.freeze([
    'cache2',
    'startupCache',
    'shader-cache',
    'jumpListCache',
    'thumbnails',
    'minidumps',
    'crashes',
    'Crash Reports',
    'safebrowsing',
    'storage/temporary',
    'storage/to-be-removed',
    'datareporting',
    'saved-telemetry-pings',
    'bookmarkbackups',
    'sessionstore-backups',
    'weave/logs',
    'parent.lock',
    '.parentlock',
    'lock',
    '.DS_Store',
    '*.tmp'
]);

const ALLOWED_TAR_TYPEFLAGS = new Set(['0', '\0', '5', 'x', 'g', 'L']);

export class ProfileSyncError extends Error {
    constructor(status, message, code = null) {
        super(message);
        this.name = 'ProfileSyncError';
        this.status = status;
        this.code = code;
    }
}

function isPlainObject(value) {
    return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function validateSafeProfileId(rawId) {
    const id = typeof rawId === 'string' || Number.isSafeInteger(rawId) ? String(rawId).trim() : '';
    if (!id || id === '.' || id === '..' || !/^[a-zA-Z0-9._-]+$/.test(id)) {
        throw new ProfileSyncError(400, '无效的环境 ID', 'invalid_profile_id');
    }
    return id;
}

function seedFromId(id) {
    const hash = crypto.createHash('sha256').update(String(id)).digest();
    return hash.readUInt32BE(0) || 1;
}

function normalizeProxyKind(rawKind) {
    const k = String(rawKind || '').trim().toLowerCase();
    if (k === 'wireguard') return 'wireguard';
    if (k === 'auto') return 'auto';
    if (k === 'socks5h' || k === 'socks5') return 'socks5';
    if (k === 'socks4' || k === 'socks4a') return 'socks4';
    if (k === 'https') return 'https';
    if (k === 'http') return 'http';
    return 'http';
}

function proxyEndpointMatches(a, b) {
    if (!a || !b) return false;
    return (
        normalizeProxyKind(a.kind) === normalizeProxyKind(b.kind) &&
        String(a.host || '').trim() === String(b.host || '').trim() &&
        Number(a.port) === Number(b.port) &&
        String(a.username ?? '') === String(b.username ?? '') &&
        String(a.password ?? '') === String(b.password ?? '')
    );
}

function allocateSerialNumber(state, preferred = null, existingSerial = null, excludeProfileId = null) {
    const used = new Set();
    for (const p of [...(state.profiles || []), ...(state.trash || [])]) {
        if (excludeProfileId && p?.id === excludeProfileId) continue;
        if (Number.isInteger(p?.serial_number) && p.serial_number > 0) {
            used.add(p.serial_number);
        }
    }
    if (Number.isInteger(existingSerial) && existingSerial > 0 && !used.has(existingSerial)) {
        return existingSerial;
    }
    if (Number.isInteger(preferred) && preferred > 0 && !used.has(preferred)) {
        return preferred;
    }
    let next = used.size > 0 ? Math.max(...used) + 1 : 1;
    while (used.has(next)) next += 1;
    return next;
}

function generateClonedProfileId(state) {
    const existing = new Set([
        ...(state.profiles || []).map((p) => p?.id),
        ...(state.trash || []).map((p) => p?.id)
    ]);
    for (let i = 0; i < 16; i += 1) {
        const candidate = `camoufox-${crypto.randomUUID().slice(0, 12)}`;
        if (!existing.has(candidate)) return candidate;
    }
    return `camoufox-${crypto.randomUUID()}`;
}

function stripAccountNullChars(value) {
    return String(value ?? '').replace(/\0/g, '');
}

export function normalizeAccountPlatformValue(raw) {
    return stripAccountNullChars(raw).trim().slice(0, 64);
}

export function normalizeAccountEmailValue(raw) {
    return stripAccountNullChars(raw).trim().slice(0, 320);
}

export function normalizeAccountPasswordValue(raw) {
    return stripAccountNullChars(raw).slice(0, 2048);
}

export function normalizeAccountTotpValue(raw) {
    const cleaned = stripAccountNullChars(raw).trim();
    if (!cleaned) return '';
    if (/^otpauth:\/\//i.test(cleaned)) {
        return cleaned.slice(0, 2048);
    }
    return cleaned.replace(/\s+/g, '').slice(0, 2048);
}

export function normalizeAccountRtValue(raw) {
    return stripAccountNullChars(raw).trim().slice(0, 16384);
}

export function normalizeProfileAccountEntry(rawEntry, index = 0, usedIds = null, reservedExplicitIds = null) {
    if (!isPlainObject(rawEntry)) return null;
    const platform = normalizeAccountPlatformValue(rawEntry.platform);
    const email = normalizeAccountEmailValue(rawEntry.email);
    const password = normalizeAccountPasswordValue(rawEntry.password);
    const totp = normalizeAccountTotpValue(rawEntry.totp);
    const rt = normalizeAccountRtValue(rawEntry.rt);
    if (!email && !password && !totp && !rt) {
        return null;
    }
    const rawId = stripAccountNullChars(rawEntry.id).trim().slice(0, 64);
    let id = rawId;
    if (!id || (usedIds && usedIds.has(id))) {
        const seqCandidate = `acct-${Number(index) + 1}`;
        const seqTaken = (usedIds && usedIds.has(seqCandidate))
            || (reservedExplicitIds && reservedExplicitIds.has(seqCandidate));
        id = !seqTaken ? seqCandidate : `acct-${crypto.randomBytes(4).toString('hex')}`;
        while (usedIds && usedIds.has(id)) {
            id = `acct-${crypto.randomBytes(4).toString('hex')}`;
        }
    }
    if (usedIds) usedIds.add(id);
    return {
        id,
        platform,
        email,
        password,
        totp,
        rt
    };
}

export function normalizeProfileAccountEntries(rawEntries) {
    if (!Array.isArray(rawEntries)) return [];
    const survivingRaw = [];
    const reservedExplicitIds = new Set();
    for (const item of rawEntries) {
        if (!isPlainObject(item)) continue;
        const email = normalizeAccountEmailValue(item.email);
        const password = normalizeAccountPasswordValue(item.password);
        const totp = normalizeAccountTotpValue(item.totp);
        const rt = normalizeAccountRtValue(item.rt);
        if (!email && !password && !totp && !rt) continue;
        const rawId = stripAccountNullChars(item.id).trim().slice(0, 64);
        if (rawId) reservedExplicitIds.add(rawId);
        survivingRaw.push(item);
    }
    const usedIds = new Set();
    const entries = [];
    for (let i = 0; i < survivingRaw.length; i += 1) {
        const normalized = normalizeProfileAccountEntry(survivingRaw[i], i, usedIds, reservedExplicitIds);
        if (normalized) entries.push(normalized);
    }
    return entries;
}

export function normalizeProfileAccountFields(incoming, existing = null) {
    const src = isPlainObject(incoming) ? incoming : {};
    if (Array.isArray(src.account_entries)) {
        const entries = normalizeProfileAccountEntries(src.account_entries);
        const first = entries[0] || null;
        return {
            account_email: first ? first.email : '',
            account_password: first ? first.password : '',
            account_totp: first ? first.totp : '',
            account_rt: first ? first.rt : '',
            account_entries: entries
        };
    }

    const existingNorm = isPlainObject(existing) ? normalizeProfileAccountFields(existing, null) : null;
    const existingEntries = existingNorm ? existingNorm.account_entries : [];

    const accountEmail = src.account_email !== undefined
        ? normalizeAccountEmailValue(src.account_email)
        : (existingNorm ? existingNorm.account_email : '');
    const accountPassword = src.account_password !== undefined
        ? normalizeAccountPasswordValue(src.account_password)
        : (existingNorm ? existingNorm.account_password : '');
    const accountTotp = src.account_totp !== undefined
        ? normalizeAccountTotpValue(src.account_totp)
        : (existingNorm ? existingNorm.account_totp : '');
    const accountRt = src.account_rt !== undefined
        ? normalizeAccountRtValue(src.account_rt)
        : (existingNorm ? existingNorm.account_rt : '');

    if (accountEmail || accountPassword || accountTotp || accountRt) {
        const tailEntries = existingEntries.slice(1).map((e) => ({ ...e }));
        const tailIds = new Set(tailEntries.map((e) => e.id));
        let headId = stripAccountNullChars(existingEntries[0]?.id).trim().slice(0, 64) || 'primary';
        if (tailIds.has(headId)) {
            headId = `acct-${crypto.randomBytes(4).toString('hex')}`;
        }
        const headPlatform = normalizeAccountPlatformValue(existingEntries[0]?.platform ?? '');
        const headEntry = {
            id: headId,
            platform: headPlatform,
            email: accountEmail,
            password: accountPassword,
            totp: accountTotp,
            rt: accountRt
        };
        return {
            account_email: accountEmail,
            account_password: accountPassword,
            account_totp: accountTotp,
            account_rt: accountRt,
            account_entries: [headEntry, ...tailEntries]
        };
    }

    const remainingEntries = existingEntries.length > 1
        ? existingEntries.slice(1).map((e) => ({ ...e }))
        : [];
    const first = remainingEntries[0] || null;
    return {
        account_email: first ? first.email : '',
        account_password: first ? first.password : '',
        account_totp: first ? first.totp : '',
        account_rt: first ? first.rt : '',
        account_entries: remainingEntries
    };
}

export function extractPortableProfileMetadata(profile) {
    const normalizedAccounts = normalizeProfileAccountFields(profile);
    const metadata = {
        id: String(profile.id),
        name: profile.name ?? '',
        notes: profile.notes ?? '',
        status: profile.status ?? '',
        tags: Array.isArray(profile.tags) ? structuredClone(profile.tags) : [],
        persona_id: profile.persona_id ?? null,
        overrides: isPlainObject(profile.overrides) ? structuredClone(profile.overrides) : {},
        fp_seed: Number.isFinite(Number(profile.fp_seed)) && Number(profile.fp_seed) > 0
            ? Number(profile.fp_seed)
            : seedFromId(profile.id),
        timezone: profile.timezone ?? null,
        languages: Array.isArray(profile.languages) && profile.languages.length > 0
            ? structuredClone(profile.languages)
            : null,
        start_urls: Array.isArray(profile.start_urls) ? structuredClone(profile.start_urls) : [],
        blocklists: Array.isArray(profile.blocklists) ? structuredClone(profile.blocklists) : [],
        account_email: normalizedAccounts.account_email,
        account_password: normalizedAccounts.account_password,
        account_totp: normalizedAccounts.account_totp,
        account_rt: normalizedAccounts.account_rt,
        account_entries: structuredClone(normalizedAccounts.account_entries),
        network: isPlainObject(profile.network) ? structuredClone(profile.network) : null,
        serial_number: Number.isInteger(profile.serial_number) && profile.serial_number > 0
            ? profile.serial_number
            : null,
        created_at: profile.created_at ?? null,
        updated_at: profile.updated_at ?? null,
        project_id: profile.project_id ?? null
    };
    if (profile.allow_no_proxy !== undefined) {
        metadata.allow_no_proxy = Boolean(profile.allow_no_proxy);
    }
    return metadata;
}

export function computePortableProfileMetadataDigest(profile) {
    const portable = extractPortableProfileMetadata(profile);
    return crypto.createHash('sha256').update(JSON.stringify(portable)).digest('hex');
}

function buildTarExcludeArgs() {
    const args = [];
    for (const pattern of SYNC_EXCLUDED_PATTERNS) {
        args.push(`--exclude=${pattern}`);
        args.push(`--exclude=./${pattern}`);
        args.push(`--exclude=./${pattern}/*`);
        args.push(`--exclude=*/${pattern}`);
        args.push(`--exclude=*/${pattern}/*`);
    }
    return args;
}

export function detectArchiveCodecFromMagic(buf) {
    if (!Buffer.isBuffer(buf) || buf.length < 2) {
        throw new ProfileSyncError(400, '同步包体积过小或已损坏', 'archive_corrupt');
    }
    if (buf.length >= 4 && buf[0] === 0x28 && buf[1] === 0xb5 && buf[2] === 0x2f && buf[3] === 0xfd) {
        return SYNC_ARCHIVE_CODEC_ZSTD;
    }
    if (buf[0] === 0x1f && buf[1] === 0x8b) {
        return SYNC_ARCHIVE_CODEC_GZIP;
    }
    throw new ProfileSyncError(400, '同步包压缩格式无效（仅支持 Zstd tar.zst 或 Gzip tar.gz）', 'archive_corrupt');
}

function createArchiveDecompressor(codec, { dict = null } = {}) {
    if (codec === SYNC_ARCHIVE_CODEC_ZSTD) {
        return createSyncZstdDecompressStream({ dict, windowLogMax: ZSTD_SYNC_WINDOW_LOG });
    }
    if (codec === SYNC_ARCHIVE_CODEC_GZIP) {
        return zlib.createGunzip();
    }
    throw new ProfileSyncError(400, `不支持的同步包压缩格式: ${String(codec)}`, 'archive_corrupt');
}

function createArchiveCompressor(codec, { dict = null, level = ZSTD_SYNC_COMPRESSION_LEVEL, windowLog = ZSTD_SYNC_WINDOW_LOG, ldm = true } = {}) {
    if (codec === SYNC_ARCHIVE_CODEC_ZSTD) {
        return createSyncZstdCompressStream({ dict, level, windowLog, ldm });
    }
    if (codec === SYNC_ARCHIVE_CODEC_GZIP) {
        return zlib.createGzip();
    }
    throw new ProfileSyncError(400, `不支持的归档压缩格式: ${String(codec)}`, 'invalid_archive_codec');
}

async function packProfileDirToArchive(profileDir, archivePath, codec) {
    return new Promise((resolve, reject) => {
        const tarArgs = [
            '-cf',
            '-',
            ...buildTarExcludeArgs(),
            '-C',
            profileDir,
            '.'
        ];
        const tarProc = spawn('tar', tarArgs, {
            env: { ...process.env, COPYFILE_DISABLE: '1' },
            stdio: ['ignore', 'pipe', 'pipe']
        });

        let compressor;
        try {
            compressor = createArchiveCompressor(codec);
        } catch (err) {
            try { tarProc.kill('SIGKILL'); } catch {}
            reject(err);
            return;
        }

        const outStream = fs.createWriteStream(archivePath, { mode: 0o600 });
        const stderrChunks = [];
        let rawTarBytes = 0;
        let compressedBytes = 0;
        let settled = false;
        let tarClosed = false;
        let tarExitCode = null;
        let tarExitSignal = null;
        let outFinished = false;

        const fail = (err) => {
            if (settled) return;
            settled = true;
            try { tarProc.kill('SIGKILL'); } catch {}
            try { compressor.destroy(); } catch {}
            try { outStream.destroy(); } catch {}
            reject(err);
        };

        const maybeFinish = () => {
            if (settled || !tarClosed || !outFinished) return;
            if (tarExitCode !== 0 || tarExitSignal) {
                const stderrText = Buffer.concat(stderrChunks).toString('utf8').trim();
                fail(new ProfileSyncError(
                    500,
                    `打包浏览器环境目录失败 (exit=${tarExitCode ?? tarExitSignal}): ${stderrText || 'tar error'}`,
                    'archive_pack_failed'
                ));
                return;
            }
            settled = true;
            resolve({ rawTarBytes, compressedBytes });
        };

        const rawCounter = new Transform({
            transform(chunk, _enc, cb) {
                rawTarBytes += chunk.length;
                cb(null, chunk);
            }
        });

        const compressedCounter = new Transform({
            transform(chunk, _enc, cb) {
                compressedBytes += chunk.length;
                if (compressedBytes > MAX_SYNC_BUNDLE_BYTES) {
                    cb(new ProfileSyncError(
                        413,
                        `环境数据包超过 ${Math.round(MAX_SYNC_BUNDLE_BYTES / (1024 * 1024))} MB 上限`,
                        'bundle_too_large'
                    ));
                    return;
                }
                cb(null, chunk);
            }
        });

        tarProc.stderr.on('data', (c) => {
            if (stderrChunks.length < 64) stderrChunks.push(c);
        });
        tarProc.on('error', (err) => {
            fail(new ProfileSyncError(500, `启动 tar 打包进程失败: ${err?.message || err}`, 'archive_pack_failed'));
        });
        tarProc.on('close', (code, signal) => {
            tarClosed = true;
            tarExitCode = code;
            tarExitSignal = signal;
            maybeFinish();
        });

        rawCounter.on('error', fail);
        compressor.on('error', (err) => {
            fail(new ProfileSyncError(500, `压缩环境同步包失败: ${err?.message || err}`, 'archive_pack_failed'));
        });
        compressedCounter.on('error', fail);
        outStream.on('error', (err) => {
            fail(new ProfileSyncError(500, `写入临时同步包失败: ${err?.message || err}`, 'archive_pack_failed'));
        });
        outStream.on('finish', () => {
            outFinished = true;
            maybeFinish();
        });

        tarProc.stdout.pipe(rawCounter).pipe(compressor).pipe(compressedCounter).pipe(outStream);
    });
}

async function extractZstdTarArchive(archivePath, stagingDir) {
    return new Promise((resolve, reject) => {
        const tarProc = spawn('tar', ['-xf', '-', '-C', stagingDir, '--no-same-owner'], {
            stdio: ['pipe', 'ignore', 'pipe']
        });
        const fileStream = fs.createReadStream(archivePath);
        const decompressor = createSyncZstdDecompressStream({ windowLogMax: ZSTD_SYNC_WINDOW_LOG });
        const stderrChunks = [];

        let settled = false;
        let tarClosed = false;
        let tarExitCode = null;
        let tarExitSignal = null;
        let decompressorEnded = false;

        const fail = (err) => {
            if (settled) return;
            settled = true;
            try { fileStream.destroy(); } catch {}
            try { decompressor.destroy(); } catch {}
            try { tarProc.kill('SIGKILL'); } catch {}
            reject(err);
        };

        const maybeFinish = () => {
            if (settled || !tarClosed) return;
            if (tarExitCode !== 0 || tarExitSignal) {
                const stderrText = Buffer.concat(stderrChunks).toString('utf8').trim();
                fail(new ProfileSyncError(
                    400,
                    `解压 Zstd 同步包失败 (exit=${tarExitCode ?? tarExitSignal}): ${stderrText || 'tar extract error'}`,
                    'archive_corrupt'
                ));
                return;
            }
            if (!decompressorEnded) {
                // tar may exit cleanly right after reading the two 512B EOF blocks
                try { fileStream.destroy(); } catch {}
                try { decompressor.destroy(); } catch {}
            }
            settled = true;
            resolve();
        };

        tarProc.stderr.on('data', (c) => {
            if (stderrChunks.length < 64) stderrChunks.push(c);
        });
        tarProc.on('error', (err) => {
            fail(new ProfileSyncError(500, `启动 tar 解压进程失败: ${err?.message || err}`, 'archive_extract_failed'));
        });
        tarProc.stdin.on('error', (err) => {
            if (err?.code === 'EPIPE' || err?.code === 'ERR_STREAM_DESTROYED') {
                // Ignore EPIPE when tar already finished reading EOF blocks; exit code decides success
                return;
            }
            fail(new ProfileSyncError(400, `写入 tar 解压流失败: ${err?.message || err}`, 'archive_corrupt'));
        });
        tarProc.on('close', (code, signal) => {
            tarClosed = true;
            tarExitCode = code;
            tarExitSignal = signal;
            maybeFinish();
        });

        fileStream.on('error', (err) => {
            if (settled) return;
            fail(new ProfileSyncError(400, `读取同步包失败: ${err?.message || err}`, 'archive_corrupt'));
        });
        decompressor.on('error', (err) => {
            if (settled) return;
            fail(new ProfileSyncError(400, `Zstd 解压失败: ${err?.message || err}`, 'archive_corrupt'));
        });
        decompressor.on('end', () => {
            decompressorEnded = true;
        });

        fileStream.pipe(decompressor).pipe(tarProc.stdin);
    });
}

function validateArchiveEntryPath(rawPath) {
    const entry = String(rawPath ?? '').replace(/\r$/, '');
    if (!entry) return;
    if (entry.includes('\0')) {
        throw new ProfileSyncError(400, '安全拒绝：同步包路径包含非法空字符', 'archive_invalid_path');
    }
    if (entry.includes('\\')) {
        throw new ProfileSyncError(400, `安全拒绝：同步包路径包含反斜杠 (${entry.slice(0, 120)})`, 'archive_invalid_path');
    }
    if (entry.startsWith('/') || /^[A-Za-z]:/.test(entry)) {
        throw new ProfileSyncError(400, `安全拒绝：同步包不允许包含绝对路径 (${entry.slice(0, 120)})`, 'archive_absolute_path');
    }
    let normalized = entry;
    while (normalized.startsWith('./')) normalized = normalized.slice(2);
    normalized = normalized.replace(/\/+$/, '');
    if (!normalized || normalized === '.') return;

    const segments = normalized.split('/');
    if (segments.some((seg) => seg === '..')) {
        throw new ProfileSyncError(400, `安全拒绝：同步包包含路径穿越 (${entry.slice(0, 120)})`, 'archive_path_traversal');
    }

    const virtualRoot = '/camoufox-sync-sandbox';
    const resolved = path.posix.resolve(virtualRoot, normalized);
    if (resolved !== virtualRoot && !resolved.startsWith(`${virtualRoot}/`)) {
        throw new ProfileSyncError(400, `安全拒绝：同步包路径越界 (${entry.slice(0, 120)})`, 'archive_path_traversal');
    }
}

function parseTarSizeField(header) {
    const firstByte = header[124];
    if ((firstByte & 0x80) !== 0) {
        // GNU base-256 size encoding
        let value = 0n;
        for (let i = 124; i < 136; i += 1) {
            const byte = i === 124 ? (header[i] & 0x7f) : header[i];
            value = (value << 8n) | BigInt(byte);
        }
        if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
            throw new ProfileSyncError(400, '安全拒绝：同步包内文件尺寸异常', 'archive_too_large');
        }
        return Number(value);
    }
    const raw = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim();
    if (!raw) return 0;
    if (!/^[0-7]+$/.test(raw)) {
        throw new ProfileSyncError(400, '同步包 tar 头尺寸字段无效', 'archive_corrupt');
    }
    return Number.parseInt(raw, 8);
}

function readCString(buf, start, end) {
    const slice = buf.subarray(start, end);
    const nul = slice.indexOf(0);
    return (nul >= 0 ? slice.subarray(0, nul) : slice).toString('utf8');
}

function parsePaxRecords(payloadBuf) {
    const records = {};
    const text = payloadBuf.toString('utf8');
    let offset = 0;
    while (offset < text.length) {
        const spaceIdx = text.indexOf(' ', offset);
        if (spaceIdx === -1) break;
        const len = Number.parseInt(text.slice(offset, spaceIdx), 10);
        if (!Number.isInteger(len) || len <= 0) break;
        const recordEnd = offset + len;
        const body = text.slice(spaceIdx + 1, Math.min(recordEnd, text.length)).replace(/\n$/, '');
        const eqIdx = body.indexOf('=');
        if (eqIdx > 0) {
            records[body.slice(0, eqIdx)] = body.slice(eqIdx + 1);
        }
        offset = recordEnd;
    }
    return records;
}

async function auditTarStreamHeaders(archivePath, codec = SYNC_ARCHIVE_CODEC_GZIP) {
    return new Promise((resolve, reject) => {
        const fileStream = fs.createReadStream(archivePath);
        let decompressor;
        try {
            decompressor = createArchiveDecompressor(codec);
        } catch (err) {
            fileStream.destroy();
            reject(err);
            return;
        }

        let pending = Buffer.alloc(0);
        let skipBytes = 0;
        let captureType = null; // 'x' | 'L' | null
        let captureTargetSize = 0;
        let captureChunks = [];
        let captureRemaining = 0;
        let entryCount = 0;
        let totalUncompressed = 0;
        let rawTarBytes = 0;
        let finished = false;
        let sawZeroBlocks = 0;

        const fail = (err) => {
            if (finished) return;
            finished = true;
            fileStream.destroy();
            decompressor.destroy();
            reject(err);
        };

        const processBuffer = () => {
            while (!finished) {
                if (captureRemaining > 0) {
                    if (pending.length === 0) return;
                    const take = Math.min(pending.length, captureRemaining);
                    captureChunks.push(pending.subarray(0, take));
                    pending = pending.subarray(take);
                    captureRemaining -= take;
                    if (captureRemaining === 0) {
                        const rawPayload = Buffer.concat(captureChunks).subarray(0, captureTargetSize);
                        captureChunks = [];
                        const kind = captureType;
                        captureType = null;
                        captureTargetSize = 0;
                        if (kind === 'x') {
                            const pax = parsePaxRecords(rawPayload);
                            if (pax.linkpath !== undefined) {
                                fail(new ProfileSyncError(400, '安全拒绝：同步包 PAX 头包含链接路径', 'archive_symlink_rejected'));
                                return;
                            }
                            if (pax.path !== undefined) {
                                validateArchiveEntryPath(pax.path);
                            }
                        } else if (kind === 'L') {
                            const longName = readCString(rawPayload, 0, rawPayload.length);
                            validateArchiveEntryPath(longName);
                        }
                    }
                    continue;
                }

                if (skipBytes > 0) {
                    if (pending.length === 0) return;
                    const drop = Math.min(pending.length, skipBytes);
                    pending = pending.subarray(drop);
                    skipBytes -= drop;
                    continue;
                }

                if (pending.length < 512) return;
                const header = pending.subarray(0, 512);
                pending = pending.subarray(512);

                let allZero = true;
                for (let i = 0; i < 512; i += 1) {
                    if (header[i] !== 0) {
                        allZero = false;
                        break;
                    }
                }
                if (allZero) {
                    sawZeroBlocks += 1;
                    if (sawZeroBlocks >= 2) {
                        finished = true;
                        fileStream.destroy();
                        decompressor.destroy();
                        resolve({ entryCount, totalUncompressed, rawTarBytes });
                        return;
                    }
                    continue;
                }
                sawZeroBlocks = 0;

                const typeFlag = String.fromCharCode(header[156]);
                if (typeFlag === '2') {
                    fail(new ProfileSyncError(400, '安全拒绝：同步包不允许包含软链接 (symlink)', 'archive_symlink_rejected'));
                    return;
                }
                if (typeFlag === '1' || typeFlag === 'K') {
                    fail(new ProfileSyncError(400, '安全拒绝：同步包不允许包含硬链接 (hardlink)', 'archive_hardlink_rejected'));
                    return;
                }
                if (!ALLOWED_TAR_TYPEFLAGS.has(typeFlag)) {
                    fail(new ProfileSyncError(400, `安全拒绝：同步包包含不支持的文件类型 (${typeFlag})`, 'archive_unsupported_entry'));
                    return;
                }

                const size = parseTarSizeField(header);
                const paddedSize = Math.ceil(size / 512) * 512;

                entryCount += 1;
                if (entryCount > MAX_SYNC_ARCHIVE_ENTRIES) {
                    fail(new ProfileSyncError(400, '安全拒绝：同步包内文件数量超过上限', 'archive_too_many_entries'));
                    return;
                }

                if (typeFlag === '0' || typeFlag === '\0' || typeFlag === '5') {
                    const name = readCString(header, 0, 100);
                    const magic = header.subarray(257, 263).toString('ascii');
                    const prefix = magic.startsWith('ustar') ? readCString(header, 345, 500) : '';
                    const fullName = prefix ? `${prefix}/${name}` : name;
                    validateArchiveEntryPath(fullName);

                    totalUncompressed += size;
                    if (totalUncompressed > MAX_SYNC_UNCOMPRESSED_BYTES) {
                        fail(new ProfileSyncError(413, '安全拒绝：同步包解压后体积超过安全上限', 'archive_uncompressed_limit'));
                        return;
                    }
                    skipBytes = paddedSize;
                } else if (typeFlag === 'x' || typeFlag === 'L') {
                    if (paddedSize > 1024 * 1024) {
                        fail(new ProfileSyncError(400, '安全拒绝：同步包扩展头体积异常', 'archive_corrupt'));
                        return;
                    }
                    captureType = typeFlag;
                    captureTargetSize = size;
                    captureRemaining = paddedSize;
                    captureChunks = [];
                } else {
                    // Global PAX header ('g')
                    skipBytes = paddedSize;
                }
            }
        };

        decompressor.on('data', (chunk) => {
            if (finished) return;
            try {
                rawTarBytes += chunk.length;
                if (rawTarBytes > MAX_TAR_STREAM_RAW_BYTES) {
                    fail(new ProfileSyncError(413, '安全拒绝：同步包解压流体积超过安全上限', 'archive_uncompressed_limit'));
                    return;
                }
                pending = pending.length === 0 ? chunk : Buffer.concat([pending, chunk]);
                processBuffer();
            } catch (err) {
                fail(err);
            }
        });
        decompressor.on('end', () => {
            if (finished) return;
            finished = true;
            resolve({ entryCount, totalUncompressed, rawTarBytes });
        });
        decompressor.on('error', (err) => {
            fail(new ProfileSyncError(400, `同步包解压校验失败: ${err?.message || err}`, 'archive_corrupt'));
        });
        fileStream.on('error', (err) => {
            fail(new ProfileSyncError(400, `读取同步包失败: ${err?.message || err}`, 'archive_corrupt'));
        });

        fileStream.pipe(decompressor);
    });
}

async function inspectTarArchive(archivePath, codec = SYNC_ARCHIVE_CODEC_GZIP) {
    if (codec === SYNC_ARCHIVE_CODEC_ZSTD) {
        // Pure Node zlib.createZstdDecompress stream audit inspects every tar header,
        // PAX/GNU longname, entry count, and uncompressed cap with zero external zstd CLI dependency.
        return await auditTarStreamHeaders(archivePath, SYNC_ARCHIVE_CODEC_ZSTD);
    }

    // 1. Inspect via `tar -tzvf` to reject symlinks ('l'), hardlinks ('h'), and non-file/dir entries
    let verboseListing = '';
    try {
        const res = await execFileAsync('tar', ['-tzvf', archivePath], {
            encoding: 'utf8',
            maxBuffer: 32 * 1024 * 1024
        });
        verboseListing = res.stdout || '';
    } catch (err) {
        throw new ProfileSyncError(400, `同步包 tar 列表校验失败: ${err?.stderr?.trim() || err?.message || err}`, 'archive_corrupt');
    }

    const verboseLines = verboseListing.split('\n').filter((line) => line.length > 0);
    for (const line of verboseLines) {
        const typeChar = line[0];
        if (typeChar === 'l') {
            throw new ProfileSyncError(400, '安全拒绝：同步包不允许包含软链接 (symlink)', 'archive_symlink_rejected');
        }
        if (typeChar === 'h') {
            throw new ProfileSyncError(400, '安全拒绝：同步包不允许包含硬链接 (hardlink)', 'archive_hardlink_rejected');
        }
        if (typeChar !== '-' && typeChar !== 'd') {
            throw new ProfileSyncError(400, `安全拒绝：同步包包含不支持的文件类型 (${typeChar})`, 'archive_unsupported_entry');
        }
    }

    // 2. Inspect via `tar -tzf` to strictly validate every member path
    let nameListing = '';
    try {
        const res = await execFileAsync('tar', ['-tzf', archivePath], {
            encoding: 'utf8',
            maxBuffer: 32 * 1024 * 1024
        });
        nameListing = res.stdout || '';
    } catch (err) {
        throw new ProfileSyncError(400, `同步包路径列表读取失败: ${err?.stderr?.trim() || err?.message || err}`, 'archive_corrupt');
    }

    const rawNames = nameListing.split('\n').filter((line) => line.length > 0);
    for (const rawName of rawNames) {
        validateArchiveEntryPath(rawName);
    }

    // 3. Stream-audit raw tar headers to catch PAX/GNU tricks and tar bombs across GNU/BSD tar differences
    return await auditTarStreamHeaders(archivePath, SYNC_ARCHIVE_CODEC_GZIP);
}

function assertExtractedTreeSafe(rootDir) {
    const stack = [rootDir];
    while (stack.length > 0) {
        const current = stack.pop();
        const entries = fs.readdirSync(current, { withFileTypes: true });
        for (const entry of entries) {
            const fullPath = path.join(current, entry.name);
            const st = fs.lstatSync(fullPath);
            if (st.isSymbolicLink()) {
                throw new ProfileSyncError(400, '安全拒绝：解压产物包含软链接', 'archive_symlink_rejected');
            }
            if (st.isDirectory()) {
                stack.push(fullPath);
            } else if (st.isFile()) {
                if (st.nlink > 1) {
                    throw new ProfileSyncError(400, '安全拒绝：解压产物包含硬链接', 'archive_hardlink_rejected');
                }
            } else {
                throw new ProfileSyncError(400, '安全拒绝：解压产物包含非法特殊文件', 'archive_unsupported_entry');
            }
        }
    }
}

function rewriteClonedDiskProfileMetadata(stagingDir, targetId) {
    const metadataPath = path.join(stagingDir, 'profile.json');
    const st = fs.lstatSync(metadataPath, { throwIfNoEntry: false });
    if (!st || !st.isFile()) return;
    try {
        const parsed = JSON.parse(fs.readFileSync(metadataPath, 'utf8'));
        if (!isPlainObject(parsed)) return;
        let changed = false;
        if (parsed.id !== undefined && String(parsed.id) !== targetId) {
            parsed.id = targetId;
            changed = true;
        }
        if (parsed.profileId !== undefined && String(parsed.profileId) !== targetId) {
            parsed.profileId = targetId;
            changed = true;
        }
        if (changed) {
            fs.writeFileSync(metadataPath, JSON.stringify(parsed, null, 2) + '\n', { mode: 0o600 });
        }
    } catch {
        // Ignore non-standard profile.json payloads
    }
}

function verifyArchiveBufferIntegrity(archiveBuffer, bundle) {
    if (archiveBuffer.length === 0) {
        throw new ProfileSyncError(400, '同步包内容为空', 'invalid_archive');
    }
    if (archiveBuffer.length > MAX_SYNC_BUNDLE_BYTES) {
        throw new ProfileSyncError(413, `同步包体积超过 ${Math.round(MAX_SYNC_BUNDLE_BYTES / (1024 * 1024))} MB 限制`, 'bundle_too_large');
    }

    if (bundle.dataArchiveBytes !== undefined && bundle.dataArchiveBytes !== null) {
        const declared = Number(bundle.dataArchiveBytes);
        if (!Number.isSafeInteger(declared) || declared !== archiveBuffer.length) {
            throw new ProfileSyncError(400, '同步包字节长度与声明不符', 'archive_size_mismatch');
        }
    }

    const expectedSha = typeof bundle.dataArchiveSha256 === 'string'
        ? bundle.dataArchiveSha256.trim().toLowerCase()
        : '';
    if (!/^[a-f0-9]{64}$/.test(expectedSha)) {
        throw new ProfileSyncError(400, '缺少有效的同步包 SHA-256 校验值', 'archive_sha256_missing');
    }

    const actualSha = crypto.createHash('sha256').update(archiveBuffer).digest('hex');
    const match = crypto.timingSafeEqual(
        Buffer.from(actualSha, 'hex'),
        Buffer.from(expectedSha, 'hex')
    );
    if (!match) {
        throw new ProfileSyncError(400, '同步包 SHA-256 校验失败，数据可能已损坏或被篡改', 'archive_sha256_mismatch');
    }

    return archiveBuffer;
}

function decodeAndVerifyArchiveBuffer(bundle, suppliedArchiveBuffer = null) {
    if (suppliedArchiveBuffer !== null && suppliedArchiveBuffer !== undefined) {
        const buf = Buffer.isBuffer(suppliedArchiveBuffer)
            ? suppliedArchiveBuffer
            : (suppliedArchiveBuffer instanceof Uint8Array
                ? Buffer.from(suppliedArchiveBuffer.buffer, suppliedArchiveBuffer.byteOffset, suppliedArchiveBuffer.byteLength)
                : null);
        if (!buf) {
            throw new ProfileSyncError(400, '同步包二进制数据格式无效', 'invalid_archive');
        }
        return verifyArchiveBufferIntegrity(buf, bundle);
    }

    if (bundle.dataArchiveBase64 === null || bundle.dataArchiveBase64 === undefined) {
        return null;
    }
    if (typeof bundle.dataArchiveBase64 !== 'string') {
        throw new ProfileSyncError(400, '同步包 dataArchiveBase64 格式无效', 'invalid_archive');
    }
    const cleaned = bundle.dataArchiveBase64.replace(/\s+/g, '');
    if (!cleaned) {
        throw new ProfileSyncError(400, '同步包 dataArchiveBase64 为空', 'invalid_archive');
    }
    const estimatedBytes = Math.floor((cleaned.length * 3) / 4);
    if (estimatedBytes > MAX_SYNC_BUNDLE_BYTES + 4) {
        throw new ProfileSyncError(413, `同步包体积超过 ${Math.round(MAX_SYNC_BUNDLE_BYTES / (1024 * 1024))} MB 限制`, 'bundle_too_large');
    }
    if (cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
        throw new ProfileSyncError(400, '同步包 dataArchiveBase64 编码非法', 'invalid_archive');
    }

    const archiveBuffer = Buffer.from(cleaned, 'base64');
    return verifyArchiveBufferIntegrity(archiveBuffer, bundle);
}

function resolveOrCreateProject(state, bundle, targetProjectId, { allowCreateProject = true, onCreated = null } = {}) {
    if (!Array.isArray(state.projects)) state.projects = [];

    if (typeof targetProjectId === 'string' && targetProjectId.trim()) {
        const direct = state.projects.find((p) => p && p.id === targetProjectId.trim());
        if (direct) return direct.id;
        if (!allowCreateProject) return null;
    }

    const incoming = isPlainObject(bundle.project) ? bundle.project : null;
    if (incoming) {
        const incomingId = typeof incoming.id === 'string' ? incoming.id.trim() : '';
        const incomingName = typeof incoming.name === 'string' ? incoming.name.trim() : '';

        if (incomingId) {
            const byId = state.projects.find((p) => p && p.id === incomingId);
            if (byId) return byId.id;
        }
        if (incomingName) {
            const exact = state.projects.find((p) => p && String(p.name || '').trim() === incomingName);
            if (exact) return exact.id;
            const ci = state.projects.find((p) => p && String(p.name || '').trim().toLowerCase() === incomingName.toLowerCase());
            if (ci) return ci.id;

            if (!allowCreateProject) return null;
            const newId = incomingId && !state.projects.some((p) => p && p.id === incomingId)
                ? incomingId
                : crypto.randomUUID();
            const created = { id: newId, name: incomingName, origin: 'local' };
            state.projects.push(created);
            if (typeof onCreated === 'function') onCreated(created);
            return created.id;
        }
    }

    const fallbackId = typeof bundle.profile?.project_id === 'string' ? bundle.profile.project_id.trim() : '';
    if (fallbackId) {
        const existing = state.projects.find((p) => p && p.id === fallbackId);
        if (existing) return existing.id;
    }

    return null;
}

function resolveOrCreateProxy(state, bundleProxy, { allowCreateProxy = true, onCreated = null } = {}) {
    if (!Array.isArray(state.proxies)) state.proxies = [];
    if (!isPlainObject(bundleProxy)) return null;

    const incomingId = typeof bundleProxy.id === 'string' ? bundleProxy.id.trim() : '';
    const hasEndpoint = Boolean(String(bundleProxy.host || '').trim() && Number(bundleProxy.port) > 0);
    const byId = incomingId ? state.proxies.find((px) => px && px.id === incomingId) : null;

    if (byId) {
        if (!allowCreateProxy) return byId.id;
        if (!hasEndpoint || proxyEndpointMatches(byId, bundleProxy)) {
            return byId.id;
        }
        // ID collides with a different proxy endpoint: fall through to endpoint dedup or fresh UUID insert
    }

    if (hasEndpoint) {
        const byEndpoint = state.proxies.find((px) => px && proxyEndpointMatches(px, bundleProxy));
        if (byEndpoint) return byEndpoint.id;
    }

    if (!allowCreateProxy) {
        throw new ProfileSyncError(400, '同步包引用的代理不存在于服务器代理池中', 'proxy_not_found');
    }

    const newId = incomingId && !byId ? incomingId : crypto.randomUUID();
    const kind = normalizeProxyKind(bundleProxy.kind || 'http');
    const host = String(bundleProxy.host || '').trim();
    const port = Number(bundleProxy.port) || 0;
    const record = {
        ...structuredClone(bundleProxy),
        id: newId,
        name: String(bundleProxy.name || '').trim() || (host && port ? `${host}:${port}` : `Proxy ${state.proxies.length + 1}`),
        kind,
        host,
        port,
        username: bundleProxy.username ?? null,
        password: bundleProxy.password ?? null,
        last_country: bundleProxy.last_country ?? null,
        last_ip: bundleProxy.last_ip ?? null,
        last_timezone: bundleProxy.last_timezone ?? null,
        last_lat: bundleProxy.last_lat ?? null,
        last_lon: bundleProxy.last_lon ?? null,
        rotate_url: bundleProxy.rotate_url ?? null,
        checker_url: bundleProxy.checker_url ?? null
    };
    state.proxies.unshift(record);
    if (typeof onCreated === 'function') onCreated(record);
    return record.id;
}

const stateCommitQueues = new WeakMap();

async function withStateCommitLock(state, fn) {
    if (!state || typeof state !== 'object') {
        return await fn();
    }
    const prev = stateCommitQueues.get(state) || Promise.resolve();
    let release;
    const gate = new Promise((resolve) => {
        release = resolve;
    });
    const tail = prev.then(() => gate, () => gate);
    stateCommitQueues.set(state, tail);
    await prev.catch(() => {});
    try {
        return await fn();
    } finally {
        if (stateCommitQueues.get(state) === tail) {
            stateCommitQueues.delete(state);
        }
        release();
    }
}

/**
 * Export a single Camoufox profile (metadata + resolved project/proxy + filtered .tar.zst/.tar.gz data dir)
 * into a portable `camoufox-profile-sync-v1` bundle.
 */
const EXCLUDED_DIGEST_EXACT_NAMES = new Set(SYNC_EXCLUDED_PATTERNS.filter((p) => !p.includes('/') && !p.includes('*')));
const EXCLUDED_DIGEST_REL_PREFIXES = SYNC_EXCLUDED_PATTERNS.filter((p) => p.includes('/') && !p.includes('*'));

function isExcludedDigestEntry(relPosix, entryName) {
    if (EXCLUDED_DIGEST_EXACT_NAMES.has(entryName)) return true;
    if (entryName.endsWith('.tmp')) return true;
    for (const pref of EXCLUDED_DIGEST_REL_PREFIXES) {
        if (relPosix === pref || relPosix.startsWith(`${pref}/`)) return true;
    }
    return false;
}

function hashFileStreamInto(filePath, hash) {
    return new Promise((resolve, reject) => {
        const stream = fs.createReadStream(filePath, { highWaterMark: 256 * 1024 });
        stream.on('data', (chunk) => hash.update(chunk));
        stream.on('end', resolve);
        stream.on('error', reject);
    });
}

/**
 * Compute a cross-platform (macOS <-> Linux) deterministic SHA-256 content digest
 * of all non-excluded files in a profile directory, ignoring tar headers, mtimes, uids/gids, and locks.
 * Returns '' if the directory is missing, empty, or any file fails to read.
 */
export async function computeProfileDirContentDigestAsync(profileDir) {
    if (!profileDir || !fs.existsSync(profileDir)) return '';
    const files = [];
    const walk = async (absDir, relPrefix) => {
        let entries;
        try {
            entries = await fs.promises.readdir(absDir, { withFileTypes: true });
        } catch {
            throw new Error('readdir_failed');
        }
        entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        for (const ent of entries) {
            const relPosix = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
            if (isExcludedDigestEntry(relPosix, ent.name)) continue;
            const full = path.join(absDir, ent.name);
            let st;
            try {
                st = await fs.promises.lstat(full);
            } catch {
                throw new Error('lstat_failed');
            }
            if (st.isSymbolicLink()) continue;
            if (st.isDirectory()) {
                await walk(full, relPosix);
            } else if (st.isFile()) {
                files.push({ relPosix, full, size: st.size });
            }
        }
    };
    try {
        await walk(profileDir, '');
        if (files.length === 0) return '';
        const h = crypto.createHash('sha256');
        for (const f of files) {
            h.update(f.relPosix);
            h.update('\0');
            h.update(String(f.size));
            h.update('\0');
            await hashFileStreamInto(f.full, h);
            h.update('\0');
        }
        return h.digest('hex');
    } catch {
        return '';
    }
}

export async function exportProfileSyncBundle({
    state,
    profileId,
    resolveProfileDir,
    isProfileRunning,
    archiveCodec = DEFAULT_SYNC_ARCHIVE_CODEC,
    includeBase64 = undefined,
    returnBinaryBuffer = false,
    clientContentDigest = '',
    metadataOnly = false
} = {}) {
    if (!isPlainObject(state) || !Array.isArray(state.profiles)) {
        throw new ProfileSyncError(404, '未找到指定的浏览器环境', 'profile_not_found');
    }
    const normalizedCodec = String(archiveCodec || DEFAULT_SYNC_ARCHIVE_CODEC).trim().toLowerCase();
    if (normalizedCodec !== SYNC_ARCHIVE_CODEC_ZSTD && normalizedCodec !== SYNC_ARCHIVE_CODEC_GZIP) {
        throw new ProfileSyncError(400, `不支持的归档压缩格式: ${String(archiveCodec)}`, 'invalid_archive_codec');
    }
    const shouldIncludeBase64 = includeBase64 === undefined
        ? !returnBinaryBuffer
        : Boolean(includeBase64);

    const id = typeof profileId === 'string' ? profileId.trim() : '';
    const profile = id ? state.profiles.find((p) => p && p.id === id) : null;
    if (!profile) {
        throw new ProfileSyncError(404, '未找到指定的浏览器环境', 'profile_not_found');
    }

    if (typeof isProfileRunning === 'function' && await Promise.resolve(isProfileRunning(id))) {
        throw new ProfileSyncError(409, '请先关闭该浏览器环境再同步', 'profile_running');
    }

    const portableProfile = extractPortableProfileMetadata(profile);

    const matchedProject = profile.project_id && Array.isArray(state.projects)
        ? state.projects.find((proj) => proj && proj.id === profile.project_id)
        : null;
    const resolvedProject = matchedProject
        ? { id: matchedProject.id, name: matchedProject.name }
        : null;

    const matchedProxy = profile.proxy_id && Array.isArray(state.proxies)
        ? state.proxies.find((px) => px && px.id === profile.proxy_id)
        : null;
    const resolvedProxy = matchedProxy ? structuredClone(matchedProxy) : null;

    let dataArchiveCodec = null;
    let dataArchiveRawBytes = 0;
    let dataArchiveBase64 = null;
    let dataArchiveSha256 = null;
    let dataArchiveBytes = 0;
    let dataContentDigest = null;
    let archiveUnchanged = false;
    let archiveBuffer = null;

    const cleanClientDigest = String(clientContentDigest || '').trim().toLowerCase();
    const rawProfileDir = typeof resolveProfileDir === 'function'
        ? await Promise.resolve(resolveProfileDir(profile))
        : null;

    if (rawProfileDir) {
        const profileDir = path.resolve(String(rawProfileDir));
        const st = fs.lstatSync(profileDir, { throwIfNoEntry: false });
        if (st) {
            if (st.isSymbolicLink() || !st.isDirectory()) {
                throw new ProfileSyncError(400, '环境数据目录不是有效的独立目录', 'invalid_profile_dir');
            }
            const computedDigest = await computeProfileDirContentDigestAsync(profileDir);
            if (computedDigest) {
                dataContentDigest = computedDigest;
            }
            if (metadataOnly || (/^[0-9a-f]{64}$/.test(cleanClientDigest) && dataContentDigest && cleanClientDigest === dataContentDigest)) {
                // Metadata-only check or content digest matches client's local dir byte-for-byte: skip tar + zstd completely!
                archiveUnchanged = true;
            } else {
                const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-sync-export-'));
                try {
                    try { fs.chmodSync(tmpDir, 0o700); } catch {}
                    const tarExt = normalizedCodec === SYNC_ARCHIVE_CODEC_ZSTD ? 'tar.zst' : 'tar.gz';
                    const tarPath = path.join(tmpDir, `profile-data.${tarExt}`);
                    const packed = await packProfileDirToArchive(profileDir, tarPath, normalizedCodec);

                    const tarStat = fs.statSync(tarPath);
                    if (tarStat.size > MAX_SYNC_BUNDLE_BYTES) {
                        throw new ProfileSyncError(
                            413,
                            `环境数据包超过 ${Math.round(MAX_SYNC_BUNDLE_BYTES / (1024 * 1024))} MB 上限`,
                            'bundle_too_large'
                        );
                    }

                    archiveBuffer = fs.readFileSync(tarPath);
                    dataArchiveCodec = normalizedCodec;
                    dataArchiveRawBytes = packed.rawTarBytes;
                    dataArchiveBytes = archiveBuffer.length;
                    dataArchiveSha256 = crypto.createHash('sha256').update(archiveBuffer).digest('hex');
                    if (shouldIncludeBase64) {
                        dataArchiveBase64 = archiveBuffer.toString('base64');
                    }
                } finally {
                    fs.rmSync(tmpDir, { recursive: true, force: true });
                }
            }
        }
    }

    const bundle = {
        format: PROFILE_SYNC_FORMAT,
        exportedAt: new Date().toISOString(),
        profile: portableProfile,
        project: resolvedProject,
        proxy: resolvedProxy,
        dataContentDigest,
        archiveUnchanged,
        dataArchiveCodec,
        dataArchiveRawBytes,
        dataArchiveBase64,
        dataArchiveSha256,
        dataArchiveBytes
    };

    if (returnBinaryBuffer) {
        // Non-enumerable so JSON.stringify(bundle) never serializes raw binary bytes
        Object.defineProperty(bundle, 'archiveBuffer', {
            value: archiveBuffer,
            enumerable: false,
            configurable: true,
            writable: true
        });
    }

    return bundle;
}

/**
 * Inline single-pass Tar Security Gate Transform:
 * Audits every 512B tar header and PAX/GNU longname block BEFORE forwarding bytes
 * downstream to `tar -xf -`, so symlinks, hardlinks, path traversal, and zip/tar bombs
 * are rejected on the fly with zero intermediate archive file on disk.
 */
export function createTarSecurityAuditTransform() {
    let pending = Buffer.alloc(0);
    let passthroughDataBytes = 0;
    let captureType = null; // 'x' | 'g' | 'L' | null
    let captureHeaderBuf = null;
    let captureTargetSize = 0;
    let captureChunks = [];
    let captureRemaining = 0;
    let pendingOverridePath = null;
    let pendingOverrideSize = null;
    let entryCount = 0;
    let totalUncompressed = 0;
    let rawTarBytes = 0;
    let sawZeroBlocks = 0;
    let eofReached = false;

    const stream = new Transform({
        highWaterMark: 64 * 1024,
        transform(chunk, _enc, cb) {
            try {
                rawTarBytes += chunk.length;
                if (rawTarBytes > MAX_TAR_STREAM_RAW_BYTES) {
                    cb(new ProfileSyncError(413, '安全拒绝：同步包解压流体积超过安全上限', 'archive_uncompressed_limit'));
                    return;
                }
                if (eofReached) {
                    // Drain trailing tar block padding after two 512B zero EOF blocks without forwarding garbage
                    cb();
                    return;
                }
                pending = pending.length === 0 ? chunk : Buffer.concat([pending, chunk]);

                while (pending.length > 0 && !eofReached) {
                    if (captureRemaining > 0) {
                        const take = Math.min(pending.length, captureRemaining);
                        captureChunks.push(pending.subarray(0, take));
                        pending = pending.subarray(take);
                        captureRemaining -= take;
                        if (captureRemaining === 0) {
                            const fullExtData = Buffer.concat(captureChunks);
                            const rawPayload = fullExtData.subarray(0, captureTargetSize);
                            const hdrToPush = captureHeaderBuf;
                            const kind = captureType;
                            captureChunks = [];
                            captureHeaderBuf = null;
                            captureType = null;
                            captureTargetSize = 0;

                            if (kind === 'x') {
                                const pax = parsePaxRecords(rawPayload);
                                if (pax.linkpath !== undefined) {
                                    throw new ProfileSyncError(400, '安全拒绝：同步包 PAX 头包含链接路径', 'archive_symlink_rejected');
                                }
                                if (pax.path !== undefined) {
                                    validateArchiveEntryPath(pax.path);
                                    pendingOverridePath = pax.path;
                                }
                                if (pax.size !== undefined) {
                                    const paxSizeStr = String(pax.size).trim();
                                    if (!/^\d+$/.test(paxSizeStr)) {
                                        throw new ProfileSyncError(400, '安全拒绝：同步包 PAX size 字段无效', 'archive_corrupt');
                                    }
                                    const paxSizeNum = Number(paxSizeStr);
                                    if (!Number.isSafeInteger(paxSizeNum) || paxSizeNum < 0) {
                                        throw new ProfileSyncError(400, '安全拒绝：同步包 PAX size 超出安全整数范围', 'archive_corrupt');
                                    }
                                    if (paxSizeNum > MAX_SYNC_UNCOMPRESSED_BYTES) {
                                        throw new ProfileSyncError(413, '安全拒绝：同步包解压后体积超过安全上限', 'archive_uncompressed_limit');
                                    }
                                    pendingOverrideSize = paxSizeNum;
                                }
                            } else if (kind === 'g') {
                                const pax = parsePaxRecords(rawPayload);
                                if (pax.linkpath !== undefined) {
                                    throw new ProfileSyncError(400, '安全拒绝：同步包全局 PAX 头包含链接路径', 'archive_symlink_rejected');
                                }
                                if (pax.path !== undefined || pax.size !== undefined) {
                                    throw new ProfileSyncError(400, '安全拒绝：同步包全局 PAX 头不允许覆写 path 或 size', 'archive_unsupported_entry');
                                }
                            } else if (kind === 'L') {
                                const longName = readCString(rawPayload, 0, rawPayload.length);
                                validateArchiveEntryPath(longName);
                                pendingOverridePath = longName;
                            }
                            this.push(hdrToPush);
                            this.push(fullExtData);
                        }
                        continue;
                    }

                    if (passthroughDataBytes > 0) {
                        const take = Math.min(pending.length, passthroughDataBytes);
                        this.push(pending.subarray(0, take));
                        pending = pending.subarray(take);
                        passthroughDataBytes -= take;
                        continue;
                    }

                    if (pending.length < 512) break;
                    const header = Buffer.from(pending.subarray(0, 512));
                    pending = pending.subarray(512);

                    let allZero = true;
                    for (let i = 0; i < 512; i += 1) {
                        if (header[i] !== 0) {
                            allZero = false;
                            break;
                        }
                    }
                    if (allZero) {
                        if (pendingOverridePath !== null || pendingOverrideSize !== null) {
                            throw new ProfileSyncError(400, '同步包扩展头缺少对应的文件条目', 'archive_corrupt');
                        }
                        sawZeroBlocks += 1;
                        this.push(header);
                        if (sawZeroBlocks >= 2) {
                            eofReached = true;
                            pending = Buffer.alloc(0);
                            break;
                        }
                        continue;
                    }
                    sawZeroBlocks = 0;

                    const typeFlag = String.fromCharCode(header[156]);
                    if (typeFlag === '2') {
                        throw new ProfileSyncError(400, '安全拒绝：同步包不允许包含软链接 (symlink)', 'archive_symlink_rejected');
                    }
                    if (typeFlag === '1' || typeFlag === 'K') {
                        throw new ProfileSyncError(400, '安全拒绝：同步包不允许包含硬链接 (hardlink)', 'archive_hardlink_rejected');
                    }
                    if (!ALLOWED_TAR_TYPEFLAGS.has(typeFlag)) {
                        throw new ProfileSyncError(400, `安全拒绝：同步包包含不支持的文件类型 (${typeFlag})`, 'archive_unsupported_entry');
                    }

                    const headerSize = parseTarSizeField(header);

                    entryCount += 1;
                    if (entryCount > MAX_SYNC_ARCHIVE_ENTRIES) {
                        throw new ProfileSyncError(400, '安全拒绝：同步包内文件数量超过上限', 'archive_too_many_entries');
                    }

                    if (typeFlag === '0' || typeFlag === '\0' || typeFlag === '5') {
                        const name = readCString(header, 0, 100);
                        const magic = header.subarray(257, 263).toString('ascii');
                        const prefix = magic.startsWith('ustar') ? readCString(header, 345, 500) : '';
                        const fullName = prefix ? `${prefix}/${name}` : name;
                        const effectivePath = pendingOverridePath !== null ? pendingOverridePath : fullName;
                        const effectiveSize = pendingOverrideSize !== null ? pendingOverrideSize : headerSize;
                        const effectivePaddedSize = Math.ceil(effectiveSize / 512) * 512;
                        pendingOverridePath = null;
                        pendingOverrideSize = null;

                        validateArchiveEntryPath(effectivePath);

                        totalUncompressed += effectiveSize;
                        if (totalUncompressed > MAX_SYNC_UNCOMPRESSED_BYTES) {
                            throw new ProfileSyncError(413, '安全拒绝：同步包解压后体积超过安全上限', 'archive_uncompressed_limit');
                        }
                        this.push(header);
                        passthroughDataBytes = typeFlag === '5' ? 0 : effectivePaddedSize;
                    } else if (typeFlag === 'x' || typeFlag === 'g' || typeFlag === 'L') {
                        const extPaddedSize = Math.ceil(headerSize / 512) * 512;
                        if (extPaddedSize > 1024 * 1024) {
                            throw new ProfileSyncError(400, '安全拒绝：同步包扩展头体积异常', 'archive_corrupt');
                        }
                        if (extPaddedSize === 0) {
                            this.push(header);
                        } else {
                            captureHeaderBuf = header;
                            captureType = typeFlag;
                            captureTargetSize = headerSize;
                            captureRemaining = extPaddedSize;
                            captureChunks = [];
                        }
                    }
                }
                cb();
            } catch (err) {
                cb(err);
            }
        },
        flush(cb) {
            if (
                pendingOverridePath !== null
                || pendingOverrideSize !== null
                || (!eofReached && (pending.length > 0 || passthroughDataBytes > 0 || captureRemaining > 0))
            ) {
                cb(new ProfileSyncError(400, '同步包 tar 数据流不完整或提前截断', 'archive_corrupt'));
                return;
            }
            cb();
        }
    });

    stream.getAuditStats = () => ({ entryCount, totalUncompressed, rawTarBytes });
    return stream;
}

/**
 * Live zero-buffer streaming tar + Zstd (16 MiB dict + LDM) encoder for a browser profile directory.
 * Never writes a temporary .tar.zst file on disk and never loads the full archive into RAM.
 */
export function createProfileArchiveReadStream(
    profileDir,
    {
        codec = SYNC_ARCHIVE_CODEC_ZSTD,
        dict = null,
        level = ZSTD_SYNC_COMPRESSION_LEVEL,
        windowLog = ZSTD_SYNC_WINDOW_LOG,
        ldm = true
    } = {}
) {
    const tarArgs = [
        '-cf',
        '-',
        ...buildTarExcludeArgs(),
        '-C',
        profileDir,
        '.'
    ];
    const tarProc = spawn('tar', tarArgs, {
        env: { ...process.env, COPYFILE_DISABLE: '1' },
        stdio: ['ignore', 'pipe', 'pipe']
    });

    const compressor = createArchiveCompressor(codec, { dict, level, windowLog, ldm });
    const outStream = new PassThrough({ highWaterMark: 64 * 1024 });
    const compressedHasher = crypto.createHash('sha256');
    const stderrChunks = [];

    let rawTarBytes = 0;
    let compressedBytes = 0;
    let compressedSha256 = '';
    let settled = false;
    let tarClosed = false;
    let tarExitCode = null;
    let tarExitSignal = null;
    let outFinished = false;

    let resolveDone;
    let rejectDone;
    const donePromise = new Promise((resolve, reject) => {
        resolveDone = resolve;
        rejectDone = reject;
    });
    // Prevent unhandledRejection when caller only consumes stream errors
    donePromise.catch(() => {});

    const fail = (err) => {
        if (settled) return;
        settled = true;
        try { tarProc.kill('SIGKILL'); } catch {}
        try { compressor.destroy(); } catch {}
        if (!outStream.destroyed) {
            outStream.destroy(err);
        }
        rejectDone(err);
    };

    const maybeFinish = () => {
        if (settled || !tarClosed || !outFinished) return;
        if (tarExitCode !== 0 || tarExitSignal) {
            const stderrText = Buffer.concat(stderrChunks).toString('utf8').trim();
            fail(new ProfileSyncError(
                500,
                `流式打包浏览器环境失败 (exit=${tarExitCode ?? tarExitSignal}): ${stderrText || 'tar error'}`,
                'archive_pack_failed'
            ));
            return;
        }
        settled = true;
        resolveDone({ rawTarBytes, compressedBytes, compressedSha256 });
    };

    const rawCounter = new Transform({
        highWaterMark: 64 * 1024,
        transform(chunk, _enc, cb) {
            rawTarBytes += chunk.length;
            cb(null, chunk);
        }
    });

    const compressedGuard = new Transform({
        highWaterMark: 64 * 1024,
        transform(chunk, _enc, cb) {
            compressedBytes += chunk.length;
            if (compressedBytes > MAX_SYNC_BUNDLE_BYTES) {
                cb(new ProfileSyncError(
                    413,
                    `环境数据流超过 ${Math.round(MAX_SYNC_BUNDLE_BYTES / (1024 * 1024))} MB 上限`,
                    'bundle_too_large'
                ));
                return;
            }
            compressedHasher.update(chunk);
            cb(null, chunk);
        },
        flush(cb) {
            compressedSha256 = compressedHasher.digest('hex');
            cb();
        }
    });

    tarProc.stderr.on('data', (c) => {
        if (stderrChunks.length < 64) stderrChunks.push(c);
    });
    tarProc.on('error', (err) => {
        fail(new ProfileSyncError(500, `启动 tar 流式打包失败: ${err?.message || err}`, 'archive_pack_failed'));
    });
    tarProc.on('close', (code, signal) => {
        tarClosed = true;
        tarExitCode = code;
        tarExitSignal = signal;
        maybeFinish();
    });

    rawCounter.on('error', fail);
    compressor.on('error', (err) => {
        fail(new ProfileSyncError(500, `Zstd 流压缩失败: ${err?.message || err}`, 'archive_pack_failed'));
    });
    compressedGuard.on('error', fail);
    outStream.on('error', fail);
    outStream.on('close', () => {
        if (!settled && !outFinished) {
            try { tarProc.kill('SIGKILL'); } catch {}
            try { compressor.destroy(); } catch {}
        }
    });
    compressedGuard.on('end', () => {
        outFinished = true;
        maybeFinish();
    });

    tarProc.stdout.pipe(rawCounter).pipe(compressor).pipe(compressedGuard).pipe(outStream);

    return {
        stream: outStream,
        waitDone: () => donePromise,
        getStats: () => ({ rawTarBytes, compressedBytes, compressedSha256 }),
        abort: (reasonErr = null) => {
            fail(reasonErr || new ProfileSyncError(499, '环境流式打包已取消', 'sync_aborted'));
        }
    };
}

/**
 * Dynamic streaming export of a Camoufox profile: returns portable metadata immediately
 * plus a live Zstd (16 MiB dict + LDM) compressed stream without whole-package buffering.
 */
export async function exportProfileSyncStream({
    state,
    profileId,
    resolveProfileDir,
    isProfileRunning,
    archiveCodec = DEFAULT_SYNC_ARCHIVE_CODEC,
    clientContentDigest = '',
    metadataOnly = false,
    dict = null,
    dictSha256 = null,
    level = ZSTD_SYNC_COMPRESSION_LEVEL,
    windowLog = ZSTD_SYNC_WINDOW_LOG,
    ldm = true
} = {}) {
    if (!isPlainObject(state) || !Array.isArray(state.profiles)) {
        throw new ProfileSyncError(404, '未找到指定的浏览器环境', 'profile_not_found');
    }
    const normalizedCodec = String(archiveCodec || DEFAULT_SYNC_ARCHIVE_CODEC).trim().toLowerCase();
    if (normalizedCodec !== SYNC_ARCHIVE_CODEC_ZSTD && normalizedCodec !== SYNC_ARCHIVE_CODEC_GZIP) {
        throw new ProfileSyncError(400, `不支持的归档压缩格式: ${String(archiveCodec)}`, 'invalid_archive_codec');
    }

    const id = typeof profileId === 'string' ? profileId.trim() : '';
    const profile = id ? state.profiles.find((p) => p && p.id === id) : null;
    if (!profile) {
        throw new ProfileSyncError(404, '未找到指定的浏览器环境', 'profile_not_found');
    }
    if (typeof isProfileRunning === 'function' && await Promise.resolve(isProfileRunning(id))) {
        throw new ProfileSyncError(409, '请先关闭该浏览器环境再同步', 'profile_running');
    }

    const portableProfile = extractPortableProfileMetadata(profile);
    const matchedProject = profile.project_id && Array.isArray(state.projects)
        ? state.projects.find((proj) => proj && proj.id === profile.project_id)
        : null;
    const resolvedProject = matchedProject ? { id: matchedProject.id, name: matchedProject.name } : null;
    const matchedProxy = profile.proxy_id && Array.isArray(state.proxies)
        ? state.proxies.find((px) => px && px.id === profile.proxy_id)
        : null;
    const resolvedProxy = matchedProxy ? structuredClone(matchedProxy) : null;

    let dataContentDigest = null;
    let archiveUnchanged = false;
    let streamHandle = null;
    let hasDataStream = false;

    const cleanClientDigest = String(clientContentDigest || '').trim().toLowerCase();
    const rawProfileDir = typeof resolveProfileDir === 'function'
        ? await Promise.resolve(resolveProfileDir(profile))
        : null;

    if (rawProfileDir) {
        const profileDir = path.resolve(String(rawProfileDir));
        const st = fs.lstatSync(profileDir, { throwIfNoEntry: false });
        if (st) {
            if (st.isSymbolicLink() || !st.isDirectory()) {
                throw new ProfileSyncError(400, '环境数据目录不是有效的独立目录', 'invalid_profile_dir');
            }
            const computedDigest = await computeProfileDirContentDigestAsync(profileDir);
            if (computedDigest) {
                dataContentDigest = computedDigest;
            }
            if (metadataOnly || (/^[0-9a-f]{64}$/.test(cleanClientDigest) && dataContentDigest && cleanClientDigest === dataContentDigest)) {
                archiveUnchanged = true;
            } else if (computedDigest) {
                streamHandle = createProfileArchiveReadStream(profileDir, {
                    codec: normalizedCodec,
                    dict: normalizedCodec === SYNC_ARCHIVE_CODEC_ZSTD ? dict : null,
                    level,
                    windowLog,
                    ldm
                });
                hasDataStream = true;
            }
        }
    }

    const bundle = {
        format: PROFILE_SYNC_FORMAT,
        exportedAt: new Date().toISOString(),
        profile: portableProfile,
        project: resolvedProject,
        proxy: resolvedProxy,
        dataContentDigest,
        archiveUnchanged,
        dataArchiveCodec: hasDataStream ? normalizedCodec : null,
        dataArchiveDictSha256: (hasDataStream && normalizedCodec === SYNC_ARCHIVE_CODEC_ZSTD && dict && dictSha256) ? dictSha256 : null,
        dataArchiveLdm: Boolean(hasDataStream && normalizedCodec === SYNC_ARCHIVE_CODEC_ZSTD && ldm),
        dataArchiveRawBytes: 0,
        dataArchiveBase64: null,
        dataArchiveSha256: null,
        dataArchiveBytes: 0
    };

    const outStream = streamHandle ? streamHandle.stream : null;
    return {
        bundle,
        archiveUnchanged,
        hasDataStream,
        dictSha256: bundle.dataArchiveDictSha256,
        ldm: bundle.dataArchiveLdm,
        stream: outStream,
        archiveStream: outStream,
        waitArchiveDone: streamHandle ? streamHandle.waitDone : async () => ({ rawTarBytes: 0, compressedBytes: 0, compressedSha256: '' }),
        getArchiveStats: streamHandle ? streamHandle.getStats : () => ({ rawTarBytes: 0, compressedBytes: 0, compressedSha256: '' }),
        abortArchive: streamHandle ? streamHandle.abort : () => {}
    };
}

async function extractCompressedStreamToStagingDir(
    compressedStream,
    stagingDir,
    {
        codec = SYNC_ARCHIVE_CODEC_ZSTD,
        dict = null
    } = {}
) {
    return new Promise((resolve, reject) => {
        const tarProc = spawn('tar', ['-xf', '-', '-C', stagingDir, '--no-same-owner'], {
            stdio: ['pipe', 'ignore', 'pipe']
        });
        let decompressor;
        try {
            decompressor = createArchiveDecompressor(codec, { dict });
        } catch (err) {
            try { tarProc.kill('SIGKILL'); } catch {}
            reject(err);
            return;
        }
        const auditTransform = createTarSecurityAuditTransform();
        const compressedHasher = crypto.createHash('sha256');
        let compressedBytes = 0;
        let compressedSha256 = '';
        const stderrChunks = [];

        const compressedCounter = new Transform({
            highWaterMark: 64 * 1024,
            transform(chunk, _enc, cb) {
                compressedBytes += chunk.length;
                if (compressedBytes > MAX_SYNC_BUNDLE_BYTES) {
                    cb(new ProfileSyncError(
                        413,
                        `同步数据流超过 ${Math.round(MAX_SYNC_BUNDLE_BYTES / (1024 * 1024))} MB 上限`,
                        'bundle_too_large'
                    ));
                    return;
                }
                compressedHasher.update(chunk);
                cb(null, chunk);
            },
            flush(cb) {
                compressedSha256 = compressedHasher.digest('hex');
                cb();
            }
        });

        let settled = false;
        let tarClosed = false;
        let tarExitCode = null;
        let tarExitSignal = null;
        let compressedStreamEnded = Boolean(compressedStream?.readableEnded);
        let compressedEnded = false;
        let auditEnded = false;
        let pendingRejectErr = null;
        let killWaitTimer = null;
        let postTarDrainTimer = null;

        const clearTimers = () => {
            if (killWaitTimer) {
                clearTimeout(killWaitTimer);
                killWaitTimer = null;
            }
            if (postTarDrainTimer) {
                clearTimeout(postTarDrainTimer);
                postTarDrainTimer = null;
            }
        };

        const finalizeReject = (err) => {
            clearTimers();
            if (err instanceof ProfileSyncError) {
                reject(err);
            } else {
                reject(new ProfileSyncError(400, `流式解压校验失败: ${err?.message || err}`, 'archive_corrupt'));
            }
        };

        const fail = (err) => {
            if (settled) return;
            settled = true;
            pendingRejectErr = err;
            if (postTarDrainTimer) {
                clearTimeout(postTarDrainTimer);
                postTarDrainTimer = null;
            }
            try { compressedStream.destroy(); } catch {}
            try { compressedCounter.destroy(); } catch {}
            try { decompressor.destroy(); } catch {}
            try { auditTransform.destroy(); } catch {}
            try { tarProc.stdin.destroy(); } catch {}
            try { tarProc.kill('SIGKILL'); } catch {}
            if (tarClosed) {
                finalizeReject(err);
            } else {
                // Wait for tarProc to exit so it cannot write into stagingDir after finally rmSync
                killWaitTimer = setTimeout(() => {
                    killWaitTimer = null;
                    if (pendingRejectErr !== null) {
                        const e = pendingRejectErr;
                        pendingRejectErr = null;
                        finalizeReject(e);
                    }
                }, 1000);
                killWaitTimer.unref?.();
            }
        };

        const preErr = compressedStream?.__prematureError || compressedStream?.errored || null;
        if (preErr || (compressedStream?.destroyed && !compressedStream?.readableEnded)) {
            tarProc.on('close', () => {
                tarClosed = true;
                if (pendingRejectErr !== null) {
                    const e = pendingRejectErr;
                    pendingRejectErr = null;
                    finalizeReject(e);
                }
            });
            fail(preErr || new ProfileSyncError(400, '同步数据流在解压前已中断', 'archive_corrupt'));
            return;
        }

        const maybeFinish = () => {
            if (settled) {
                if (tarClosed && pendingRejectErr !== null) {
                    const e = pendingRejectErr;
                    pendingRejectErr = null;
                    finalizeReject(e);
                }
                return;
            }
            if (!tarClosed) return;
            if (tarExitCode !== 0 || tarExitSignal) {
                const stderrText = Buffer.concat(stderrChunks).toString('utf8').trim();
                fail(new ProfileSyncError(
                    400,
                    `流式解压同步包失败 (exit=${tarExitCode ?? tarExitSignal}): ${stderrText || 'tar extract error'}`,
                    'archive_corrupt'
                ));
                return;
            }
            // GNU tar exits immediately upon seeing the two 512B zero EOF blocks, BEFORE trailing
            // tar padding + Zstd frame checksum + HTTP chunked EOF finish arriving over rate-paced
            // links. Never destroy compressedStream here (which would reset the live HTTP socket
            // with ECONNRESET/"socket hang up"): detach tarProc.stdin and drain auditTransform to
            // natural EOF so Zstd checksum & compressedSha256 complete cleanly.
            if (!auditEnded || !compressedEnded) {
                try { auditTransform.unpipe(tarProc.stdin); } catch {}
                try { auditTransform.resume(); } catch {}
                if (!postTarDrainTimer) {
                    postTarDrainTimer = setTimeout(() => {
                        postTarDrainTimer = null;
                        fail(new ProfileSyncError(400, '同步数据流尾部校验超时', 'archive_corrupt'));
                    }, 30_000);
                    postTarDrainTimer.unref?.();
                }
                return;
            }
            clearTimers();
            settled = true;
            resolve({
                ...auditTransform.getAuditStats(),
                compressedBytes,
                compressedSha256
            });
        };

        tarProc.stderr.on('data', (c) => {
            if (stderrChunks.length < 64) stderrChunks.push(c);
        });
        tarProc.on('error', (err) => {
            fail(new ProfileSyncError(500, `启动 tar 流式解压进程失败: ${err?.message || err}`, 'archive_extract_failed'));
        });
        tarProc.stdin.on('error', (err) => {
            if (err?.code === 'EPIPE' || err?.code === 'ERR_STREAM_DESTROYED') return;
            fail(new ProfileSyncError(400, `写入 tar 解压流失败: ${err?.message || err}`, 'archive_corrupt'));
        });
        tarProc.on('close', (code, signal) => {
            tarClosed = true;
            tarExitCode = code;
            tarExitSignal = signal;
            maybeFinish();
        });

        compressedStream.on('error', fail);
        compressedStream.on('end', () => {
            compressedStreamEnded = true;
        });
        compressedStream.on('close', () => {
            if (!settled && !compressedStreamEnded) {
                fail(new ProfileSyncError(400, '同步数据流提前中断', 'archive_corrupt'));
            }
        });
        compressedCounter.on('error', fail);
        compressedCounter.on('end', () => {
            compressedEnded = true;
            maybeFinish();
        });
        decompressor.on('error', (err) => {
            fail(new ProfileSyncError(400, `Zstd 流解压失败: ${err?.message || err}`, 'archive_corrupt'));
        });
        auditTransform.on('error', fail);
        auditTransform.on('end', () => {
            auditEnded = true;
            maybeFinish();
        });

        compressedStream.pipe(compressedCounter).pipe(decompressor).pipe(auditTransform).pipe(tarProc.stdin);
    });
}

/**
 * Single-pass dynamic streaming import of a Camoufox profile:
 * Decompresses Zstd (16 MiB dict + LDM), audits tar headers inline, extracts directly into
 * a sibling staging directory, verifies the extracted tree, and atomically swaps into place
 * with zero intermediate .tar.zst disk file and zero full-archive RAM buffering.
 */
export async function importProfileSyncStream({
    state,
    saveState,
    bundle,
    compressedStream = null,
    dict = null,
    codec = SYNC_ARCHIVE_CODEC_ZSTD,
    resolveProfileDir,
    isProfileRunning,
    mode = 'upsert',
    targetProjectId = null,
    allowCreateProject = true,
    allowCreateProxy = true,
    dataOnly = false
} = {}) {
    if (!isPlainObject(state)) {
        throw new ProfileSyncError(400, '无效的状态对象', 'invalid_state');
    }
    if (!Array.isArray(state.profiles)) state.profiles = [];
    if (!Array.isArray(state.projects)) state.projects = [];
    if (!Array.isArray(state.proxies)) state.proxies = [];

    if (mode !== 'upsert' && mode !== 'clone' && mode !== 'create' && mode !== 'update') {
        throw new ProfileSyncError(400, `不支持的导入模式: ${String(mode)}`, 'invalid_sync_mode');
    }
    if (!isPlainObject(bundle) || bundle.format !== PROFILE_SYNC_FORMAT) {
        throw new ProfileSyncError(400, '不支持的同步包格式', 'invalid_bundle_format');
    }
    if (!isPlainObject(bundle.profile)) {
        throw new ProfileSyncError(400, '同步包缺少有效的 profile 元数据', 'invalid_bundle_profile');
    }

    const targetId = mode === 'clone'
        ? generateClonedProfileId(state)
        : validateSafeProfileId(bundle.profile.id);

    if (typeof isProfileRunning === 'function' && await Promise.resolve(isProfileRunning(targetId))) {
        if (compressedStream) { try { compressedStream.destroy(); } catch {} }
        throw new ProfileSyncError(409, '请先关闭该浏览器环境再同步', 'profile_running');
    }

    const existingProfile = mode === 'clone'
        ? null
        : (state.profiles.find((p) => p && p.id === targetId) || null);
    if (mode === 'update' && !existingProfile) {
        if (compressedStream) { try { compressedStream.destroy(); } catch {} }
        throw new ProfileSyncError(404, '目标环境已不存在，拒绝重建已删除环境', 'profile_not_found');
    }
    if (mode === 'create' && existingProfile) {
        if (compressedStream) { try { compressedStream.destroy(); } catch {} }
        throw new ProfileSyncError(409, '目标环境 ID 已存在，拒绝覆盖', 'profile_already_exists');
    }

    const normalizedCodec = String(codec || bundle.dataArchiveCodec || SYNC_ARCHIVE_CODEC_ZSTD).trim().toLowerCase() === SYNC_ARCHIVE_CODEC_GZIP
        ? SYNC_ARCHIVE_CODEC_GZIP
        : SYNC_ARCHIVE_CODEC_ZSTD;

    const nowIso = new Date().toISOString();
    const rawName = String(bundle.profile.name ?? '').trim();
    const normalizedAccounts = normalizeProfileAccountFields(bundle.profile);
    const provisionalProfile = {
        id: targetId,
        origin: 'local',
        shared_with: existingProfile?.shared_with ?? 0,
        project_id: null,
        serial_number: mode === 'clone'
            ? allocateSerialNumber(state, null, null)
            : allocateSerialNumber(state, bundle.profile.serial_number, existingProfile?.serial_number),
        name: rawName || existingProfile?.name || targetId,
        notes: bundle.profile.notes ?? '',
        status: bundle.profile.status ?? '',
        tags: Array.isArray(bundle.profile.tags) ? structuredClone(bundle.profile.tags) : [],
        persona_id: bundle.profile.persona_id ?? existingProfile?.persona_id ?? null,
        overrides: isPlainObject(bundle.profile.overrides) ? structuredClone(bundle.profile.overrides) : {},
        fp_seed: Number.isFinite(Number(bundle.profile.fp_seed)) && Number(bundle.profile.fp_seed) > 0
            ? Number(bundle.profile.fp_seed)
            : (existingProfile?.fp_seed || seedFromId(targetId)),
        timezone: bundle.profile.timezone ?? null,
        languages: Array.isArray(bundle.profile.languages) && bundle.profile.languages.length > 0
            ? structuredClone(bundle.profile.languages)
            : null,
        start_urls: Array.isArray(bundle.profile.start_urls) ? structuredClone(bundle.profile.start_urls) : [],
        blocklists: Array.isArray(bundle.profile.blocklists) ? structuredClone(bundle.profile.blocklists) : [],
        account_email: normalizedAccounts.account_email,
        account_password: normalizedAccounts.account_password,
        account_totp: normalizedAccounts.account_totp,
        account_rt: normalizedAccounts.account_rt,
        account_entries: structuredClone(normalizedAccounts.account_entries),
        network: isPlainObject(bundle.profile.network) ? structuredClone(bundle.profile.network) : null,
        proxy_id: null,
        allow_no_proxy: bundle.profile.allow_no_proxy !== undefined
            ? Boolean(bundle.profile.allow_no_proxy)
            : (existingProfile?.allow_no_proxy ?? true),
        created_at: mode === 'clone'
            ? nowIso
            : (bundle.profile.created_at ?? existingProfile?.created_at ?? nowIso),
        updated_at: nowIso,
        last_opened_at: existingProfile?.last_opened_at ?? null
    };

    let targetDir = null;
    let stagingDir = null;
    let backupDir = null;
    let movedToBackup = false;
    let movedToTarget = false;
    let streamStats = null;

    try {
        if (compressedStream) {
            if (typeof resolveProfileDir !== 'function') {
                throw new ProfileSyncError(500, '缺少 resolveProfileDir 解析器', 'missing_profile_dir_resolver');
            }
            const rawTargetDir = await Promise.resolve(resolveProfileDir(provisionalProfile));
            if (!rawTargetDir || typeof rawTargetDir !== 'string') {
                throw new ProfileSyncError(400, '无法解析目标环境数据目录', 'invalid_profile_dir');
            }
            targetDir = path.resolve(rawTargetDir);
            const parentDir = path.dirname(targetDir);
            fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });

            const existingStat = fs.lstatSync(targetDir, { throwIfNoEntry: false });
            if (existingStat && existingStat.isSymbolicLink()) {
                throw new ProfileSyncError(400, '安全拒绝：目标环境路径为软链接', 'invalid_profile_dir');
            }

            stagingDir = fs.mkdtempSync(path.join(parentDir, `.sync-stage-${process.pid}-`));
            try { fs.chmodSync(stagingDir, 0o700); } catch {}

            streamStats = await extractCompressedStreamToStagingDir(compressedStream, stagingDir, {
                codec: normalizedCodec,
                dict: normalizedCodec === SYNC_ARCHIVE_CODEC_ZSTD ? dict : null
            });

            if (streamStats.compressedBytes === 0) {
                throw new ProfileSyncError(400, '同步数据流为空', 'invalid_archive');
            }

            assertExtractedTreeSafe(stagingDir);

            if (mode === 'clone') {
                rewriteClonedDiskProfileMetadata(stagingDir, targetId);
            }
            try { fs.chmodSync(stagingDir, 0o700); } catch {}
        }

        return await withStateCommitLock(state, async () => {
            if (typeof isProfileRunning === 'function' && await Promise.resolve(isProfileRunning(targetId))) {
                throw new ProfileSyncError(409, '请先关闭该浏览器环境再同步', 'profile_running');
            }
            const liveExisting = mode === 'clone'
                ? null
                : (state.profiles.find((p) => p && p.id === targetId) || null);
            if (mode === 'update' && !liveExisting) {
                throw new ProfileSyncError(404, '目标环境在同步期间已被删除，拒绝重新插入', 'profile_not_found');
            }
            if (mode === 'create' && liveExisting) {
                throw new ProfileSyncError(409, '目标环境 ID 在同步期间已被占用，拒绝覆盖', 'profile_already_exists');
            }

            if (liveExisting && mode !== 'clone') {
                provisionalProfile.shared_with = liveExisting.shared_with ?? 0;
                if (!rawName && liveExisting.name) {
                    provisionalProfile.name = liveExisting.name;
                }
                if (bundle.profile.persona_id == null && liveExisting.persona_id != null) {
                    provisionalProfile.persona_id = liveExisting.persona_id;
                }
                if (
                    !(Number.isFinite(Number(bundle.profile.fp_seed)) && Number(bundle.profile.fp_seed) > 0)
                    && liveExisting.fp_seed
                ) {
                    provisionalProfile.fp_seed = liveExisting.fp_seed;
                }
                provisionalProfile.created_at = bundle.profile.created_at ?? liveExisting.created_at ?? nowIso;
                provisionalProfile.last_opened_at = liveExisting.last_opened_at ?? null;
                if (bundle.profile.allow_no_proxy === undefined) {
                    provisionalProfile.allow_no_proxy = liveExisting.allow_no_proxy ?? true;
                }
            }

            const prevLiveExistingSnapshot = liveExisting ? structuredClone(liveExisting) : null;
            const createdProjects = [];
            const createdProxies = [];
            let insertedProfileRef = null;
            let mutatedLiveExisting = false;

            try {
                const preserveLiveMetadata = Boolean(dataOnly && liveExisting && mode !== 'clone');
                if (!preserveLiveMetadata) {
                    const resolvedProjectId = resolveOrCreateProject(state, bundle, targetProjectId, {
                        allowCreateProject,
                        onCreated: (rec) => createdProjects.push(rec)
                    });
                    const resolvedProxyId = resolveOrCreateProxy(state, bundle.proxy, {
                        allowCreateProxy,
                        onCreated: (rec) => createdProxies.push(rec)
                    });

                    provisionalProfile.project_id = resolvedProjectId;
                    provisionalProfile.proxy_id = resolvedProxyId;
                    if (bundle.profile.allow_no_proxy === undefined) {
                        provisionalProfile.allow_no_proxy = liveExisting?.allow_no_proxy ?? !resolvedProxyId;
                    }
                }

                if (stagingDir && targetDir) {
                    const parentDir = path.dirname(targetDir);
                    backupDir = path.join(
                        parentDir,
                        `.sync-backup-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`
                    );
                    const curTargetStat = fs.lstatSync(targetDir, { throwIfNoEntry: false });
                    if (curTargetStat) {
                        if (curTargetStat.isSymbolicLink()) {
                            throw new ProfileSyncError(400, '安全拒绝：目标环境路径为软链接', 'invalid_profile_dir');
                        }
                        fs.renameSync(targetDir, backupDir);
                        movedToBackup = true;
                    }
                    fs.renameSync(stagingDir, targetDir);
                    movedToTarget = true;
                    stagingDir = null;
                    try { fs.chmodSync(targetDir, 0o700); } catch {}
                }

                let action;
                let committedProfile = provisionalProfile;
                if (mode === 'clone') {
                    provisionalProfile.serial_number = allocateSerialNumber(state, null, null);
                    state.profiles.unshift(provisionalProfile);
                    insertedProfileRef = provisionalProfile;
                    action = 'cloned';
                } else if (preserveLiveMetadata) {
                    mutatedLiveExisting = true;
                    liveExisting.updated_at = nowIso;
                    committedProfile = liveExisting;
                    action = 'updated';
                } else if (liveExisting) {
                    provisionalProfile.serial_number = allocateSerialNumber(
                        state,
                        bundle.profile.serial_number,
                        liveExisting.serial_number,
                        targetId
                    );
                    mutatedLiveExisting = true;
                    Object.assign(liveExisting, provisionalProfile);
                    committedProfile = liveExisting;
                    action = 'updated';
                } else {
                    provisionalProfile.serial_number = allocateSerialNumber(state, bundle.profile.serial_number, null);
                    state.profiles.unshift(provisionalProfile);
                    insertedProfileRef = provisionalProfile;
                    action = 'created';
                }

                if (typeof saveState === 'function') {
                    await Promise.resolve(saveState(state));
                }

                if (movedToBackup && backupDir && fs.existsSync(backupDir)) {
                    try { fs.rmSync(backupDir, { recursive: true, force: true }); } catch {}
                }

                let contentDigest = bundle.dataContentDigest || null;
                if (targetDir && streamStats) {
                    try {
                        contentDigest = await computeProfileDirContentDigestAsync(targetDir) || contentDigest;
                    } catch {}
                }

                return {
                    ok: true,
                    action,
                    profileId: committedProfile.id,
                    profileName: committedProfile.name,
                    proxyId: committedProfile.proxy_id,
                    projectId: committedProfile.project_id,
                    codec: compressedStream ? normalizedCodec : null,
                    rawBytes: streamStats?.rawTarBytes || Number(bundle.dataArchiveRawBytes) || 0,
                    dataBytes: streamStats?.compressedBytes || 0,
                    archiveSha256: streamStats?.compressedSha256 || null,
                    contentDigest
                };
            } catch (commitErr) {
                if (movedToTarget && targetDir) {
                    try { fs.rmSync(targetDir, { recursive: true, force: true }); } catch {}
                }
                if (movedToBackup && backupDir && targetDir && fs.existsSync(backupDir)) {
                    try { fs.renameSync(backupDir, targetDir); } catch {}
                }
                for (const proj of createdProjects) {
                    const idx = state.projects.indexOf(proj);
                    if (idx !== -1) state.projects.splice(idx, 1);
                }
                for (const px of createdProxies) {
                    const idx = state.proxies.indexOf(px);
                    if (idx !== -1) state.proxies.splice(idx, 1);
                }
                if (insertedProfileRef) {
                    const idx = state.profiles.indexOf(insertedProfileRef);
                    if (idx !== -1) state.profiles.splice(idx, 1);
                }
                if (mutatedLiveExisting && liveExisting && prevLiveExistingSnapshot) {
                    for (const key of Object.keys(liveExisting)) {
                        if (!(key in prevLiveExistingSnapshot)) delete liveExisting[key];
                    }
                    Object.assign(liveExisting, prevLiveExistingSnapshot);
                }
                throw commitErr;
            }
        });
    } finally {
        if (stagingDir && fs.existsSync(stagingDir)) {
            try { fs.rmSync(stagingDir, { recursive: true, force: true }); } catch {}
        }
    }
}

/**
 * Import a `camoufox-profile-sync-v1` bundle into target studio state & disk storage.
 * Performs full SHA-256, size, magic-codec, and tar security validation BEFORE mutating live files or state.
 */
export async function importProfileSyncBundle({
    state,
    saveState,
    bundle,
    archiveBuffer: suppliedArchiveBuffer = null,
    resolveProfileDir,
    isProfileRunning,
    mode = 'upsert',
    targetProjectId = null,
    allowCreateProject = true,
    allowCreateProxy = true,
    dataOnly = false
} = {}) {
    if (!isPlainObject(state)) {
        throw new ProfileSyncError(400, '无效的状态对象', 'invalid_state');
    }
    if (!Array.isArray(state.profiles)) state.profiles = [];
    if (!Array.isArray(state.projects)) state.projects = [];
    if (!Array.isArray(state.proxies)) state.proxies = [];

    if (mode !== 'upsert' && mode !== 'clone' && mode !== 'create' && mode !== 'update') {
        throw new ProfileSyncError(400, `不支持的导入模式: ${String(mode)}`, 'invalid_sync_mode');
    }
    if (!isPlainObject(bundle) || bundle.format !== PROFILE_SYNC_FORMAT) {
        throw new ProfileSyncError(400, '不支持的同步包格式', 'invalid_bundle_format');
    }
    if (!isPlainObject(bundle.profile)) {
        throw new ProfileSyncError(400, '同步包缺少有效的 profile 元数据', 'invalid_bundle_profile');
    }

    const targetId = mode === 'clone'
        ? generateClonedProfileId(state)
        : validateSafeProfileId(bundle.profile.id);

    if (typeof isProfileRunning === 'function' && await Promise.resolve(isProfileRunning(targetId))) {
        throw new ProfileSyncError(409, '请先关闭该浏览器环境再同步', 'profile_running');
    }

    // Validate archive buffer + SHA-256 + size BEFORE touching state or filesystem
    const archiveBuffer = decodeAndVerifyArchiveBuffer(bundle, suppliedArchiveBuffer);
    let detectedCodec = null;
    if (archiveBuffer) {
        detectedCodec = detectArchiveCodecFromMagic(archiveBuffer);
        const declaredCodec = typeof bundle.dataArchiveCodec === 'string'
            ? bundle.dataArchiveCodec.trim().toLowerCase()
            : '';
        if (declaredCodec && declaredCodec !== detectedCodec) {
            throw new ProfileSyncError(
                400,
                `同步包声明格式 (${declaredCodec}) 与实际魔数 (${detectedCodec}) 不一致`,
                'archive_corrupt'
            );
        }
    }

    const existingProfile = mode === 'clone'
        ? null
        : (state.profiles.find((p) => p && p.id === targetId) || null);
    if (mode === 'update' && !existingProfile) {
        throw new ProfileSyncError(404, '目标环境已不存在，拒绝重建已删除环境', 'profile_not_found');
    }
    if (mode === 'create' && existingProfile) {
        throw new ProfileSyncError(409, '目标环境 ID 已存在，拒绝覆盖', 'profile_already_exists');
    }

    const nowIso = new Date().toISOString();
    const rawName = String(bundle.profile.name ?? '').trim();
    const normalizedAccounts = normalizeProfileAccountFields(bundle.profile);
    const provisionalProfile = {
        id: targetId,
        origin: 'local',
        shared_with: existingProfile?.shared_with ?? 0,
        project_id: null,
        serial_number: mode === 'clone'
            ? allocateSerialNumber(state, null, null)
            : allocateSerialNumber(state, bundle.profile.serial_number, existingProfile?.serial_number),
        name: rawName || existingProfile?.name || targetId,
        notes: bundle.profile.notes ?? '',
        status: bundle.profile.status ?? '',
        tags: Array.isArray(bundle.profile.tags) ? structuredClone(bundle.profile.tags) : [],
        persona_id: bundle.profile.persona_id ?? existingProfile?.persona_id ?? null,
        overrides: isPlainObject(bundle.profile.overrides) ? structuredClone(bundle.profile.overrides) : {},
        fp_seed: Number.isFinite(Number(bundle.profile.fp_seed)) && Number(bundle.profile.fp_seed) > 0
            ? Number(bundle.profile.fp_seed)
            : (existingProfile?.fp_seed || seedFromId(targetId)),
        timezone: bundle.profile.timezone ?? null,
        languages: Array.isArray(bundle.profile.languages) && bundle.profile.languages.length > 0
            ? structuredClone(bundle.profile.languages)
            : null,
        start_urls: Array.isArray(bundle.profile.start_urls) ? structuredClone(bundle.profile.start_urls) : [],
        blocklists: Array.isArray(bundle.profile.blocklists) ? structuredClone(bundle.profile.blocklists) : [],
        account_email: normalizedAccounts.account_email,
        account_password: normalizedAccounts.account_password,
        account_totp: normalizedAccounts.account_totp,
        account_rt: normalizedAccounts.account_rt,
        account_entries: structuredClone(normalizedAccounts.account_entries),
        network: isPlainObject(bundle.profile.network) ? structuredClone(bundle.profile.network) : null,
        proxy_id: null,
        allow_no_proxy: bundle.profile.allow_no_proxy !== undefined
            ? Boolean(bundle.profile.allow_no_proxy)
            : (existingProfile?.allow_no_proxy ?? true),
        created_at: mode === 'clone'
            ? nowIso
            : (bundle.profile.created_at ?? existingProfile?.created_at ?? nowIso),
        updated_at: nowIso,
        last_opened_at: existingProfile?.last_opened_at ?? null
    };

    // Inspect and extract archive into sibling staging dir BEFORE mutating live dir or state
    let targetDir = null;
    let stagingDir = null;
    let backupDir = null;
    let movedToBackup = false;
    let movedToTarget = false;
    let tempTarRoot = null;
    let auditStats = null;
    const dataBytes = archiveBuffer ? archiveBuffer.length : 0;

    try {
        if (archiveBuffer) {
            if (typeof resolveProfileDir !== 'function') {
                throw new ProfileSyncError(500, '缺少 resolveProfileDir 解析器', 'missing_profile_dir_resolver');
            }
            const rawTargetDir = await Promise.resolve(resolveProfileDir(provisionalProfile));
            if (!rawTargetDir || typeof rawTargetDir !== 'string') {
                throw new ProfileSyncError(400, '无法解析目标环境数据目录', 'invalid_profile_dir');
            }
            targetDir = path.resolve(rawTargetDir);
            const parentDir = path.dirname(targetDir);
            fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });

            const existingStat = fs.lstatSync(targetDir, { throwIfNoEntry: false });
            if (existingStat && existingStat.isSymbolicLink()) {
                throw new ProfileSyncError(400, '安全拒绝：目标环境路径为软链接', 'invalid_profile_dir');
            }

            tempTarRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-sync-import-'));
            try { fs.chmodSync(tempTarRoot, 0o700); } catch {}
            const tarExt = detectedCodec === SYNC_ARCHIVE_CODEC_ZSTD ? 'tar.zst' : 'tar.gz';
            const tarPath = path.join(tempTarRoot, `incoming.${tarExt}`);
            fs.writeFileSync(tarPath, archiveBuffer, { mode: 0o600 });

            // Strict security inspection BEFORE extraction or touching live dir
            auditStats = await inspectTarArchive(tarPath, detectedCodec);

            // Extract into sibling staging dir on the same filesystem for atomic rename
            stagingDir = fs.mkdtempSync(path.join(parentDir, `.sync-stage-${process.pid}-`));
            try { fs.chmodSync(stagingDir, 0o700); } catch {}

            if (detectedCodec === SYNC_ARCHIVE_CODEC_ZSTD) {
                await extractZstdTarArchive(tarPath, stagingDir);
            } else {
                await execFileAsync('tar', ['-xzf', tarPath, '-C', stagingDir, '--no-same-owner'], {
                    maxBuffer: 16 * 1024 * 1024
                });
            }

            // Post-extraction verification of every extracted node
            assertExtractedTreeSafe(stagingDir);

            if (mode === 'clone') {
                rewriteClonedDiskProfileMetadata(stagingDir, targetId);
            }

            try { fs.chmodSync(stagingDir, 0o700); } catch {}
        }

        return await withStateCommitLock(state, async () => {
            // Re-verify live running status and live target existence inside serialized commit critical section
            if (typeof isProfileRunning === 'function' && await Promise.resolve(isProfileRunning(targetId))) {
                throw new ProfileSyncError(409, '请先关闭该浏览器环境再同步', 'profile_running');
            }
            const liveExisting = mode === 'clone'
                ? null
                : (state.profiles.find((p) => p && p.id === targetId) || null);
            if (mode === 'update' && !liveExisting) {
                throw new ProfileSyncError(404, '目标环境在同步期间已被删除，拒绝重新插入', 'profile_not_found');
            }
            if (mode === 'create' && liveExisting) {
                throw new ProfileSyncError(409, '目标环境 ID 在同步期间已被占用，拒绝覆盖', 'profile_already_exists');
            }

            if (liveExisting && mode !== 'clone') {
                provisionalProfile.shared_with = liveExisting.shared_with ?? 0;
                if (!rawName && liveExisting.name) {
                    provisionalProfile.name = liveExisting.name;
                }
                if (bundle.profile.persona_id == null && liveExisting.persona_id != null) {
                    provisionalProfile.persona_id = liveExisting.persona_id;
                }
                if (
                    !(Number.isFinite(Number(bundle.profile.fp_seed)) && Number(bundle.profile.fp_seed) > 0)
                    && liveExisting.fp_seed
                ) {
                    provisionalProfile.fp_seed = liveExisting.fp_seed;
                }
                provisionalProfile.created_at = bundle.profile.created_at ?? liveExisting.created_at ?? nowIso;
                provisionalProfile.last_opened_at = liveExisting.last_opened_at ?? null;
                if (bundle.profile.allow_no_proxy === undefined) {
                    provisionalProfile.allow_no_proxy = liveExisting.allow_no_proxy ?? true;
                }
            }

            const prevLiveExistingSnapshot = liveExisting ? structuredClone(liveExisting) : null;
            const createdProjects = [];
            const createdProxies = [];
            let insertedProfileRef = null;
            let mutatedLiveExisting = false;

            try {
                const preserveLiveMetadata = Boolean(dataOnly && liveExisting && mode !== 'clone');
                if (!preserveLiveMetadata) {
                    const resolvedProjectId = resolveOrCreateProject(state, bundle, targetProjectId, {
                        allowCreateProject,
                        onCreated: (rec) => createdProjects.push(rec)
                    });
                    const resolvedProxyId = resolveOrCreateProxy(state, bundle.proxy, {
                        allowCreateProxy,
                        onCreated: (rec) => createdProxies.push(rec)
                    });

                    provisionalProfile.project_id = resolvedProjectId;
                    provisionalProfile.proxy_id = resolvedProxyId;
                    if (bundle.profile.allow_no_proxy === undefined) {
                        provisionalProfile.allow_no_proxy = liveExisting?.allow_no_proxy ?? !resolvedProxyId;
                    }
                }

                // Perform atomic directory swap with backup/rollback
                if (stagingDir && targetDir) {
                    const parentDir = path.dirname(targetDir);
                    backupDir = path.join(
                        parentDir,
                        `.sync-backup-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`
                    );
                    const curTargetStat = fs.lstatSync(targetDir, { throwIfNoEntry: false });
                    if (curTargetStat) {
                        if (curTargetStat.isSymbolicLink()) {
                            throw new ProfileSyncError(400, '安全拒绝：目标环境路径为软链接', 'invalid_profile_dir');
                        }
                        fs.renameSync(targetDir, backupDir);
                        movedToBackup = true;
                    }
                    fs.renameSync(stagingDir, targetDir);
                    movedToTarget = true;
                    stagingDir = null;
                    try { fs.chmodSync(targetDir, 0o700); } catch {}
                }

                let action;
                let committedProfile = provisionalProfile;
                if (mode === 'clone') {
                    // Re-allocate serial_number synchronously against live state at commit time so
                    // concurrent clones never receive duplicate serial numbers across async tar extraction.
                    provisionalProfile.serial_number = allocateSerialNumber(state, null, null);
                    state.profiles.unshift(provisionalProfile);
                    insertedProfileRef = provisionalProfile;
                    action = 'cloned';
                } else if (preserveLiveMetadata) {
                    // Local browser session close: keep server-authoritative proxy/project/name/fingerprint untouched!
                    mutatedLiveExisting = true;
                    liveExisting.updated_at = nowIso;
                    committedProfile = liveExisting;
                    action = 'updated';
                } else if (liveExisting) {
                    provisionalProfile.serial_number = allocateSerialNumber(
                        state,
                        bundle.profile.serial_number,
                        liveExisting.serial_number,
                        targetId
                    );
                    mutatedLiveExisting = true;
                    Object.assign(liveExisting, provisionalProfile);
                    committedProfile = liveExisting;
                    action = 'updated';
                } else {
                    provisionalProfile.serial_number = allocateSerialNumber(state, bundle.profile.serial_number, null);
                    state.profiles.unshift(provisionalProfile);
                    insertedProfileRef = provisionalProfile;
                    action = 'created';
                }

                if (typeof saveState === 'function') {
                    await Promise.resolve(saveState(state));
                }

                // Commit succeeded: remove backup directory
                if (movedToBackup && backupDir && fs.existsSync(backupDir)) {
                    try { fs.rmSync(backupDir, { recursive: true, force: true }); } catch {}
                }

                const declaredRawBytes = Number(bundle.dataArchiveRawBytes);
                const rawBytes = Number.isFinite(declaredRawBytes) && declaredRawBytes > 0
                    ? declaredRawBytes
                    : (auditStats?.rawTarBytes || 0);

                return {
                    ok: true,
                    action,
                    profileId: committedProfile.id,
                    profileName: committedProfile.name,
                    proxyId: committedProfile.proxy_id,
                    projectId: committedProfile.project_id,
                    codec: detectedCodec,
                    rawBytes,
                    dataBytes
                };
            } catch (commitErr) {
                // Rollback disk swap
                if (movedToTarget && targetDir) {
                    try { fs.rmSync(targetDir, { recursive: true, force: true }); } catch {}
                }
                if (movedToBackup && backupDir && targetDir && fs.existsSync(backupDir)) {
                    try { fs.renameSync(backupDir, targetDir); } catch {}
                }
                // Surgical delta-only state rollback so parallel/external commits to other profiles are never wiped
                for (const proj of createdProjects) {
                    const idx = state.projects.indexOf(proj);
                    if (idx !== -1) state.projects.splice(idx, 1);
                }
                for (const px of createdProxies) {
                    const idx = state.proxies.indexOf(px);
                    if (idx !== -1) state.proxies.splice(idx, 1);
                }
                if (insertedProfileRef) {
                    const idx = state.profiles.indexOf(insertedProfileRef);
                    if (idx !== -1) state.profiles.splice(idx, 1);
                }
                if (mutatedLiveExisting && liveExisting && prevLiveExistingSnapshot) {
                    for (const key of Object.keys(liveExisting)) {
                        if (!(key in prevLiveExistingSnapshot)) delete liveExisting[key];
                    }
                    Object.assign(liveExisting, prevLiveExistingSnapshot);
                }
                throw commitErr;
            }
        });
    } finally {
        if (stagingDir && fs.existsSync(stagingDir)) {
            try { fs.rmSync(stagingDir, { recursive: true, force: true }); } catch {}
        }
        if (tempTarRoot && fs.existsSync(tempTarRoot)) {
            try { fs.rmSync(tempTarRoot, { recursive: true, force: true }); } catch {}
        }
    }
}
