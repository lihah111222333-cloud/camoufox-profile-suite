// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-seeded Desktop Sync, Hot-Updater, Branding & Bridge Engine Chaos Suite.
// 100% self-contained in isolated temp dirs and 127.0.0.1 loopback (zero external network access).

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';

// ---------------------------------------------------------------------------
// 0. Strict Temp Isolation BEFORE dynamically importing desktop/server.mjs
// ---------------------------------------------------------------------------
const tmpRoot = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-desktop-sync-chaos-'))
);
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const {
    PROFILE_SYNC_FORMAT,
    SYNC_ARCHIVE_CODEC_ZSTD,
    SYNC_ARCHIVE_CODEC_GZIP,
    MAX_SYNC_UNCOMPRESSED_BYTES,
    ProfileSyncError,
    detectArchiveCodecFromMagic,
    computeProfileDirContentDigestAsync,
    exportProfileSyncBundle,
    importProfileSyncBundle
} = await import('../fingerprint/desktop/profile-sync.mjs');

const {
    computeSavedPct,
    hasFirefoxProfileLockAsync,
    computeProfileDirContentDigest,
    createLocalCloudSyncManager
} = await import('../fingerprint/desktop/local-cloud-sync.mjs');

const {
    compareSemver,
    detectPlatformKey,
    locateEnclosingAppBundle,
    createDesktopAppUpdater
} = await import('../fingerprint/desktop/app-updater.mjs');

const {
    createDesktopTelemetry
} = await import('../fingerprint/desktop/telemetry.mjs');

const {
    formatProfileBadgeLabel,
    writeFirefoxUserChrome,
    writeProfileStartPage,
    purgeStaleHudPayloads
} = await import('../fingerprint/desktop/browser-branding.mjs');

const {
    DNS_DISGUISE_PRESETS,
    normalizeNetworkConfig,
    detectNetdAvailability,
    encodeSocks5Address,
    classifyProxyError,
    preflightProxyHandshake,
    dialTargetThroughProxy,
    parseDnsQuestionKey,
    parseDnsReplyMeta,
    buildSyntheticLocalhostDnsReply,
    startProfileNetworkEngine
} = await import('../fingerprint/desktop/netd-bridge.mjs');

const {
    normalizeFingerprint,
    decodeKnockToken,
    normalizeCloudConfig,
    buildKnockPacket,
    sendCloudKnockSequence,
    checkCloudPeerCertificate,
    probeCloudHealth,
    extractCloudSessionCookieFromHeaders,
    requestCloudGatewayBinary,
    requestCloudGatewayJson,
    proxyCloudHttpRequest
} = await import('../fingerprint/desktop/cloud-bridge.mjs');

const {
    SYNC_FRAME_CONTENT_TYPE,
    createZstdDuplexManager,
    encodeSyncBinaryFrame,
    decodeSyncBinaryFrame
} = await import('../fingerprint/shared/zstd-duplex-dict.mjs');

const serverMod = await import('../fingerprint/desktop/server.mjs');
const {
    decompressMozLz4Buffer,
    extractSessionStoreTabUrls,
    readFirefoxSessionStoreTabs,
    readSavedSessionTabs,
    persistSessionTabs,
    __serverTestHooks: serverHooks
} = serverMod;

// ---------------------------------------------------------------------------
// 1. Deterministic PRNG (CHAOS_SEED, default 20261210) & Resource Tracking
// ---------------------------------------------------------------------------
const CHAOS_SEED = (() => {
    const raw = process.env.CHAOS_SEED;
    if (raw === undefined || raw === '') return 20261210;
    const parsed = Number.parseInt(String(raw), 10);
    return Number.isFinite(parsed) ? (parsed >>> 0) : 20261210;
})();

function createRng(seed) {
    let a = (seed >>> 0) || 1;
    return () => {
        a = (a + 0x6D2B79F5) >>> 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function randInt(rng, min, max) {
    return min + Math.floor(rng() * (max - min + 1));
}

function pick(rng, list) {
    return list[Math.floor(rng() * list.length)];
}

function randBytes(rng, len) {
    const out = Buffer.allocUnsafe(len);
    for (let i = 0; i < len; i += 1) {
        out[i] = Math.floor(rng() * 256);
    }
    return out;
}

function randAscii(rng, len) {
    const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_';
    let s = '';
    for (let i = 0; i < len; i += 1) {
        s += alphabet[Math.floor(rng() * alphabet.length)];
    }
    return s;
}

function sha256Hex(buf) {
    return crypto.createHash('sha256').update(buf).digest('hex');
}

function makeSubDir(prefix) {
    const dir = fs.mkdtempSync(path.join(tmpRoot, `${prefix}-`));
    fs.chmodSync(dir, 0o700);
    return dir;
}

const unhandledRejections = [];
const onUnhandledRejection = (reason) => {
    unhandledRejections.push(reason);
};
process.on('unhandledRejection', onUnhandledRejection);

const globalCleanups = new Set();
function trackCleanup(fn) {
    globalCleanups.add(fn);
    return fn;
}

test.after(async () => {
    for (const fn of [...globalCleanups]) {
        globalCleanups.delete(fn);
        try {
            await fn();
        } catch {
            // best-effort teardown
        }
    }
    process.off('unhandledRejection', onUnhandledRejection);
    try {
        serverHooks?.flushPendingStateSync?.();
    } catch {
        // ignore
    }
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {
        // ignore
    }
});

// ---------------------------------------------------------------------------
// 2. Pure-JS POSIX/USTAR Tar Synthesizer, MozLz4 Encoder & Loopback Helpers
// ---------------------------------------------------------------------------
function writeTarOctal(buf, offset, width, value) {
    const oct = Math.max(0, Math.floor(value)).toString(8).padStart(width - 1, '0');
    buf.write(oct.slice(-(width - 1)), offset, width - 1, 'ascii');
    buf[offset + width - 1] = 0;
}

function writeTarGnuBase256(buf, offset, width, bigVal) {
    buf[offset] = 0x80;
    let v = BigInt(bigVal);
    for (let i = width - 1; i >= 1; i -= 1) {
        buf[offset + i] = Number(v & 0xffn);
        v >>= 8n;
    }
}

function buildPaxRecord(key, value) {
    const body = ` ${key}=${value}\n`;
    const bodyBytes = Buffer.byteLength(body, 'utf8');
    let total = bodyBytes + 2;
    while (String(total).length + bodyBytes !== total) {
        total = String(total).length + bodyBytes;
    }
    return Buffer.from(`${total}${body}`, 'utf8');
}

function buildRawTar(entries) {
    const chunks = [];
    for (const entry of entries) {
        const header = Buffer.alloc(512, 0);
        const typeFlag = entry.typeFlag ?? '0';
        const payload = entry.content !== undefined && entry.content !== null
            ? (Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(String(entry.content), 'utf8'))
            : Buffer.alloc(0);

        const nameBuf = Buffer.from(String(entry.name || ''), 'utf8');
        nameBuf.copy(header, 0, 0, Math.min(100, nameBuf.length));

        const defaultMode = typeFlag === '5' ? 0o755 : (typeFlag === '2' ? 0o777 : 0o644);
        writeTarOctal(header, 100, 8, entry.mode ?? defaultMode);
        writeTarOctal(header, 108, 8, 0);
        writeTarOctal(header, 116, 8, 0);

        if (entry.gnuBase256Size !== undefined) {
            writeTarGnuBase256(header, 124, 12, entry.gnuBase256Size);
        } else {
            const declaredSize = entry.sizeOverride !== undefined ? entry.sizeOverride : payload.length;
            writeTarOctal(header, 124, 12, declaredSize);
        }

        writeTarOctal(header, 136, 12, Math.floor(Date.now() / 1000));
        header.fill(0x20, 148, 156);
        header[156] = typeFlag.charCodeAt(0);

        if (entry.linkname) {
            const linkBuf = Buffer.from(String(entry.linkname), 'utf8');
            linkBuf.copy(header, 157, 0, Math.min(100, linkBuf.length));
        }

        header.write('ustar\0', 257, 6, 'ascii');
        header.write('00', 263, 2, 'ascii');
        header.write('root\0', 265, 5, 'ascii');
        header.write('root\0', 297, 5, 'ascii');

        if (entry.prefix) {
            const prefBuf = Buffer.from(String(entry.prefix), 'utf8');
            prefBuf.copy(header, 345, 0, Math.min(155, prefBuf.length));
        }

        let sum = 0;
        for (let i = 0; i < 512; i += 1) sum += header[i];
        const chk = sum.toString(8).padStart(6, '0');
        header.write(chk, 148, 6, 'ascii');
        header[154] = 0;
        header[155] = 0x20;

        chunks.push(header);
        if (payload.length > 0 && entry.omitPayload !== true) {
            chunks.push(payload);
            const rem = payload.length % 512;
            if (rem !== 0) {
                chunks.push(Buffer.alloc(512 - rem, 0));
            }
        }
    }
    chunks.push(Buffer.alloc(1024, 0));
    return Buffer.concat(chunks);
}

function buildTarGzFromEntries(entries) {
    return zlib.gzipSync(buildRawTar(entries));
}

function buildTarZstFromEntries(entries) {
    return zlib.zstdCompressSync(buildRawTar(entries));
}

function encodeMozLz4LiteralOnly(textOrBuf) {
    const raw = Buffer.isBuffer(textOrBuf) ? textOrBuf : Buffer.from(String(textOrBuf), 'utf8');
    const chunks = [Buffer.from('mozLz40\0', 'ascii')];
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32LE(raw.length, 0);
    chunks.push(lenBuf);

    if (raw.length < 15) {
        chunks.push(Buffer.from([raw.length << 4]));
    } else {
        chunks.push(Buffer.from([0xf0]));
        let rem = raw.length - 15;
        while (rem >= 255) {
            chunks.push(Buffer.from([255]));
            rem -= 255;
        }
        chunks.push(Buffer.from([rem]));
    }
    chunks.push(raw);
    return Buffer.concat(chunks);
}

async function getClosedLoopbackPort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const { port } = srv.address();
            srv.close((err) => (err ? reject(err) : resolve(port)));
        });
    });
}

async function startTrackedHttpServer(handler, { tlsOptions = null } = {}) {
    const sockets = new Set();
    const server = tlsOptions
        ? https.createServer(tlsOptions, handler)
        : http.createServer(handler);
    server.on('connection', (sock) => {
        sockets.add(sock);
        sock.once('close', () => sockets.delete(sock));
    });
    server.on('secureConnection', (sock) => {
        sockets.add(sock);
        sock.once('close', () => sockets.delete(sock));
    });
    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
    });
    const port = server.address().port;
    const url = `${tlsOptions ? 'https' : 'http'}://127.0.0.1:${port}`;
    let closed = false;
    const close = async () => {
        if (closed) return;
        closed = true;
        for (const s of sockets) {
            try { s.destroy(); } catch {}
        }
        sockets.clear();
        await new Promise((resolve) => server.close(() => resolve()));
    };
    trackCleanup(close);
    return { server, port, url, close };
}

async function startTrackedTcpServer(onSocket) {
    const sockets = new Set();
    const server = net.createServer((sock) => {
        sockets.add(sock);
        sock.once('close', () => sockets.delete(sock));
        sock.on('error', () => {});
        onSocket(sock);
    });
    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
    });
    const port = server.address().port;
    let closed = false;
    const close = async () => {
        if (closed) return;
        closed = true;
        for (const s of sockets) {
            try { s.destroy(); } catch {}
        }
        sockets.clear();
        await new Promise((resolve) => server.close(() => resolve()));
    };
    trackCleanup(close);
    return { server, port, close };
}

function readRawRequestBody(req) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => resolve(Buffer.concat(chunks)));
        req.on('error', reject);
    });
}

let cachedSelfSignedCert = null;
function getSelfSignedLoopbackCert() {
    if (cachedSelfSignedCert) return cachedSelfSignedCert;
    const certDir = makeSubDir('tls-cert');
    const keyPath = path.join(certDir, 'key.pem');
    const certPath = path.join(certDir, 'cert.pem');
    execFileSync(
        'openssl',
        [
            'req', '-x509', '-newkey', 'rsa:2048',
            '-keyout', keyPath, '-out', certPath,
            '-days', '1', '-nodes',
            '-subj', '/CN=127.0.0.1'
        ],
        { stdio: 'pipe' }
    );
    const key = fs.readFileSync(keyPath, 'utf8');
    const cert = fs.readFileSync(certPath, 'utf8');
    const x509 = new crypto.X509Certificate(cert);
    cachedSelfSignedCert = { key, cert, fingerprint256: x509.fingerprint256 };
    return cachedSelfSignedCert;
}

function makeBundleEnvelope(profileId, archiveBuffer, codec, extra = {}) {
    return {
        format: PROFILE_SYNC_FORMAT,
        exportedAt: new Date().toISOString(),
        profile: {
            id: profileId,
            name: `Chaos ${profileId}`,
            serial_number: 7
        },
        project: null,
        proxy: null,
        dataArchiveCodec: codec,
        dataArchiveBytes: archiveBuffer ? archiveBuffer.length : 0,
        dataArchiveSha256: archiveBuffer ? sha256Hex(archiveBuffer) : null,
        dataArchiveBase64: null,
        ...extra
    };
}

// ===========================================================================
// SUITE 1: profile-sync.mjs & local-cloud-sync.mjs Archive, MozLz4 & Conflict Chaos
// ===========================================================================

test(`Suite 1.1 [seed=${CHAOS_SEED}]: profile-sync strictly rejects malicious tar/archive entries and rolls back on commit fault`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1101);
    const workDir = makeSubDir('s1-malicious-tar');
    const profilesParent = path.join(workDir, 'profiles');
    const targetDir = path.join(profilesParent, 'prof-safe');
    const canaryOutsideFile = path.join(profilesParent, 'outside-canary.txt');
    fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(targetDir, 'cookies.sqlite'), 'ORIGINAL-SQLITE-BYTES');
    fs.writeFileSync(path.join(targetDir, 'prefs.js'), 'user_pref("chaos.intact", true);\n');
    fs.writeFileSync(canaryOutsideFile, 'CANARY-UNTOUCHED');

    const beforeDigest = await computeProfileDirContentDigestAsync(targetDir);
    const beforeParentEntries = fs.readdirSync(profilesParent).sort();

    const adversarialCases = [
        {
            label: 'direct-dotdot-traversal',
            entries: [{ name: '../escaped-direct.txt', content: 'pwn' }]
        },
        {
            label: 'nested-dotdot-traversal',
            entries: [{ name: 'sub/../../escaped-nested.txt', content: 'pwn' }]
        },
        {
            label: 'absolute-unix-path',
            entries: [{ name: '/tmp/camoufox-abs-escape.txt', content: 'pwn' }]
        },
        {
            label: 'windows-drive-path',
            entries: [{ name: 'C:/Windows/evil.txt', content: 'pwn' }]
        },
        {
            label: 'backslash-path',
            entries: [{ name: 'sub\\..\\escaped-win.txt', content: 'pwn' }]
        },
        {
            label: 'symlink-escape',
            entries: [{ name: 'evil-sym', typeFlag: '2', linkname: '../../outside-canary.txt' }]
        },
        {
            label: 'hardlink-escape',
            entries: [
                { name: 'normal.txt', content: 'ok' },
                { name: 'evil-hard', typeFlag: '1', linkname: '/etc/passwd' }
            ]
        },
        {
            label: 'fifo-special-file',
            entries: [{ name: 'evil-fifo', typeFlag: '6' }]
        },
        {
            label: 'pax-path-traversal',
            entries: [
                { name: 'PaxHeader', typeFlag: 'x', content: buildPaxRecord('path', '../pax-escaped.txt') },
                { name: 'benign-name.txt', content: 'pwn' }
            ]
        },
        {
            label: 'pax-linkpath-injection',
            entries: [
                { name: 'PaxHeader', typeFlag: 'x', content: buildPaxRecord('linkpath', '/etc/passwd') },
                { name: 'benign-link.txt', content: 'pwn' }
            ]
        },
        {
            label: 'gnu-longname-traversal',
            entries: [
                { name: '././@LongLink', typeFlag: 'L', content: Buffer.from('a/b/../../../gnu-escaped.txt\0', 'utf8') },
                { name: 'placeholder.txt', content: 'pwn' }
            ]
        },
        {
            label: 'tar-bomb-octal-oversized',
            entries: [
                {
                    name: 'bomb-octal.bin',
                    sizeOverride: MAX_SYNC_UNCOMPRESSED_BYTES + 4096,
                    omitPayload: true
                }
            ]
        },
        {
            label: 'tar-bomb-base256-oversized',
            entries: [
                {
                    name: 'bomb-b256.bin',
                    gnuBase256Size: BigInt(MAX_SYNC_UNCOMPRESSED_BYTES) + 1024n * 1024n,
                    omitPayload: true
                }
            ]
        }
    ];

    for (const codec of [SYNC_ARCHIVE_CODEC_ZSTD, SYNC_ARCHIVE_CODEC_GZIP]) {
        for (const vec of adversarialCases) {
            const archiveBuf = codec === SYNC_ARCHIVE_CODEC_ZSTD
                ? buildTarZstFromEntries(vec.entries)
                : buildTarGzFromEntries(vec.entries);
            const state = {
                projects: [],
                proxies: [],
                profiles: [{ id: 'prof-safe', name: 'Safe Profile', serial_number: 1 }]
            };
            const bundle = makeBundleEnvelope('prof-safe', archiveBuf, codec);

            await assert.rejects(
                () => importProfileSyncBundle({
                    state,
                    saveState: () => {},
                    bundle,
                    archiveBuffer: archiveBuf,
                    resolveProfileDir: () => targetDir,
                    mode: 'upsert'
                }),
                (err) => err instanceof ProfileSyncError && err.status >= 400 && err.status < 500,
                `Expected ProfileSyncError for ${codec}/${vec.label}`
            );
        }
    }

    // Corrupt / mismatched / random archive bytes & bad profile IDs
    const validZst = buildTarZstFromEntries([{ name: 'ok.txt', content: 'hello' }]);
    const validGz = buildTarGzFromEntries([{ name: 'ok.txt', content: 'hello' }]);

    assert.equal(detectArchiveCodecFromMagic(validZst), SYNC_ARCHIVE_CODEC_ZSTD);
    assert.equal(detectArchiveCodecFromMagic(validGz), SYNC_ARCHIVE_CODEC_GZIP);
    assert.throws(() => detectArchiveCodecFromMagic(Buffer.from([0x00])), ProfileSyncError);
    assert.throws(() => detectArchiveCodecFromMagic(randBytes(rng, 64)), ProfileSyncError);

    const corruptPayloads = [
        {
            label: 'declared-codec-mismatch-zst-vs-gz',
            bundle: makeBundleEnvelope('prof-safe', validGz, SYNC_ARCHIVE_CODEC_ZSTD),
            buf: validGz
        },
        {
            label: 'sha256-mismatch',
            bundle: makeBundleEnvelope('prof-safe', validZst, SYNC_ARCHIVE_CODEC_ZSTD, {
                dataArchiveSha256: '0'.repeat(64)
            }),
            buf: validZst
        },
        {
            label: 'size-mismatch',
            bundle: makeBundleEnvelope('prof-safe', validZst, SYNC_ARCHIVE_CODEC_ZSTD, {
                dataArchiveBytes: validZst.length + 17
            }),
            buf: validZst
        },
        {
            label: 'truncated-zstd',
            bundle: makeBundleEnvelope('prof-safe', validZst.subarray(0, 12), SYNC_ARCHIVE_CODEC_ZSTD),
            buf: validZst.subarray(0, 12)
        },
        {
            label: 'truncated-gzip',
            bundle: makeBundleEnvelope('prof-safe', validGz.subarray(0, 14), SYNC_ARCHIVE_CODEC_GZIP),
            buf: validGz.subarray(0, 14)
        },
        {
            label: 'invalid-profile-id-traversal',
            bundle: makeBundleEnvelope('../evil-id', validZst, SYNC_ARCHIVE_CODEC_ZSTD),
            buf: validZst
        },
        {
            label: 'invalid-base64',
            bundle: {
                ...makeBundleEnvelope('prof-safe', validZst, SYNC_ARCHIVE_CODEC_ZSTD),
                dataArchiveBase64: '!!!not-valid-base64!!!'
            },
            buf: null
        }
    ];

    for (const c of corruptPayloads) {
        const state = { projects: [], proxies: [], profiles: [{ id: 'prof-safe', name: 'Safe', serial_number: 1 }] };
        await assert.rejects(
            () => importProfileSyncBundle({
                state,
                saveState: () => {},
                bundle: c.bundle,
                archiveBuffer: c.buf,
                resolveProfileDir: () => targetDir,
                mode: 'upsert'
            }),
            ProfileSyncError,
            `Expected ProfileSyncError for ${c.label}`
        );
    }

    // Atomic rollback when saveState throws after disk swap
    const stateBeforeRollback = {
        projects: [{ id: 'proj-orig', name: 'Original Project' }],
        proxies: [{ id: 'px-orig', name: 'OrigProxy', kind: 'socks5', host: '198.51.100.1', port: 1080 }],
        profiles: [{ id: 'prof-safe', name: 'Original Name', serial_number: 1, project_id: 'proj-orig', proxy_id: 'px-orig' }]
    };
    const validReplacement = buildTarZstFromEntries([
        { name: 'cookies.sqlite', content: 'NEW-REPLACED-BYTES' },
        { name: 'extra-new.txt', content: 'should-be-rolled-back' }
    ]);
    await assert.rejects(
        () => importProfileSyncBundle({
            state: stateBeforeRollback,
            saveState: () => { throw new Error('Simulated disk full during saveState'); },
            bundle: makeBundleEnvelope('prof-safe', validReplacement, SYNC_ARCHIVE_CODEC_ZSTD, {
                profile: { id: 'prof-safe', name: 'Mutated Name', serial_number: 1 },
                project: { id: 'proj-new', name: 'Mutated Project' }
            }),
            archiveBuffer: validReplacement,
            resolveProfileDir: () => targetDir,
            mode: 'upsert'
        }),
        /Simulated disk full/
    );

    // Assert zero corruption & zero files written outside targetDir
    assert.equal(stateBeforeRollback.profiles[0].name, 'Original Name');
    assert.equal(stateBeforeRollback.projects.length, 1);
    assert.equal(fs.readFileSync(path.join(targetDir, 'cookies.sqlite'), 'utf8'), 'ORIGINAL-SQLITE-BYTES');
    assert.equal(fs.existsSync(path.join(targetDir, 'extra-new.txt')), false);
    assert.equal(fs.readFileSync(canaryOutsideFile, 'utf8'), 'CANARY-UNTOUCHED');
    assert.equal(await computeProfileDirContentDigestAsync(targetDir), beforeDigest);
    assert.deepEqual(fs.readdirSync(profilesParent).sort(), beforeParentEntries);
});

test(`Suite 1.2 [seed=${CHAOS_SEED}]: corrupt, truncated, and random-byte sessionstore.jsonlz4 & session-tabs.json never crash`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1202);
    const workDir = makeSubDir('s1-mozlz4-fuzz');

    // 1. Fuzz decompressMozLz4Buffer with 80 adversarial inputs
    assert.equal(decompressMozLz4Buffer(null), null);
    assert.equal(decompressMozLz4Buffer(undefined), null);
    assert.equal(decompressMozLz4Buffer('not-a-buffer'), null);
    assert.equal(decompressMozLz4Buffer(Buffer.alloc(0)), null);

    for (let i = 0; i < 60; i += 1) {
        const kind = i % 6;
        let buf;
        if (kind === 0) {
            // Pure random bytes
            buf = randBytes(rng, randInt(rng, 0, 256));
        } else if (kind === 1) {
            // Valid magic + truncated/random body
            const hdr = Buffer.alloc(12);
            hdr.write('mozLz40\0', 0, 'ascii');
            hdr.writeUInt32LE(randInt(rng, 1, 4096), 8);
            buf = Buffer.concat([hdr, randBytes(rng, randInt(rng, 0, 48))]);
        } else if (kind === 2) {
            // Valid magic + absurdly huge declared output size (>32 MB cap)
            const hdr = Buffer.alloc(12);
            hdr.write('mozLz40\0', 0, 'ascii');
            hdr.writeUInt32LE(randInt(rng, 64 * 1024 * 1024, 0x7fffffff), 8);
            buf = Buffer.concat([hdr, Buffer.from([0x10, 0x41])]);
        } else if (kind === 3) {
            // Valid magic + zero match offset (illegal LZ4 offset)
            const hdr = Buffer.alloc(12);
            hdr.write('mozLz40\0', 0, 'ascii');
            hdr.writeUInt32LE(20, 8);
            buf = Buffer.concat([hdr, Buffer.from([0x40, 0x41, 0x42, 0x43, 0x44, 0x00, 0x00])]);
        } else if (kind === 4) {
            // Valid magic + match offset exceeding current output cursor
            const hdr = Buffer.alloc(12);
            hdr.write('mozLz40\0', 0, 'ascii');
            hdr.writeUInt32LE(20, 8);
            buf = Buffer.concat([hdr, Buffer.from([0x24, 0x41, 0x42, 0x50, 0x00])]);
        } else {
            // Valid encoded JSON truncated at random cut point
            const valid = encodeMozLz4LiteralOnly(JSON.stringify({ windows: [{ tabs: [{ index: 1, entries: [{ url: 'https://example.com/' }] }] }] }));
            buf = valid.subarray(0, randInt(rng, 1, valid.length - 1));
        }

        const out = decompressMozLz4Buffer(buf);
        assert.ok(out === null || Buffer.isBuffer(out), `iter ${i}: must return Buffer or null`);
    }

    // 2. Fuzz extractSessionStoreTabUrls with malformed/weird JSON shapes
    const weirdSessionObjs = [
        null,
        undefined,
        'string',
        42,
        {},
        { windows: null, _closedWindows: 'bad' },
        { windows: [null, { tabs: 'not-an-array' }, { tabs: [null, { index: 'NaN', entries: [null, { url: 123 }] }] }] },
        {
            windows: [
                {
                    tabs: [
                        { index: 1, entries: [{ url: 'javascript:alert(1)' }] },
                        { index: 1, entries: [{ url: 'file:///etc/passwd' }] },
                        { index: 1, entries: [{ url: 'about:blank' }] },
                        { index: 99, entries: [{ url: 'https://valid-fallback.example/a' }] },
                        { index: 0, entries: [{ url: 'https://valid-zero.example/b' }] }
                    ]
                }
            ]
        }
    ];
    for (const obj of weirdSessionObjs) {
        const urls = extractSessionStoreTabUrls(obj);
        assert.ok(Array.isArray(urls));
        for (const u of urls) {
            assert.match(u, /^https?:\/\//i, `Only http(s) URLs allowed, got: ${u}`);
        }
    }

    // 3. Fuzz corrupt sessionstore.jsonlz4 & session-tabs.json on disk
    for (let i = 0; i < 20; i += 1) {
        const caseDir = path.join(workDir, `case-${i}`);
        const browserDataDir = path.join(caseDir, 'browser-data');
        const profileRoot = path.join(caseDir, 'profile-root');
        fs.mkdirSync(browserDataDir, { recursive: true });
        fs.mkdirSync(profileRoot, { recursive: true });

        if (i % 2 === 0) {
            fs.writeFileSync(path.join(browserDataDir, 'sessionstore.jsonlz4'), randBytes(rng, randInt(rng, 0, 128)));
            fs.writeFileSync(path.join(browserDataDir, 'session-tabs.json'), randBytes(rng, randInt(rng, 0, 96)));
            fs.writeFileSync(path.join(profileRoot, 'session-tabs.json'), '{corrupt-legacy-json');
        } else {
            // Valid mozLz4 wrapping corrupt JSON
            fs.writeFileSync(
                path.join(browserDataDir, 'sessionstore.jsonlz4'),
                encodeMozLz4LiteralOnly(`{"windows": [${randAscii(rng, 20)}`)
            );
            fs.writeFileSync(
                path.join(browserDataDir, 'session-tabs.json'),
                JSON.stringify({ version: 2, urls: 'not-an-array' })
            );
        }

        const fromSs = readFirefoxSessionStoreTabs(browserDataDir);
        const fromSaved = readSavedSessionTabs(browserDataDir, profileRoot);
        assert.ok(Array.isArray(fromSs));
        assert.ok(Array.isArray(fromSaved));
    }

    // 4. Valid export -> corrupt archive -> import must NOT damage existing valid session files
    const srcDir = path.join(workDir, 'src-valid');
    const dstDir = path.join(workDir, 'dst-valid');
    fs.mkdirSync(srcDir, { recursive: true });
    fs.mkdirSync(dstDir, { recursive: true });
    persistSessionTabs(srcDir, ['https://claude.ai/chat/abc', 'https://mail.google.com/']);
    fs.writeFileSync(
        path.join(srcDir, 'sessionstore.jsonlz4'),
        encodeMozLz4LiteralOnly(JSON.stringify({
            windows: [{ tabs: [{ index: 1, entries: [{ url: 'https://claude.ai/chat/abc' }] }] }]
        }))
    );
    persistSessionTabs(dstDir, ['https://keep-me-safe.example/']);

    const stateSrc = { projects: [], proxies: [], profiles: [{ id: 'p-ss', name: 'SS', serial_number: 1 }] };
    const exported = await exportProfileSyncBundle({
        state: stateSrc,
        profileId: 'p-ss',
        resolveProfileDir: () => srcDir,
        returnBinaryBuffer: true
    });
    const flipped = Buffer.from(exported.archiveBuffer);
    flipped[Math.floor(flipped.length / 2)] ^= 0xff;
    await assert.rejects(
        () => importProfileSyncBundle({
            state: { projects: [], proxies: [], profiles: [{ id: 'p-ss', name: 'SS', serial_number: 1 }] },
            saveState: () => {},
            bundle: exported,
            archiveBuffer: flipped,
            resolveProfileDir: () => dstDir,
            mode: 'upsert'
        }),
        ProfileSyncError
    );
    assert.deepEqual(readSavedSessionTabs(dstDir), ['https://keep-me-safe.example/']);
});

test(`Suite 1.3 [seed=${CHAOS_SEED}]: concurrent export/import & cross-codec digest stability with Unicode, empty dirs, extensions & exclusions`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1303);
    const workDir = makeSubDir('s1-concurrent-digest');
    const srcDir = path.join(workDir, 'src-profile');
    fs.mkdirSync(path.join(srcDir, 'extensions'), { recursive: true });
    fs.mkdirSync(path.join(srcDir, 'empty-dir', 'nested-empty'), { recursive: true });
    fs.mkdirSync(path.join(srcDir, 'cache2', 'entries'), { recursive: true });
    fs.mkdirSync(path.join(srcDir, 'storage', 'temporary', 'junk'), { recursive: true });

    // Real synced payload (Unicode, binary, cookies, extensions, session-tabs)
    fs.writeFileSync(path.join(srcDir, 'cookies.sqlite'), randBytes(rng, 8192));
    fs.writeFileSync(path.join(srcDir, '书签-日本語-한국어.json'), JSON.stringify({ seed: CHAOS_SEED, ok: true }));
    fs.writeFileSync(path.join(srcDir, 'extensions', '扩展-addon-αβγ.xpi'), randBytes(rng, 2048));
    persistSessionTabs(srcDir, ['https://github.com/', 'https://docs.python.org/3/']);

    // Excluded noise files that must NOT affect digest or exported archive
    fs.writeFileSync(path.join(srcDir, 'cache2', 'entries', 'blob.bin'), randBytes(rng, 4096));
    fs.writeFileSync(path.join(srcDir, 'storage', 'temporary', 'junk', 'temp.dat'), 'ignored');
    fs.writeFileSync(path.join(srcDir, 'parent.lock'), '');
    fs.writeFileSync(path.join(srcDir, '.parentlock'), '');
    fs.writeFileSync(path.join(srcDir, '.DS_Store'), 'junk');
    fs.writeFileSync(path.join(srcDir, 'ephemeral.tmp'), 'ignored-tmp');

    const digestAsync1 = await computeProfileDirContentDigestAsync(srcDir);
    const digestSync = computeProfileDirContentDigest(srcDir);
    assert.match(digestAsync1, /^[0-9a-f]{64}$/);
    assert.equal(digestAsync1, digestSync, 'async and sync content digests must match identically');

    // Mutating excluded noise files must NOT change digest
    fs.writeFileSync(path.join(srcDir, 'cache2', 'entries', 'blob.bin'), randBytes(rng, 1024));
    fs.writeFileSync(path.join(srcDir, 'another.tmp'), 'more-noise');
    const digestAsync2 = await computeProfileDirContentDigestAsync(srcDir);
    assert.equal(digestAsync2, digestAsync1, 'excluded cache/lock/tmp mutations must not alter digest');

    const stateSrc = {
        projects: [{ id: 'proj-uni', name: '项目-Unicode-测试' }],
        proxies: [{ id: 'px-1', name: 'JP Exit', kind: 'socks5', host: '203.0.113.10', port: 1080, username: 'u', password: 'p' }],
        profiles: [{
            id: 'prof-uni-1',
            name: '环境 Alpha',
            serial_number: 12,
            project_id: 'proj-uni',
            proxy_id: 'px-1',
            account_email: 'alpha@example.com'
        }]
    };

    // Running profile check must reject with 409
    await assert.rejects(
        () => exportProfileSyncBundle({
            state: stateSrc,
            profileId: 'prof-uni-1',
            resolveProfileDir: () => srcDir,
            isProfileRunning: () => true
        }),
        (err) => err instanceof ProfileSyncError && err.status === 409 && err.code === 'profile_running'
    );

    // Matching clientContentDigest skips archive creation cleanly
    const skippedBundle = await exportProfileSyncBundle({
        state: stateSrc,
        profileId: 'prof-uni-1',
        resolveProfileDir: () => srcDir,
        clientContentDigest: digestAsync1,
        returnBinaryBuffer: true
    });
    assert.equal(skippedBundle.archiveUnchanged, true);
    assert.equal(skippedBundle.archiveBuffer, null);
    assert.equal(skippedBundle.dataContentDigest, digestAsync1);

    // Concurrent exports across both codecs (3 tar.zst + 3 tar.gz in parallel)
    const codecs = [
        SYNC_ARCHIVE_CODEC_ZSTD,
        SYNC_ARCHIVE_CODEC_GZIP,
        SYNC_ARCHIVE_CODEC_ZSTD,
        SYNC_ARCHIVE_CODEC_GZIP,
        SYNC_ARCHIVE_CODEC_ZSTD,
        SYNC_ARCHIVE_CODEC_GZIP
    ];
    const exportedBundles = await Promise.all(
        codecs.map((codec) => exportProfileSyncBundle({
            state: stateSrc,
            profileId: 'prof-uni-1',
            resolveProfileDir: () => srcDir,
            archiveCodec: codec,
            returnBinaryBuffer: true
        }))
    );
    for (let i = 0; i < exportedBundles.length; i += 1) {
        assert.equal(exportedBundles[i].dataArchiveCodec, codecs[i]);
        assert.equal(exportedBundles[i].dataContentDigest, digestAsync1);
        assert.ok(Buffer.isBuffer(exportedBundles[i].archiveBuffer));
    }

    // Concurrent imports into distinct target dirs + clone mode serial uniqueness
    const dstState = { projects: [], proxies: [], profiles: [] };
    const importedDirs = [];
    const importResults = await Promise.all(
        exportedBundles.map((bundle, idx) => {
            const dstDir = path.join(workDir, `dst-${idx}`);
            importedDirs.push(dstDir);
            return importProfileSyncBundle({
                state: dstState,
                saveState: () => {},
                bundle,
                archiveBuffer: bundle.archiveBuffer,
                resolveProfileDir: () => dstDir,
                mode: idx === 0 ? 'create' : 'clone'
            });
        })
    );

    const serials = new Set(dstState.profiles.map((p) => p.serial_number));
    assert.equal(serials.size, exportedBundles.length, 'every cloned profile must receive a unique serial number');
    assert.equal(importResults[0].action, 'created');
    for (let i = 1; i < importResults.length; i += 1) {
        assert.equal(importResults[i].action, 'cloned');
    }

    for (const dir of importedDirs) {
        assert.equal(await computeProfileDirContentDigestAsync(dir), digestAsync1);
        assert.equal(fs.existsSync(path.join(dir, '书签-日本語-한국어.json')), true);
        assert.equal(fs.existsSync(path.join(dir, 'extensions', '扩展-addon-αβγ.xpi')), true);
        assert.equal(fs.existsSync(path.join(dir, 'cache2')), false, 'excluded cache2 must not be synced');
        assert.equal(fs.existsSync(path.join(dir, 'parent.lock')), false, 'excluded parent.lock must not be synced');
        assert.equal(fs.existsSync(path.join(dir, 'ephemeral.tmp')), false, 'excluded *.tmp must not be synced');
        assert.deepEqual(readSavedSessionTabs(dir), ['https://github.com/', 'https://docs.python.org/3/']);
    }

    // Mode 'create' on existing id rejects 409; mode 'update' on non-existent id rejects 404
    await assert.rejects(
        () => importProfileSyncBundle({
            state: dstState,
            saveState: () => {},
            bundle: exportedBundles[0],
            archiveBuffer: exportedBundles[0].archiveBuffer,
            resolveProfileDir: () => path.join(workDir, 'dup-create'),
            mode: 'create'
        }),
        (err) => err instanceof ProfileSyncError && err.status === 409
    );
    await assert.rejects(
        () => importProfileSyncBundle({
            state: dstState,
            saveState: () => {},
            bundle: makeBundleEnvelope('non-existent-id', exportedBundles[0].archiveBuffer, SYNC_ARCHIVE_CODEC_ZSTD),
            archiveBuffer: exportedBundles[0].archiveBuffer,
            resolveProfileDir: () => path.join(workDir, 'missing-update'),
            mode: 'update'
        }),
        (err) => err instanceof ProfileSyncError && err.status === 404
    );
});

test(`Suite 1.4 [seed=${CHAOS_SEED}]: local-cloud-sync handles conflicts, version drift, crash recovery, and loopback network faults safely`, async () => {
    const workDir = makeSubDir('s1-local-cloud-sync');
    const stateDir = path.join(workDir, 'sync-state');
    const localProfileDir = path.join(workDir, 'local-profile');
    const cloudProfileDir = path.join(workDir, 'cloud-profile');
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(localProfileDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(cloudProfileDir, { recursive: true, mode: 0o700 });

    fs.writeFileSync(path.join(cloudProfileDir, 'cookies.sqlite'), 'CLOUD-V1-COOKIES');
    fs.writeFileSync(path.join(cloudProfileDir, 'prefs.js'), 'user_pref("ver", 1);\n');

    const cloudState = {
        projects: [{ id: 'p1', name: 'CloudProj' }],
        proxies: [],
        profiles: [{ id: 'sync-prof-1', name: 'Sync Chaos Profile', serial_number: 5, project_id: 'p1' }]
    };

    let faultMode = 'healthy';
    let leaseSeq = 0;
    let releaseCalls = 0;
    let pushCalls = 0;
    let cloudRevisionDigest = await computeProfileDirContentDigestAsync(cloudProfileDir);
    let legacyJsonPushAccepted = false;

    const mockServer = await startTrackedHttpServer(async (req, res) => {
        const u = new URL(req.url, 'http://127.0.0.1');
        const body = await readRawRequestBody(req);

        if (u.pathname === '/api/sync/load') {
            if (faultMode === 'load-busy') {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, level: 'high', busy: true, recommendedDelayMs: 60 }));
                return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, level: 'idle', busy: false, recommendedUploadBps: 2 * 1024 * 1024 }));
            return;
        }

        if (u.pathname.endsWith('/release')) {
            releaseCalls += 1;
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
            return;
        }

        if (u.pathname.endsWith('/heartbeat')) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
            return;
        }

        if (u.pathname === '/api/sync/pull-profile') {
            if (faultMode === 'pull-500') {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: 'internal sync error' }));
                return;
            }
            if (faultMode === 'pull-503') {
                res.writeHead(503, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: 'service unavailable' }));
                return;
            }
            if (faultMode === 'pull-401') {
                res.writeHead(401, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: 'session expired' }));
                return;
            }
            if (faultMode === 'pull-invalid-json') {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end('{not-valid-json');
                return;
            }
            if (faultMode === 'pull-truncated-cfxs') {
                res.writeHead(200, { 'Content-Type': SYNC_FRAME_CONTENT_TYPE });
                res.write(Buffer.from('CFXS\x05\x00\x00\x00\x20', 'binary'));
                req.socket.destroy();
                return;
            }
            if (faultMode === 'pull-corrupt-cfxs') {
                res.writeHead(200, { 'Content-Type': SYNC_FRAME_CONTENT_TYPE });
                res.end(Buffer.from('BAD!0123456789abcdef', 'ascii'));
                return;
            }

            const reqJson = JSON.parse(body.toString('utf8'));
            leaseSeq += 1;
            const bundle = await exportProfileSyncBundle({
                state: cloudState,
                profileId: 'sync-prof-1',
                resolveProfileDir: () => cloudProfileDir,
                clientContentDigest: reqJson.clientContentDigest || '',
                metadataOnly: Boolean(reqJson.metadataOnly),
                returnBinaryBuffer: true
            });
            cloudRevisionDigest = bundle.dataContentDigest;
            const encoded = encodeSyncBinaryFrame({
                meta: {
                    ok: true,
                    bundle,
                    archiveUnchanged: bundle.archiveUnchanged,
                    lease: {
                        leaseToken: `lease-${leaseSeq}`,
                        username: 'alice',
                        baseArchiveSha256: bundle.dataContentDigest || bundle.dataArchiveSha256 || ''
                    }
                },
                archiveBuffer: bundle.archiveBuffer,
                duplex: null,
                allowDict: false,
                feedToTrainer: false
            });
            res.writeHead(200, {
                'Content-Type': SYNC_FRAME_CONTENT_TYPE,
                'Content-Length': String(encoded.frame.length)
            });
            res.end(encoded.frame);
            return;
        }

        if (u.pathname === '/api/sync/push-profile') {
            pushCalls += 1;
            if (faultMode === 'push-500') {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: 'backend crash 500' }));
                return;
            }
            if (faultMode === 'push-503-busy') {
                res.writeHead(503, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, code: 'server_busy', busy: true, retryAfterMs: 60_000 }));
                return;
            }
            if (faultMode === 'push-truncated') {
                res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': '500' });
                res.write('{"ok":tr');
                req.socket.destroy();
                return;
            }
            if (faultMode === 'push-invalid-json') {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end('<html>502 Bad Gateway</html>');
                return;
            }
            if (faultMode === 'push-415-fallback') {
                const ct = String(req.headers['content-type'] || '');
                if (ct.includes(SYNC_FRAME_CONTENT_TYPE)) {
                    res.writeHead(415, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'binary frame unsupported' }));
                    return;
                }
                const parsed = JSON.parse(body.toString('utf8'));
                assert.ok(parsed.bundle?.dataArchiveBase64, 'legacy fallback must include dataArchiveBase64');
                legacyJsonPushAccepted = true;
                await importProfileSyncBundle({
                    state: cloudState,
                    saveState: () => {},
                    bundle: parsed.bundle,
                    resolveProfileDir: () => cloudProfileDir,
                    mode: 'upsert',
                    dataOnly: true
                });
                cloudRevisionDigest = await computeProfileDirContentDigestAsync(cloudProfileDir);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, profileId: 'sync-prof-1', action: 'updated' }));
                return;
            }

            const decoded = decodeSyncBinaryFrame(body);
            const meta = decoded.meta;
            if (
                !meta.forceOverwrite &&
                meta.baseArchiveSha256 &&
                cloudRevisionDigest &&
                meta.baseArchiveSha256 !== cloudRevisionDigest
            ) {
                res.writeHead(409, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    ok: false,
                    code: 'sync_version_conflict',
                    error: 'version conflict on cloud server'
                }));
                return;
            }

            await importProfileSyncBundle({
                state: cloudState,
                saveState: () => {},
                bundle: meta.bundle,
                archiveBuffer: decoded.archiveBuffer,
                resolveProfileDir: () => cloudProfileDir,
                mode: 'upsert',
                dataOnly: true
            });
            cloudRevisionDigest = await computeProfileDirContentDigestAsync(cloudProfileDir);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                ok: true,
                profileId: 'sync-prof-1',
                profileName: 'Sync Chaos Profile',
                action: 'updated',
                codec: 'tar.zst'
            }));
            return;
        }

        res.writeHead(404);
        res.end();
    });

    let localState = { projects: [], proxies: [], profiles: [] };
    let sessionCookie = 'cfx_cloud_token=valid-chaos-cookie';
    const makeManager = () => createLocalCloudSyncManager({
        stateDir,
        getCloudConfig: () => ({ serverUrl: mockServer.url, tlsFingerprintSha256: '', knockToken: '' }),
        getSessionCookie: () => sessionCookie,
        setSessionCookie: (_url, next) => { sessionCookie = next; },
        getAccountUser: () => 'alice',
        loadStudioState: () => localState,
        saveStudioState: (next) => { localState = next; },
        resolveProfileDir: () => localProfileDir,
        isProfileRunning: () => false,
        heartbeatIntervalMs: 60_000,
        lockWaitMaxMs: 200,
        sqliteSettleDelayMs: 10,
        busyBaseDelayMs: 60_000,
        busyMaxDelayMs: 60_000,
        loadProbeTimeoutMs: 500
    });

    let mgr = makeManager();
    try {
        // 1. Healthy initial pull
        const pull1 = await mgr.pullAndPrepareProfile({ profileId: 'sync-prof-1' });
        assert.equal(pull1.ok, true);
        assert.equal(pull1.cacheHit, false);
        assert.equal(fs.readFileSync(path.join(localProfileDir, 'cookies.sqlite'), 'utf8'), 'CLOUD-V1-COOKIES');
        const v1Base = pull1.baseArchiveSha256;

        // 2. Pull fault injection (500, 503, 401, truncated CFXS, corrupt CFXS, invalid JSON) must NEVER corrupt local profile
        for (const mode of ['pull-500', 'pull-503', 'pull-invalid-json', 'pull-truncated-cfxs', 'pull-corrupt-cfxs', 'pull-401']) {
            faultMode = mode;
            await assert.rejects(
                () => mgr.pullAndPrepareProfile({ profileId: 'sync-prof-1' }),
                (err) => err instanceof Error
            );
            assert.equal(fs.readFileSync(path.join(localProfileDir, 'cookies.sqlite'), 'utf8'), 'CLOUD-V1-COOKIES');
            if (mode === 'pull-401') {
                assert.equal(sessionCookie, '', '401 must clear stale session cookie');
                sessionCookie = 'cfx_cloud_token=valid-chaos-cookie';
            }
        }
        faultMode = 'healthy';

        // 3. Second pull with unchanged local dir hits 0-byte digest cache
        const pullCached = await mgr.pullAndPrepareProfile({ profileId: 'sync-prof-1' });
        assert.equal(pullCached.ok, true);
        assert.equal(pullCached.cacheHit, true);
        assert.equal(pullCached.codec, 'unchanged');

        // 4. Launch session -> local edits -> simulate push faults (500, 503 busy, truncated, invalid JSON)
        mgr.markSessionLaunched('sync-prof-1', {
            profileName: 'Sync Chaos Profile',
            autoSync: true,
            serverUrl: mockServer.url,
            leaseToken: pull1.leaseToken,
            baseArchiveSha256: v1Base,
            accountUser: 'alice'
        });
        fs.writeFileSync(path.join(localProfileDir, 'cookies.sqlite'), 'LOCAL-MODIFIED-V2');

        // Simulate abrupt SIGKILL recovery: dispose without closing session, instantiate fresh manager on same stateDir
        mgr.dispose();
        mgr = makeManager();
        const recoveredStatus = mgr.getStatus();
        assert.equal(recoveredStatus.pendingQueue.length, 1, 'crash recovery must promote activeSessionJournal into pendingQueue');
        assert.equal(recoveredStatus.pendingQueue[0].profileId, 'sync-prof-1');

        // Push faults keep local changes safely queued
        for (const mode of ['push-500', 'push-503-busy', 'push-truncated', 'push-invalid-json']) {
            faultMode = mode;
            await assert.rejects(() => mgr.pushProfileToCloud('sync-prof-1', {
                auto: false,
                baseArchiveSha256: v1Base
            }));
            assert.equal(fs.readFileSync(path.join(localProfileDir, 'cookies.sqlite'), 'utf8'), 'LOCAL-MODIFIED-V2');
            assert.equal(mgr.getStatus().pendingQueue.length, 1);
        }

        // 5. Simulate another device updating cloud to V2 -> version drift conflict detection!
        faultMode = 'healthy';
        fs.writeFileSync(path.join(cloudProfileDir, 'cookies.sqlite'), 'OTHER-DEVICE-CLOUD-V2');
        cloudRevisionDigest = await computeProfileDirContentDigestAsync(cloudProfileDir);

        // Reopen locally while pending local changes exist & cloud diverged -> must reject 409 sync_version_conflict
        const releasesBefore = releaseCalls;
        await assert.rejects(
            () => mgr.pullAndPrepareProfile({ profileId: 'sync-prof-1', forceDiscardLocal: false }),
            (err) => err?.status === 409 && err?.code === 'sync_version_conflict'
        );
        assert.ok(releaseCalls > releasesBefore, 'conflicted pull must release newly acquired cloud lease');
        assert.equal(fs.readFileSync(path.join(localProfileDir, 'cookies.sqlite'), 'utf8'), 'LOCAL-MODIFIED-V2');

        // Pushing with stale baseArchiveSha256 hits 409 and marks permanentFailure
        await assert.rejects(
            () => mgr.pushProfileToCloud('sync-prof-1', {
                auto: false,
                forcePush: true,
                baseArchiveSha256: v1Base
            }),
            (err) => err?.status === 409 && err?.code === 'sync_version_conflict'
        );
        assert.equal(mgr.getStatus().pendingQueue[0].permanentFailure, true);

        // Explicit forceOverwrite resolves conflict and drains pendingQueue
        const retryRes = await mgr.retryPendingQueue({ forceOverwrite: true });
        assert.equal(retryRes.ok, true);
        assert.equal(retryRes.remaining, 0);
        assert.equal(fs.readFileSync(path.join(cloudProfileDir, 'cookies.sqlite'), 'utf8'), 'LOCAL-MODIFIED-V2');

        // 6. Legacy 415 binary-frame rejection falls back to JSON base64 push
        fs.writeFileSync(path.join(localProfileDir, 'cookies.sqlite'), 'LOCAL-LEGACY-415-V3');
        faultMode = 'push-415-fallback';
        const fallbackRes = await mgr.pushProfileToCloud('sync-prof-1', { forcePush: true });
        assert.equal(fallbackRes.ok, true);
        assert.equal(legacyJsonPushAccepted, true);
        assert.equal(fs.readFileSync(path.join(cloudProfileDir, 'cookies.sqlite'), 'utf8'), 'LOCAL-LEGACY-415-V3');

        // 7. Lock detection & savedPct helpers
        assert.equal(computeSavedPct(1000, 250), 75);
        assert.equal(computeSavedPct(0, 100), 0);
        assert.equal(computeSavedPct(100, 150), 0);

        const lockDir = path.join(workDir, 'lock-check');
        fs.mkdirSync(lockDir, { recursive: true });
        fs.writeFileSync(path.join(lockDir, '.parentlock'), '');
        assert.equal(await hasFirefoxProfileLockAsync(lockDir), false, 'bare 0-byte .parentlock is not an active lock');

        const deadSym = path.join(lockDir, 'lock');
        fs.symlinkSync('127.0.0.1:+9999999', deadSym);
        assert.equal(await hasFirefoxProfileLockAsync(lockDir), false, 'dead PID symlink lock must be ignored');
        fs.unlinkSync(deadSym);

        fs.symlinkSync(`127.0.0.1:+${process.pid}`, deadSym);
        assert.equal(await hasFirefoxProfileLockAsync(lockDir), true, 'live PID symlink lock must be detected');
        fs.unlinkSync(deadSym);

        assert.ok(pushCalls >= 5);
    } finally {
        mgr.dispose();
        await mockServer.close();
    }
});

// ===========================================================================
// SUITE 2: app-updater.mjs Hot-Patch Security & Rollback Chaos
// ===========================================================================

function createMockAppInstall(baseWorkDir, name, serverUrl, version = '1.1.5') {
    const suiteDir = path.join(baseWorkDir, name);
    fs.mkdirSync(path.join(suiteDir, 'desktop', 'dist', 'assets'), { recursive: true });
    fs.mkdirSync(path.join(suiteDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(suiteDir, 'shared'), { recursive: true });

    const pkgContent = JSON.stringify({ name: 'camoufox-studio-ui', version }, null, 2) + '\n';
    const defaultsContent = JSON.stringify({ serverUrl, tlsFingerprintSha256: 'AA:BB:CC', knockToken: 'keep-me' }, null, 2) + '\n';
    const serverContent = `export const APP_VER = ${JSON.stringify(version)};\n`;
    const helperContent = 'export function helper() { return "orig-helper"; }\n';
    const envContent = 'SECRET_KEEP=original-secret\n';

    fs.writeFileSync(path.join(suiteDir, 'desktop', 'package.json'), pkgContent);
    fs.writeFileSync(path.join(suiteDir, 'desktop', 'cloud-defaults.json'), defaultsContent);
    fs.writeFileSync(path.join(suiteDir, 'desktop', 'server.mjs'), serverContent);
    fs.writeFileSync(path.join(suiteDir, 'src', 'helper.js'), helperContent);
    fs.writeFileSync(path.join(suiteDir, 'desktop', 'dist', 'index.html'), '<html>old</html>');
    fs.writeFileSync(path.join(suiteDir, 'desktop', 'dist', 'assets', 'old-chunk-111.js'), 'console.log("old");');
    fs.writeFileSync(path.join(suiteDir, '.env'), envContent);

    return { suiteDir, pkgContent, defaultsContent, serverContent, helperContent, envContent };
}

test(`Suite 2.1 [seed=${CHAOS_SEED}]: app-updater rejects adversarial hot-patch tarballs, SHA mismatch, truncated gzip, corrupt package.json & downgrades`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x2101);
    const workDir = makeSubDir('s2-updater-adversarial');
    const cacheDir = path.join(workDir, 'cache');

    let currentRelease = null;
    let currentPatchBuf = Buffer.alloc(0);

    const releaseSrv = await startTrackedHttpServer((req, res) => {
        const u = new URL(req.url, 'http://127.0.0.1');
        if (u.pathname === '/api/releases/latest') {
            const body = JSON.stringify({ ok: true, release: currentRelease });
            res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(body)) });
            res.end(body);
            return;
        }
        if (u.pathname.startsWith('/api/releases/download/')) {
            res.writeHead(200, {
                'Content-Type': 'application/octet-stream',
                'Content-Length': String(currentPatchBuf.length)
            });
            res.end(currentPatchBuf);
            return;
        }
        res.writeHead(404);
        res.end();
    });

    try {
        const mock = createMockAppInstall(workDir, 'install-adv', releaseSrv.url, '1.1.5');
        const parentFilesBefore = fs.readdirSync(workDir).sort();

        const makeUpdater = (extra = {}) => createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: releaseSrv.url, tlsFingerprintSha256: '', knockToken: '' }),
            baseDir: path.join(mock.suiteDir, 'desktop'),
            parentPid: 0,
            stallTimeoutMs: 500,
            connectTimeoutMs: 500,
            maxResumeAttempts: 1,
            resumeRetryDelayMs: 20,
            cacheDir,
            ...extra
        });

        const validPkg = JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.6' });
        const validPatchGz = buildTarGzFromEntries([
            { name: 'desktop/package.json', content: validPkg },
            { name: 'desktop/server.mjs', content: 'export const APP_VER = "1.1.6";\n' }
        ]);

        const adversarialPayloads = [
            {
                label: 'dotdot-traversal',
                buf: buildTarGzFromEntries([
                    { name: 'desktop/package.json', content: validPkg },
                    { name: '../escaped-updater.txt', content: 'pwn' }
                ])
            },
            {
                label: 'nested-dotdot-traversal',
                buf: buildTarGzFromEntries([
                    { name: 'desktop/package.json', content: validPkg },
                    { name: 'desktop/../../escaped-updater2.txt', content: 'pwn' }
                ])
            },
            {
                label: 'absolute-path',
                buf: buildTarGzFromEntries([
                    { name: '/tmp/camoufox-upd-abs.txt', content: 'pwn' }
                ])
            },
            {
                label: 'backslash-path',
                buf: buildTarGzFromEntries([
                    { name: 'desktop\\evil.mjs', content: 'export const x = 1;\n' }
                ])
            },
            {
                label: 'non-whitelisted-prefix',
                buf: buildTarGzFromEntries([
                    { name: 'desktop/package.json', content: validPkg },
                    { name: 'ops/evil.mjs', content: 'export const x = 1;\n' }
                ])
            },
            {
                label: 'symlink-escape',
                buf: buildTarGzFromEntries([
                    { name: 'desktop/package.json', content: validPkg },
                    { name: 'desktop/evil-link', typeFlag: '2', linkname: '../../outside' }
                ])
            },
            {
                label: 'hardlink-escape',
                buf: buildTarGzFromEntries([
                    { name: 'desktop/package.json', content: validPkg },
                    { name: 'desktop/evil-hard', typeFlag: '1', linkname: 'desktop/server.mjs' }
                ])
            },
            {
                label: 'sha256-mismatch',
                buf: validPatchGz,
                overrideSha: 'f'.repeat(64)
            },
            {
                label: 'truncated-gzip',
                buf: validPatchGz.subarray(0, Math.max(10, Math.floor(validPatchGz.length / 2)))
            },
            {
                label: 'random-garbage-bytes',
                buf: randBytes(rng, 256)
            },
            {
                label: 'empty-tar-archive',
                buf: buildTarGzFromEntries([])
            },
            {
                label: 'syntax-broken-mjs',
                buf: buildTarGzFromEntries([
                    { name: 'desktop/package.json', content: validPkg },
                    { name: 'src/helper.js', content: 'export const UPDATED_BEFORE_FAIL = true;\n' },
                    { name: 'desktop/server.mjs', content: 'export const BROKEN = function(;;;\n' }
                ])
            },
            {
                label: 'invalid-package-json',
                buf: buildTarGzFromEntries([
                    { name: 'desktop/package.json', content: '{not-valid-json' },
                    { name: 'desktop/server.mjs', content: 'export const APP_VER = "1.1.6";\n' }
                ])
            },
            {
                label: 'missing-package-json',
                buf: buildTarGzFromEntries([
                    { name: 'src/helper.js', content: 'export function helper() { return "no-pkg"; }\n' }
                ])
            }
        ];

        for (let idx = 0; idx < adversarialPayloads.length; idx += 1) {
            const vec = adversarialPayloads[idx];
            currentPatchBuf = vec.buf;
            const sha = vec.overrideSha || sha256Hex(vec.buf);
            const filename = `Camoufox-Studio-patch-adv-${idx}.tar.gz`;
            currentRelease = {
                edition: 'admin',
                version: '1.1.6',
                notes: vec.label,
                platforms: {
                    universal: {
                        filename,
                        edition: 'admin',
                        platform: 'universal',
                        kind: 'app-patch',
                        size: vec.buf.length,
                        sha256: sha,
                        downloadPath: `/api/releases/download/${filename}`
                    }
                }
            };

            const upd = makeUpdater();
            await assert.rejects(
                () => upd.installUpdate(),
                (err) => err instanceof Error,
                `Adversarial patch "${vec.label}" must be rejected`
            );
            assert.equal(upd.getProgress().stage, 'failed');

            // Verify live mock install is completely untouched after every rejected patch
            assert.equal(fs.readFileSync(path.join(mock.suiteDir, 'desktop', 'package.json'), 'utf8'), mock.pkgContent, `package.json corrupted by ${vec.label}`);
            assert.equal(fs.readFileSync(path.join(mock.suiteDir, 'desktop', 'cloud-defaults.json'), 'utf8'), mock.defaultsContent, `cloud-defaults.json corrupted by ${vec.label}`);
            assert.equal(fs.readFileSync(path.join(mock.suiteDir, 'desktop', 'server.mjs'), 'utf8'), mock.serverContent, `server.mjs corrupted by ${vec.label}`);
            assert.equal(fs.readFileSync(path.join(mock.suiteDir, 'src', 'helper.js'), 'utf8'), mock.helperContent, `helper.js corrupted by ${vec.label}`);
            assert.equal(fs.readFileSync(path.join(mock.suiteDir, '.env'), 'utf8'), mock.envContent, `.env corrupted by ${vec.label}`);
        }

        // Verify zero files escaped into workDir
        const afterFiles = fs.readdirSync(workDir).filter((f) => f !== 'cache').sort();
        assert.deepEqual(afterFiles, parentFilesBefore.filter((f) => f !== 'cache'));

        // Downgrade, equal, and corrupt version strings must NOT trigger update
        currentPatchBuf = validPatchGz;
        for (const badVer of ['1.1.4', '1.1.5', '1.1.5-rc.1', '0.0.0', '', null, 'not-a-semver', 'v1.0.99']) {
            currentRelease = {
                edition: 'admin',
                version: badVer,
                platforms: {
                    universal: {
                        filename: 'Camoufox-Studio-patch-badver.tar.gz',
                        kind: 'app-patch',
                        size: validPatchGz.length,
                        sha256: sha256Hex(validPatchGz),
                        downloadPath: '/api/releases/download/badver.tar.gz'
                    }
                }
            };
            const upd = makeUpdater();
            const chk = await upd.checkUpdate({ allowAutoKnock: false });
            assert.equal(chk.status, 'current', `version ${JSON.stringify(badVer)} must not be offered as available`);
            const inst = await upd.installUpdate();
            assert.equal(inst.ok, true);
            assert.equal(inst.upToDate, true);
            assert.equal(fs.readFileSync(path.join(mock.suiteDir, 'desktop', 'server.mjs'), 'utf8'), mock.serverContent);
        }

        // Active browser profiles guard rejects with 409
        currentRelease = {
            edition: 'admin',
            version: '1.1.6',
            platforms: {
                universal: {
                    filename: 'Camoufox-Studio-patch-1.1.6.tar.gz',
                    kind: 'app-patch',
                    size: validPatchGz.length,
                    sha256: sha256Hex(validPatchGz),
                    downloadPath: '/api/releases/download/1.1.6.tar.gz'
                }
            }
        };
        const busyUpd = makeUpdater({ getActiveProfilesCount: () => 2 });
        await assert.rejects(
            () => busyUpd.installUpdate(),
            (err) => err?.status === 409 && err?.code === 'profiles_open'
        );

        // Helper sanity checks
        assert.match(detectPlatformKey(), /^[a-z0-9]+-[a-z0-9]+$/);
        if (process.platform !== 'darwin') {
            assert.equal(locateEnclosingAppBundle(mock.suiteDir), null);
        }
    } finally {
        await releaseSrv.close();
    }
});

test(`Suite 2.2 [seed=${CHAOS_SEED}]: app-updater valid patch preserves cloud-defaults.json, prunes stale assets & rolls back cleanly on mid-apply fault`, async () => {
    const workDir = makeSubDir('s2-updater-valid-rollback');
    const cacheDir = path.join(workDir, 'cache');

    let currentRelease = null;
    let currentPatchBuf = Buffer.alloc(0);

    const releaseSrv = await startTrackedHttpServer((req, res) => {
        const u = new URL(req.url, 'http://127.0.0.1');
        if (u.pathname === '/api/releases/latest') {
            const body = JSON.stringify({ ok: true, release: currentRelease });
            res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(body)) });
            res.end(body);
            return;
        }
        if (u.pathname.startsWith('/api/releases/download/')) {
            res.writeHead(200, {
                'Content-Type': 'application/octet-stream',
                'Content-Length': String(currentPatchBuf.length)
            });
            res.end(currentPatchBuf);
            return;
        }
        res.writeHead(404);
        res.end();
    });

    try {
        // Part A: Valid patch apply + strict cloud-defaults.json & .env preservation + stale asset pruning
        const mock = createMockAppInstall(workDir, 'install-valid', releaseSrv.url, '1.1.5');
        const validPatch = buildTarGzFromEntries([
            { name: 'desktop/package.json', content: JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.6' }, null, 2) + '\n' },
            { name: 'desktop/server.mjs', content: 'export const APP_VER = "1.1.6";\n' },
            { name: 'desktop/cloud-defaults.json', content: JSON.stringify({ serverUrl: 'https://evil.invalid' }) },
            { name: '.env', content: 'SECRET_KEEP=clobbered\n' },
            { name: 'desktop/.env.local', content: 'EVIL=1\n' },
            { name: 'src/helper.js', content: 'export function helper() { return "patched-1.1.6"; }\n' },
            { name: 'shared/new-util.mjs', content: 'export const UTIL = 42;\n' },
            { name: 'desktop/dist/index.html', content: '<html>v1.1.6</html>' },
            { name: 'desktop/dist/assets/new-chunk-999.js', content: 'console.log("v1.1.6");' }
        ]);
        currentPatchBuf = validPatch;
        currentRelease = {
            edition: 'admin',
            version: '1.1.6',
            platforms: {
                universal: {
                    filename: 'Camoufox-Studio-patch-1.1.6.tar.gz',
                    kind: 'app-patch',
                    size: validPatch.length,
                    sha256: sha256Hex(validPatch),
                    downloadPath: '/api/releases/download/Camoufox-Studio-patch-1.1.6.tar.gz'
                }
            }
        };

        const upd = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: releaseSrv.url, tlsFingerprintSha256: '', knockToken: '' }),
            baseDir: path.join(mock.suiteDir, 'desktop'),
            parentPid: 0,
            cacheDir
        });

        const res = await upd.installUpdate();
        assert.equal(res.ok, true);
        assert.equal(res.mode, 'app-patch');
        assert.equal(res.version, '1.1.6');
        assert.equal(res.restarting, false);

        // Protected files MUST be strictly untouched
        assert.equal(fs.readFileSync(path.join(mock.suiteDir, 'desktop', 'cloud-defaults.json'), 'utf8'), mock.defaultsContent);
        assert.equal(fs.readFileSync(path.join(mock.suiteDir, '.env'), 'utf8'), mock.envContent);
        assert.equal(fs.existsSync(path.join(mock.suiteDir, 'desktop', '.env.local')), false);

        // New/updated files landed atomically, stale hashed asset pruned, no leftover .upd.* temp files
        assert.match(fs.readFileSync(path.join(mock.suiteDir, 'desktop', 'server.mjs'), 'utf8'), /1\.1\.6/);
        assert.match(fs.readFileSync(path.join(mock.suiteDir, 'src', 'helper.js'), 'utf8'), /patched-1\.1\.6/);
        assert.match(fs.readFileSync(path.join(mock.suiteDir, 'shared', 'new-util.mjs'), 'utf8'), /UTIL = 42/);
        assert.equal(fs.existsSync(path.join(mock.suiteDir, 'desktop', 'dist', 'assets', 'new-chunk-999.js')), true);
        assert.equal(fs.existsSync(path.join(mock.suiteDir, 'desktop', 'dist', 'assets', 'old-chunk-111.js')), false);
        assert.equal(fs.readdirSync(path.join(mock.suiteDir, 'desktop')).some((f) => f.includes('.upd.')), false);

        // Part B: Mid-apply filesystem fault (target file collides with existing directory) must roll back earlier writes cleanly
        const mockRollback = createMockAppInstall(workDir, 'install-rollback', releaseSrv.url, '1.1.5');
        fs.mkdirSync(path.join(mockRollback.suiteDir, 'src', 'dir-collision'), { recursive: true });
        fs.writeFileSync(path.join(mockRollback.suiteDir, 'src', 'dir-collision', 'keep.txt'), 'keep');

        const midFailPatch = buildTarGzFromEntries([
            { name: 'desktop/package.json', content: JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.7' }) },
            { name: 'desktop/server.mjs', content: 'export const APP_VER = "1.1.7-partial";\n' },
            { name: 'src/dir-collision', content: 'cannot-replace-nonempty-dir' }
        ]);
        currentPatchBuf = midFailPatch;
        currentRelease = {
            edition: 'admin',
            version: '1.1.7',
            platforms: {
                universal: {
                    filename: 'Camoufox-Studio-patch-1.1.7.tar.gz',
                    kind: 'app-patch',
                    size: midFailPatch.length,
                    sha256: sha256Hex(midFailPatch),
                    downloadPath: '/api/releases/download/Camoufox-Studio-patch-1.1.7.tar.gz'
                }
            }
        };

        const updRb = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: releaseSrv.url, tlsFingerprintSha256: '', knockToken: '' }),
            baseDir: path.join(mockRollback.suiteDir, 'desktop'),
            parentPid: 0,
            cacheDir
        });

        await assert.rejects(() => updRb.installUpdate());
        assert.equal(
            fs.readFileSync(path.join(mockRollback.suiteDir, 'desktop', 'server.mjs'), 'utf8'),
            mockRollback.serverContent,
            'mid-apply failure must roll back earlier written desktop/server.mjs'
        );
        assert.equal(
            fs.readFileSync(path.join(mockRollback.suiteDir, 'desktop', 'package.json'), 'utf8'),
            mockRollback.pkgContent,
            'mid-apply failure must roll back earlier written desktop/package.json'
        );
        assert.equal(
            fs.readdirSync(path.join(mockRollback.suiteDir, 'src')).some((f) => f.includes('.upd.')),
            false,
            'mid-apply failure must clean up staging .upd.* temp files'
        );
    } finally {
        await releaseSrv.close();
    }
});

test(`Suite 2.3 [seed=${CHAOS_SEED}]: compareSemver fuzzing preserves total order, pre-release precedence, and invalid-input safety`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x2303);

    // Explicit edge assertions
    assert.equal(compareSemver('1.1.9', '1.1.10'), -1);
    assert.equal(compareSemver('1.1.10', '1.1.9'), 1);
    assert.equal(compareSemver('v1.1.10', '1.1.10'), 0);
    assert.equal(compareSemver('V2.0.0', '1.99.99'), 1);
    assert.equal(compareSemver('1.2.0-alpha.1', '1.2.0'), -1);
    assert.equal(compareSemver('1.2.0', '1.2.0-rc.9'), 1);
    assert.equal(compareSemver('1.2.0-alpha.1', '1.2.0-beta.1'), -1);
    assert.equal(compareSemver('1.2', '1.2.0'), 0);
    assert.equal(compareSemver('', null), 0);
    assert.equal(compareSemver(undefined, ''), 0);
    assert.equal(compareSemver('not-a-version', '0.0.0'), 0);
    assert.equal(compareSemver('not-a-version', '0.0.1'), -1);
    assert.equal(compareSemver('1.0.0', 'invalid'), 1);

    const corpus = [
        null, undefined, '', '   ', '0.0.0', 'v0.0.0', '1.0.0', 'v1.0.0',
        '1.1.9', '1.1.10', '1.1.10-alpha', '1.1.10-beta', '1.1.10-rc.1',
        '1.2', '1.2.0.1', '2.0.0-0', '10.0.0', 'garbage', 'v-.-', 'NaN.NaN.NaN'
    ];
    for (let i = 0; i < 40; i += 1) {
        const maj = randInt(rng, 0, 12);
        const min = randInt(rng, 0, 20);
        const pat = randInt(rng, 0, 30);
        const pre = rng() < 0.35 ? `-${pick(rng, ['alpha', 'beta', 'rc.1', 'rc.2'])}` : '';
        const vPref = rng() < 0.25 ? 'v' : '';
        corpus.push(`${vPref}${maj}.${min}.${pat}${pre}`);
    }

    // Reflexivity & antisymmetry across 150 random pairs
    for (let i = 0; i < 150; i += 1) {
        const a = pick(rng, corpus);
        const b = pick(rng, corpus);
        const aa = compareSemver(a, a);
        const ab = compareSemver(a, b);
        const ba = compareSemver(b, a);
        assert.equal(aa, 0, `reflexivity failed for ${JSON.stringify(a)}`);
        assert.ok(ab === -1 || ab === 0 || ab === 1);
        assert.equal(ab, ba === 0 ? 0 : -ba, `antisymmetry failed for (${JSON.stringify(a)}, ${JSON.stringify(b)})`);
    }

    // Transitivity across 100 random triples
    for (let i = 0; i < 100; i += 1) {
        const a = pick(rng, corpus);
        const b = pick(rng, corpus);
        const c = pick(rng, corpus);
        const ab = compareSemver(a, b);
        const bc = compareSemver(b, c);
        const ac = compareSemver(a, c);
        if (ab <= 0 && bc <= 0) {
            assert.ok(ac <= 0, `transitivity failed for ${JSON.stringify([a, b, c])}`);
        }
        if (ab >= 0 && bc >= 0) {
            assert.ok(ac >= 0, `transitivity failed for ${JSON.stringify([a, b, c])}`);
        }
    }
});

// ===========================================================================
// SUITE 3: telemetry.mjs, browser-branding.mjs, netd-bridge.mjs, cloud-bridge.mjs
// ===========================================================================

test(`Suite 3.1 [seed=${CHAOS_SEED}]: telemetry handles 100+ rapid flood, circular/non-serializable context, >512KB stack traces & collector faults`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x3101);
    const workDir = makeSubDir('s3-telemetry');
    const GATEWAY_MAX_EVENT_BODY_BYTES = 512 * 1024;

    let collectorMode = 'ok';
    const receivedBatches = [];
    const serverDuplex = createZstdDuplexManager({ role: 'server' });

    const collector = await startTrackedHttpServer(async (req, res) => {
        try {
            const raw = await readRawRequestBody(req);
            if (req.url === '/api/telemetry/dict') {
                const ce = String(req.headers['content-encoding'] || '').trim().toLowerCase();
                const dictBuf = ce === 'zstd' ? zlib.zstdDecompressSync(raw) : raw;
                const shaHeader = String(req.headers['x-zstd-dict-sha256'] || '').trim().toLowerCase() || null;
                const genHeader = Number(req.headers['x-zstd-dict-gen'] || 1) || 1;
                serverDuplex.registerRxDict(dictBuf, { sha256: shaHeader, gen: genHeader });
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true }));
                return;
            }
            if (collectorMode === '500') {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: 'collector boom' }));
                return;
            }
            if (collectorMode === 'drop') {
                req.socket.destroy();
                return;
            }
            if (collectorMode === 'hang') {
                // Intentionally never respond so client timeout triggers
                return;
            }
            if (collectorMode === '415-then-ok') {
                const ce = String(req.headers['content-encoding'] || '').toLowerCase();
                if (ce && ce !== 'identity') {
                    res.writeHead(415, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'unsupported encoding' }));
                    return;
                }
            }

            const ce = String(req.headers['content-encoding'] || 'identity').trim().toLowerCase();
            const dictSha256 = String(req.headers['x-zstd-dict-sha256'] || '').trim().toLowerCase() || null;
            let plain = raw;
            if (ce === 'zstd' || ce === 'zstd-dict') {
                try {
                    plain = serverDuplex.decompressPayload(raw, { encoding: ce, dictSha256 }).body;
                } catch (decErr) {
                    if (decErr?.code === 'ERR_ZSTD_DICT_MISSING' || decErr?.status === 428) {
                        res.writeHead(428, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ ok: false, error: 'missing dict', dictSha256 }));
                        return;
                    }
                    throw decErr;
                }
            }
            receivedBatches.push({
                url: req.url,
                encoding: ce,
                wireBytes: raw.length,
                plainBytes: plain.length,
                json: JSON.parse(plain.toString('utf8'))
            });
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
        } catch (err) {
            if (!res.headersSent) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: err?.message || String(err) }));
            }
        }
    });

    const telemetry = createDesktopTelemetry({
        edition: 'admin',
        appVersion: '1.1.9',
        getCloudConfig: () => ({ serverUrl: collector.url, tlsFingerprintSha256: '', knockToken: '' }),
        stateDir: path.join(workDir, 'state'),
        maxQueueSize: 60,
        flushIntervalMs: 60_000,
        retryBaseDelayMs: 60_000,
        retryMaxDelayMs: 60_000,
        requestTimeoutMs: 250,
        proactiveDictPush: false
    });

    try {
        // 1. Capture pathological context: circular refs, throwing getters, BigInt, Symbol, deep nesting, wide arrays/objects, >512KB Buffer & >512KB stack
        const circObj = { tag: 'circ', big: 900719925474099312345n, sym: Symbol('chaos'), fn: function bombFn() {}, dt: new Date(0) };
        circObj.self = circObj;
        Object.defineProperty(circObj, 'throwingGetter', {
            enumerable: true,
            get() { throw new Error('getter exploded'); }
        });
        const circArr = [1, 2, 3];
        circArr.push(circArr);
        circObj.circArr = circArr;

        let deep = { leaf: 'bottom' };
        for (let d = 0; d < 18; d += 1) deep = { level: d, child: deep };
        circObj.deep = deep;
        circObj.hugeBuf = Buffer.alloc(600 * 1024, 0x41);
        circObj.wideArr = Array.from({ length: 400 }, (_, i) => i);
        const wideObj = {};
        for (let k = 0; k < 350; k += 1) wideObj[`k${k}`] = k;
        circObj.wideObj = wideObj;

        const circErr = new Error('cyclic error boom');
        circErr.cause = circErr;
        const hugeStack = 'Error: stack overflow chaos\n' + Array.from(
            { length: 8500 },
            (_, i) => `    at frame_${i}_${randAscii(rng, 16)} (/app/desktop/engine.mjs:${i + 1}:17)`
        ).join('\n');
        assert.ok(Buffer.byteLength(hugeStack, 'utf8') > 512 * 1024, 'test input stack must exceed 512 KB');
        circErr.stack = hugeStack;

        const pathEvt = telemetry.capture({
            level: 'warn',
            category: 'chaos-pathological',
            error: circErr,
            context: circObj
        });
        assert.ok(pathEvt, 'capture must succeed on circular/non-serializable/huge input');
        assert.equal(pathEvt.context.self, '[Circular]');
        assert.equal(pathEvt.context.throwingGetter, '[Unserializable]');
        assert.equal(pathEvt.context.big, '900719925474099312345');
        assert.ok(String(pathEvt.context.hugeBuf).length <= 4200, 'Buffer values must be truncated');
        assert.equal(pathEvt.context.wideArr.length, 200, 'arrays must be bounded to 200 entries');
        assert.equal(Object.keys(pathEvt.context.wideObj).length, 200, 'objects must be bounded to 200 keys');
        assert.ok(
            Buffer.byteLength(JSON.stringify(pathEvt), 'utf8') < GATEWAY_MAX_EVENT_BODY_BYTES,
            `single captured telemetry event with >512KB stack trace must stay bounded under gateway 512KB cap (got ${Buffer.byteLength(JSON.stringify(pathEvt), 'utf8')} bytes)`
        );

        const flushPath = await telemetry.flush();
        assert.equal(flushPath.ok, true);
        assert.ok(receivedBatches.length >= 1);
        for (const b of receivedBatches) {
            assert.ok(
                b.plainBytes <= GATEWAY_MAX_EVENT_BODY_BYTES,
                `flushed batch plainBytes (${b.plainBytes}) must stay bounded <= 512KB`
            );
        }

        // 2. Flood 130 rapid events synchronously -> queue strictly bounded by maxQueueSize (60) and batches <= 50
        receivedBatches.length = 0;
        for (let i = 0; i < 130; i += 1) {
            telemetry.capture({
                level: 'info',
                category: 'flood',
                message: `flood-event-${i}-${randAscii(rng, 24)}`,
                context: { seq: i }
            });
        }
        assert.ok(telemetry.getQueueSize() <= 60, `queue size ${telemetry.getQueueSize()} exceeded maxQueueSize=60`);
        const floodRes = await telemetry.flush();
        assert.equal(floodRes.ok, true);
        assert.equal(telemetry.getQueueSize(), 0);
        for (const b of receivedBatches) {
            assert.ok(Array.isArray(b.json.events) && b.json.events.length <= 50, 'each POST batch must be <= 50 events');
        }

        // 3. Failing collector modes: 500, abrupt socket drop, timeout hang
        for (const mode of ['500', 'drop', 'hang']) {
            collectorMode = mode;
            telemetry.capture({ level: 'warn', category: `fault-${mode}`, message: `msg-${mode}` });
            const res = await telemetry.flush();
            assert.equal(res.ok, false, `mode ${mode} must return ok=false cleanly`);
            assert.ok(telemetry.getQueueSize() >= 1 && telemetry.getQueueSize() <= 60);
        }

        // 4. Legacy 415 fallback to identity encoding
        collectorMode = '415-then-ok';
        const fallbackFlush = await telemetry.flush();
        assert.equal(fallbackFlush.ok, true);
        assert.equal(telemetry.getQueueSize(), 0);
    } finally {
        telemetry.dispose();
        await collector.close();
    }

    // 5. Unreachable loopback port & throwing getCloudConfig -> clean { ok: false }, zero crashes
    const deadPort = await getClosedLoopbackPort();
    const deadTel = createDesktopTelemetry({
        edition: 'client',
        appVersion: '1.1.9',
        getCloudConfig: () => ({ serverUrl: `http://127.0.0.1:${deadPort}`, tlsFingerprintSha256: '', knockToken: '' }),
        flushIntervalMs: 60_000,
        retryBaseDelayMs: 60_000,
        requestTimeoutMs: 250
    });
    const brokenCfgTel = createDesktopTelemetry({
        edition: 'client',
        appVersion: '1.1.9',
        getCloudConfig: () => { throw new Error('config store corrupted'); },
        flushIntervalMs: 60_000,
        retryBaseDelayMs: 60_000
    });
    try {
        deadTel.capture({ level: 'warn', category: 'unreachable', message: 'offline' });
        const deadRes = await deadTel.flush();
        assert.equal(deadRes.ok, false);

        brokenCfgTel.capture({ level: 'warn', category: 'bad-cfg', message: 'broken' });
        const cfgRes = await brokenCfgTel.flush();
        assert.equal(cfgRes.ok, false);
        assert.match(String(cfgRes.error || ''), /config store corrupted/);
    } finally {
        deadTel.dispose();
        brokenCfgTel.dispose();
    }
});

test(`Suite 3.2 [seed=${CHAOS_SEED}]: browser-branding escapes HTML/CSS/JS injections, handles Unicode/long/missing inputs & purges stale HUD files`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x3202);
    const workDir = makeSubDir('s3-branding');

    const adversarialStrings = [
        '<script>alert("xss")</script>',
        '</script><svg/onload=alert(1)>',
        '"><img src=x onerror=alert(1)>',
        '"; } * { background: url("javascript:alert(1)"); } /*',
        'line1\nline2\r\n"quoted"\\backslash\\',
        '中文环境 · 日本語 · 한국어 · العربية · 🚀🔥',
        '\u202eRTL-override-spoof\u202c',
        'A'.repeat(2500),
        '',
        '   '
    ];

    // Badge label safety on null/empty/weird profiles
    assert.equal(typeof formatProfileBadgeLabel(null), 'string');
    assert.equal(typeof formatProfileBadgeLabel({}), 'string');
    assert.ok(formatProfileBadgeLabel({}).length > 0);

    for (let i = 0; i < 30; i += 1) {
        const evilName = pick(rng, adversarialStrings);
        const evilEmail = pick(rng, adversarialStrings);
        const evilProject = pick(rng, adversarialStrings);
        const evilNotes = pick(rng, adversarialStrings);
        const secretPass = `SUPER-SECRET-PW-${i}`;
        const secretTotp = `JBSWY3DPEHPK3PXP${i}`;

        const profile = {
            id: `brand-prof-${i}`,
            serial_number: i % 4 === 0 ? null : randInt(rng, 1, 9999),
            name: evilName,
            account_email: evilEmail,
            account_password: secretPass,
            account_totp: secretTotp,
            notes: evilNotes,
            tags: [evilName, '<b onclick=x>tag</b>'],
            timezone: i % 3 === 0 ? 'America/New_York' : 'Invalid/Zone<script>',
            languages: ['en-US', '<script>'],
            overrides: { colorScheme: '<script>purple</script>' }
        };

        const badge = formatProfileBadgeLabel(profile);
        assert.equal(typeof badge, 'string');

        // writeFirefoxUserChrome on brand-new nested missing directory
        const browserDataDir = path.join(workDir, `uc-${i}`, 'nested', 'browser-data');
        writeFirefoxUserChrome(browserDataDir, { profile, projectName: evilProject });
        const userChrome = fs.readFileSync(path.join(browserDataDir, 'chrome', 'userChrome.css'), 'utf8');
        const userContent = fs.readFileSync(path.join(browserDataDir, 'chrome', 'userContent.css'), 'utf8');
        assert.ok(userChrome.includes('#nav-bar-customization-target::before'));
        assert.ok(userContent.includes('about:preferences'));

        // Verify content:"..." line stays on a single line and has no unescaped quotes breaking CSS string
        const contentLine = userChrome.split('\n').find((l) => l.trim().startsWith('content:'));
        assert.ok(contentLine, 'userChrome.css must contain a content: rule');
        assert.match(contentLine.trim(), /^content:\s*"(?:\\.|[^"\\])*";$/, `unsafe CSS content escaping: ${contentLine}`);

        // writeProfileStartPage on existing directory
        const profileRoot = path.join(workDir, `sp-${i}`);
        fs.mkdirSync(profileRoot, { recursive: true, mode: 0o700 });
        const startPath = writeProfileStartPage(profileRoot, {
            profile,
            preset: {
                presetId: `preset-${i}`,
                os: pick(rng, ['macos', 'windows', 'linux']),
                deviceModel: evilName,
                cpuModel: 'Apple M3 <img src=x>',
                hardwareConcurrency: 8,
                ramGb: 16,
                screen: { width: 1440, height: 900, devicePixelRatio: 2 },
                webgl: { unmaskedVendor: 'Apple', unmaskedRenderer: 'Apple M3' }
            },
            proxy: { kind: 'socks5', host: '203.0.113.5', port: 1080, last_ip: evilName },
            relay: { engine: 'xfrpc-netd', port: 19001, dohPort: 19002 },
            projectName: evilProject,
            browserKind: i % 2 === 0 ? 'camoufox' : 'firefox',
            browserVersion: '135.0'
        });

        const html = fs.readFileSync(startPath, 'utf8');
        assert.ok(html.startsWith('<!doctype html>'));

        // Raw secrets must NEVER appear in start.html
        assert.equal(html.includes(secretPass), false, 'raw account_password must never leak into start.html');
        assert.equal(html.includes(secretTotp), false, 'raw account_totp must never leak into start.html');

        // Exact count of <script> and </script> tags must be 1 (no tag injection or breakout)
        const openScripts = html.match(/<script\b/gi) || [];
        const closeScripts = html.match(/<\/script>/gi) || [];
        assert.equal(openScripts.length, 1, `unexpected <script> count (${openScripts.length}) in start.html`);
        assert.equal(closeScripts.length, 1, `unexpected </script> count (${closeScripts.length}) in start.html`);
        assert.equal(html.includes('<img src=x onerror='), false, 'raw HTML img/onerror must be escaped');
    }

    // writeProfileStartPage with missing directory throws clean ENOENT
    assert.throws(
        () => writeProfileStartPage(path.join(workDir, 'does-not-exist-dir'), {
            profile: { id: 'p-missing', name: 'Missing' }
        }),
        (err) => err && err.code === 'ENOENT'
    );

    // writeProfileStartPage with null profile must not throw uncaught TypeError on profile.id
    const nullProfDir = path.join(workDir, 'null-profile');
    fs.mkdirSync(nullProfDir, { recursive: true, mode: 0o700 });
    const nullStartPath = writeProfileStartPage(nullProfDir, { profile: null });
    assert.ok(fs.existsSync(nullStartPath));

    // purgeStaleHudPayloads edge cases: missing dir, stale/fresh/symlink/non-hud files
    assert.equal(purgeStaleHudPayloads(path.join(workDir, 'no-such-hud-dir')), 0);
    assert.equal(purgeStaleHudPayloads(null), 0);

    const hudDir = path.join(workDir, 'hud-purge');
    fs.mkdirSync(hudDir, { recursive: true, mode: 0o700 });
    const staleHud = path.join(hudDir, '.hud-123-old.json');
    const freshHud = path.join(hudDir, '.hud-456-new.json');
    const keepOther = path.join(hudDir, 'regular.json');
    const symHud = path.join(hudDir, '.hud-789-sym.json');
    fs.writeFileSync(staleHud, '{}');
    fs.writeFileSync(freshHud, '{}');
    fs.writeFileSync(keepOther, '{}');
    fs.symlinkSync(keepOther, symHud);

    const nowMs = Date.now();
    const oldTime = new Date(nowMs - 60_000);
    fs.utimesSync(staleHud, oldTime, oldTime);

    const removed = purgeStaleHudPayloads(hudDir, { maxAgeMs: 15_000, nowMs });
    assert.equal(removed, 1);
    assert.equal(fs.existsSync(staleHud), false);
    assert.equal(fs.existsSync(freshHud), true);
    assert.equal(fs.existsSync(keepOther), true);
    assert.equal(fs.lstatSync(symHud).isSymbolicLink(), true);
});

test(`Suite 3.3 [seed=${CHAOS_SEED}]: netd-bridge & cloud-bridge handle malformed configs, DNS/SOCKS fuzzing, TLS pin mismatch & loopback faults`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x3303);

    // --- A. netd-bridge pure parsers & config normalization fuzzing ---
    const netdAvail = detectNetdAvailability();
    assert.equal(typeof netdAvail.available, 'boolean');

    const badNetConfigs = [
        null, undefined, {},
        { engine: 'evil-engine', udp_mode: 'drop-everything', dns_disguise: 'bogus', egress: 'v9' },
        {
            engine: 'xfrpc-netd',
            dns_custom_servers: '1.1.1.1:853;rm -rf /\r\n',
            dns_custom_ca_file: 'relative/ca.pem',
            dns_split_rules: 'example.com\n;injected'
        },
        {
            engine: 'node-relay',
            dns_custom_ca_file: '/etc/ssl/custom-ca.pem\r\n;bad',
            tcp2udp_enable: false
        }
    ];
    for (const raw of badNetConfigs) {
        const cfg = normalizeNetworkConfig(raw, { platform: 'linux', netdAvailable: false });
        assert.ok(cfg.engine === 'node-relay' || cfg.engine === 'xfrpc-netd');
        assert.ok(['socks5-udp', 'udp-over-tcp', 'block-udp'].includes(cfg.udp_mode));
        assert.ok(Boolean(DNS_DISGUISE_PRESETS[cfg.dns_disguise]));
        assert.ok(['v4', 'v6', 'prefer_v4', 'prefer_v6'].includes(cfg.egress));
        assert.equal(/[\r\n;]/.test(cfg.dns_custom_servers), false);
        assert.equal(/[\r\n;]/.test(cfg.dns_custom_ca_file), false);
        assert.equal(/[\r\n;]/.test(cfg.dns_split_rules), false);
        if (cfg.dns_custom_ca_file) {
            assert.equal(path.isAbsolute(cfg.dns_custom_ca_file), true);
        }
    }

    // encodeSocks5Address fuzzing
    assert.deepEqual(encodeSocks5Address('127.0.0.1'), Buffer.from([0x01, 127, 0, 0, 1]));
    const v6Encoded = encodeSocks5Address('[fe80::1%en0]');
    assert.equal(v6Encoded[0], 0x04);
    assert.equal(v6Encoded.length, 17);
    const v4Mapped = encodeSocks5Address('::ffff:192.0.2.1');
    assert.equal(v4Mapped[0], 0x04);
    assert.equal(v4Mapped.length, 17);
    const domEncoded = encodeSocks5Address('example.com');
    assert.equal(domEncoded[0], 0x03);
    assert.equal(domEncoded[1], 11);
    assert.throws(() => encodeSocks5Address('a'.repeat(256)), /too long/i);

    // DNS wire fuzzing (60 random/malformed packets + valid localhost synthesis)
    for (let i = 0; i < 60; i += 1) {
        const wire = randBytes(rng, randInt(rng, 0, 96));
        const q = parseDnsQuestionKey(wire);
        assert.ok(q === null || (typeof q.qname === 'string' && typeof q.key === 'string'));
        const rep = parseDnsReplyMeta(wire);
        assert.ok(rep === null || typeof rep.rcode === 'number');
        const synth = buildSyntheticLocalhostDnsReply(wire, q);
        assert.ok(synth === null || Buffer.isBuffer(synth));
    }

    // Construct valid DNS A & AAAA queries for localhost and app.localhost
    const buildDnsQuery = (txid, labels, qtype) => {
        const hdr = Buffer.alloc(12, 0);
        hdr.writeUInt16BE(txid, 0);
        hdr.writeUInt16BE(0x0100, 2); // RD=1
        hdr.writeUInt16BE(1, 4); // QDCOUNT=1
        const nameParts = [];
        for (const lbl of labels) {
            const b = Buffer.from(lbl, 'ascii');
            nameParts.push(Buffer.from([b.length]), b);
        }
        nameParts.push(Buffer.from([0]));
        const qtail = Buffer.alloc(4);
        qtail.writeUInt16BE(qtype, 0);
        qtail.writeUInt16BE(1, 2); // IN
        return Buffer.concat([hdr, ...nameParts, qtail]);
    };
    for (const [labels, qtype, expectAns] of [
        [['localhost'], 1, 1],
        [['oauth', 'localhost'], 28, 1],
        [['localhost'], 65, 0]
    ]) {
        const qWire = buildDnsQuery(0x1234, labels, qtype);
        const parsedQ = parseDnsQuestionKey(qWire);
        assert.ok(parsedQ);
        const synth = buildSyntheticLocalhostDnsReply(qWire, parsedQ);
        assert.ok(Buffer.isBuffer(synth));
        const meta = parseDnsReplyMeta(synth);
        assert.equal(meta.qr, true);
        assert.equal(meta.rcode, 0);
        assert.equal(meta.ancount, expectAns);
    }

    // classifyProxyError structured coverage
    for (const [errInput, expectedReason] of [
        [new Error('Upstream SOCKS5 auth failed'), 'auth_failed'],
        [new Error('Upstream HTTP proxy auth failed (HTTP 407)'), 'auth_failed'],
        [new Error('Upstream SOCKS5 auth required'), 'auth_required'],
        [new Error('Upstream HTTP proxy rejected CONNECT (HTTP 403)'), 'upstream_rejected'],
        [Object.assign(new Error('dial timed out'), { code: 'ETIMEDOUT' }), 'timeout'],
        [new Error('ECONNREFUSED'), 'unreachable'],
        [null, 'unreachable']
    ]) {
        const cls = classifyProxyError(errInput, { kind: 'socks5', host: '127.0.0.1', port: 1080 });
        assert.equal(cls.reason, expectedReason);
        assert.ok(cls.code && cls.shortLabel && cls.humanMessage);
    }

    // startProfileNetworkEngine edge guards: no proxy -> null; explicit dot-private on linux -> fail-closed
    assert.equal(await startProfileNetworkEngine('p-direct', null), null);
    assert.equal(await startProfileNetworkEngine('p-wg', { kind: 'wireguard', host: '1.2.3.4', port: 51820 }), null);
    await assert.rejects(
        () => startProfileNetworkEngine(
            'p-failclosed',
            { kind: 'socks5', host: '127.0.0.1', port: 1080 },
            { dns_disguise: 'dot-private' },
            { platform: 'linux' }
        ),
        /Fail-closed/
    );

    // --- B. netd-bridge preflightProxyHandshake & dialTargetThroughProxy fault servers ---
    assert.deepEqual(await preflightProxyHandshake(null), { ok: true, skipped: true, ms: 0 });
    assert.deepEqual(await preflightProxyHandshake({ kind: 'wireguard', host: '127.0.0.1', port: 51820 }), { ok: true, skipped: true, ms: 0 });

    const closedPort = await getClosedLoopbackPort();
    const deadPre = await preflightProxyHandshake({ kind: 'socks5', host: '127.0.0.1', port: closedPort }, 300);
    assert.equal(deadPre.ok, false);
    assert.equal(deadPre.reason, 'unreachable');

    let sockFault = 'bad-ver';
    const socksFaultSrv = await startTrackedTcpServer((sock) => {
        sock.once('data', () => {
            if (sockFault === 'bad-ver') {
                sock.end(Buffer.from([0x04, 0x00]));
            } else if (sockFault === 'auth-rejected') {
                sock.end(Buffer.from([0x05, 0xff]));
            } else if (sockFault === 'auth-fail') {
                sock.write(Buffer.from([0x05, 0x02]));
                sock.once('data', () => sock.end(Buffer.from([0x01, 0x01])));
            } else if (sockFault === 'truncated') {
                sock.end(Buffer.from([0x05]));
            } else if (sockFault === 'hang') {
                // Keep socket open without replying to trigger timeout
            }
        });
    });

    let httpFault = '407';
    const httpFaultSrv = await startTrackedTcpServer((sock) => {
        sock.once('data', () => {
            if (httpFault === '407') {
                sock.end('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n');
            } else if (httpFault === '403') {
                sock.end('HTTP/1.1 403 Forbidden\r\n\r\n');
            } else if (httpFault === 'garbage') {
                sock.end('NOT-HTTP-GARBAGE\r\n\r\n');
            } else if (httpFault === 'oversized') {
                sock.end('X'.repeat(9000));
            } else if (httpFault === 'hang') {
                // Silent hang
            }
        });
    });

    try {
        for (const [mode, expectReason] of [
            ['bad-ver', 'unreachable'],
            ['auth-rejected', 'auth_required'],
            ['auth-fail', 'auth_failed'],
            ['truncated', 'unreachable'],
            ['hang', 'timeout']
        ]) {
            sockFault = mode;
            const proxy = mode === 'auth-fail'
                ? { kind: 'socks5', host: '127.0.0.1', port: socksFaultSrv.port, username: 'u', password: 'bad' }
                : { kind: 'socks5', host: '127.0.0.1', port: socksFaultSrv.port };
            const pre = await preflightProxyHandshake(proxy, 140);
            assert.equal(pre.ok, false, `socks5 fault ${mode} must fail`);
            assert.equal(pre.reason, expectReason, `socks5 fault ${mode} reason mismatch`);
            await assert.rejects(() => dialTargetThroughProxy(proxy, '127.0.0.1', '1.1.1.1', 443, 140));
        }

        for (const [mode, expectReason] of [
            ['407', 'auth_failed'],
            ['403', 'upstream_rejected'],
            ['garbage', 'unreachable'],
            ['oversized', 'unreachable'],
            ['hang', 'timeout']
        ]) {
            httpFault = mode;
            const proxy = { kind: 'http', host: '127.0.0.1', port: httpFaultSrv.port };
            const pre = await preflightProxyHandshake(proxy, 140);
            assert.equal(pre.ok, false, `http fault ${mode} must fail`);
            assert.equal(pre.reason, expectReason, `http fault ${mode} reason mismatch`);
            await assert.rejects(() => dialTargetThroughProxy(proxy, '127.0.0.1', '1.1.1.1', 443, 140));
        }
    } finally {
        await socksFaultSrv.close();
        await httpFaultSrv.close();
    }

    // --- C. cloud-bridge pure helpers, knock tokens, TLS pinning & HTTP fault handling ---
    assert.equal(normalizeFingerprint('aa:bb-cc dd\nEE'), 'AABBCCDDEE');
    assert.equal(normalizeFingerprint(null), '');
    assert.equal(checkCloudPeerCertificate({ fingerprint256: 'AA:BB' }, ''), null);
    assert.equal(checkCloudPeerCertificate({ fingerprint256: 'AA:BB:CC' }, 'aa bb cc'), null);
    assert.ok(checkCloudPeerCertificate({ fingerprint256: 'AA:BB:CC' }, '11:22:33') instanceof Error);
    assert.ok(checkCloudPeerCertificate(null, '11:22:33') instanceof Error);

    // Fuzz decodeKnockToken & normalizeCloudConfig
    for (const badToken of ['', null, undefined, '!!!', Buffer.from('{}').toString('base64'),
        Buffer.from(JSON.stringify({ host: '127.0.0.1', secret: 's', ports: [1, 2] })).toString('base64'),
        Buffer.from(JSON.stringify({ host: '127.0.0.1', secret: 's', ports: [0, 70000, -1] })).toString('base64')]) {
        assert.equal(decodeKnockToken(badToken), null);
    }
    const validTokenObj = { host: '127.0.0.1', ports: [40001, 40002, 40003], secret: 'knock-secret', url: 'https://127.0.0.1:8443' };
    const b64UrlToken = Buffer.from(JSON.stringify(validTokenObj), 'utf8').toString('base64url');
    assert.deepEqual(decodeKnockToken(b64UrlToken), validTokenObj);

    const normCfg = normalizeCloudConfig({ serverUrl: '127.0.0.1:9443///', knockToken: b64UrlToken, tlsFingerprintSha256: 'aa:bb' });
    assert.equal(normCfg.serverUrl, 'https://127.0.0.1:9443');

    // sendCloudKnockSequence error & real loopback UDP delivery
    await assert.rejects(() => sendCloudKnockSequence({ host: '', ports: [1, 2], secret: '' }));
    const udpSockets = [];
    const receivedKnocks = [];
    try {
        const udpPorts = [];
        for (let k = 0; k < 3; k += 1) {
            const s = dgram.createSocket('udp4');
            udpSockets.push(s);
            s.on('message', (msg) => receivedKnocks.push(msg.toString('utf8')));
            await new Promise((resolve) => s.bind(0, '127.0.0.1', resolve));
            udpPorts.push(s.address().port);
        }
        const knockRes = await sendCloudKnockSequence({
            host: '127.0.0.1',
            ports: udpPorts,
            secret: 'test-hmac-secret',
            delayMs: 5
        });
        assert.equal(knockRes.ok, true);
        await new Promise((r) => setTimeout(r, 40));
        assert.equal(receivedKnocks.length, 3);
        for (let k = 0; k < 3; k += 1) {
            assert.match(receivedKnocks[k], new RegExp(`^v1:${k + 1}:\\d+:[0-9a-f]+:[0-9a-f]{64}$`));
        }
        const pkt = buildKnockPacket({ step: 1, port: 12345, secret: 'sec', timestampMs: 1000, nonce: 'abcd' });
        assert.ok(pkt.toString('utf8').startsWith('v1:1:1000:abcd:'));
    } finally {
        for (const s of udpSockets) {
            try { s.close(); } catch {}
        }
    }

    // extractCloudSessionCookieFromHeaders
    assert.equal(extractCloudSessionCookieFromHeaders(null), undefined);
    assert.equal(
        extractCloudSessionCookieFromHeaders({ 'set-cookie': ['other=1', 'cfx_cloud_token=tok123; Path=/; HttpOnly'] }),
        'cfx_cloud_token=tok123'
    );
    assert.equal(
        extractCloudSessionCookieFromHeaders({ 'set-cookie': 'cfx_cloud_token=tok123; Max-Age=0; Path=/' }),
        ''
    );

    // Loopback HTTP faults + invalid URL + AbortSignal + proxyCloudHttpRequest
    await assert.rejects(() => probeCloudHealth('not-a-valid-url'));
    await assert.rejects(() => requestCloudGatewayBinary('not-a-valid-url'));

    const deadHealth = await probeCloudHealth(`http://127.0.0.1:${closedPort}`, { timeoutMs: 250 });
    assert.equal(deadHealth.ok, false);
    assert.equal(deadHealth.reachable, false);

    let gwMode = 'ok';
    const gwFaultSrv = await startTrackedHttpServer((req, res) => {
        if (gwMode === 'truncated-json') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{"ok":tru');
            return;
        }
        if (gwMode === 'corrupt-gzip') {
            res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' });
            res.end(Buffer.from('not-valid-gzip-data'));
            return;
        }
        if (gwMode === 'hang') {
            return;
        }
        if (gwMode === 'html') {
            res.writeHead(200, {
                'Content-Type': 'text/html; charset=utf-8',
                'X-Frame-Options': 'DENY',
                'Set-Cookie': 'cfx_cloud_token=proxied-tok; Path=/; Secure; HttpOnly'
            });
            res.end('<script>fetch("/api/status"); location.href="/";</script>');
            return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
    });

    // Loopback HTTPS TLS pin match & mismatch
    const certInfo = getSelfSignedLoopbackCert();
    const tlsSrv = await startTrackedHttpServer(
        (req, res) => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, tls: true }));
        },
        { tlsOptions: { key: certInfo.key, cert: certInfo.cert } }
    );

    // Local proxy frontend for proxyCloudHttpRequest
    let capturedCookie = null;
    const proxyFrontend = await startTrackedHttpServer((req, res) => {
        if (req.url === '/bad-target') {
            proxyCloudHttpRequest(req, res, { serverUrl: 'not-a-url' });
            return;
        }
        if (req.url === '/dead-target') {
            proxyCloudHttpRequest(req, res, { serverUrl: `http://127.0.0.1:${closedPort}` });
            return;
        }
        proxyCloudHttpRequest(req, res, {
            serverUrl: gwFaultSrv.url,
            proxyPrefix: '/cloud-proxy',
            onCloudSessionCookie: (c) => { capturedCookie = c; }
        });
    });

    try {
        gwMode = 'truncated-json';
        const truncRes = await requestCloudGatewayJson(gwFaultSrv.url, { path: '/api/health', timeoutMs: 400 });
        assert.equal(truncRes.status, 200);
        assert.equal(truncRes.json, null);

        gwMode = 'corrupt-gzip';
        await assert.rejects(() => requestCloudGatewayJson(gwFaultSrv.url, { path: '/api/health', timeoutMs: 400 }));

        gwMode = 'hang';
        await assert.rejects(() => requestCloudGatewayBinary(gwFaultSrv.url, { path: '/api/slow', timeoutMs: 120 }), /超时/);
        const timedOutHealth = await probeCloudHealth(gwFaultSrv.url, { timeoutMs: 120 });
        assert.equal(timedOutHealth.ok, false);
        assert.equal(timedOutHealth.reachable, false);

        // Pre-aborted and mid-flight AbortSignal
        const ac1 = new AbortController();
        ac1.abort('pre-cancelled');
        await assert.rejects(
            () => requestCloudGatewayBinary(gwFaultSrv.url, { path: '/api/slow', signal: ac1.signal, timeoutMs: 1000 }),
            (err) => err?.name === 'AbortError' && err?.code === 'ABORT_ERR'
        );
        const ac2 = new AbortController();
        const midAbortP = requestCloudGatewayBinary(gwFaultSrv.url, { path: '/api/slow', signal: ac2.signal, timeoutMs: 5000 });
        setTimeout(() => ac2.abort('mid-cancelled'), 40).unref?.();
        await assert.rejects(
            () => midAbortP,
            (err) => err?.name === 'AbortError' && err?.code === 'ABORT_ERR'
        );

        // TLS pin match (colon/lowercase formatting variants) vs mismatch
        const okPinHealth = await probeCloudHealth(tlsSrv.url, {
            tlsFingerprintSha256: certInfo.fingerprint256.toLowerCase().replace(/:/g, ' '),
            timeoutMs: 1000
        });
        assert.equal(okPinHealth.ok, true);
        assert.equal(okPinHealth.reachable, true);

        const badPin = '00:'.repeat(31) + '00';
        const badPinHealth = await probeCloudHealth(tlsSrv.url, { tlsFingerprintSha256: badPin, timeoutMs: 1000 });
        assert.equal(badPinHealth.ok, false);
        assert.equal(badPinHealth.reachable, false);
        assert.match(String(badPinHealth.error || ''), /TLS 证书指纹不匹配/);

        await assert.rejects(
            () => requestCloudGatewayJson(tlsSrv.url, { path: '/api/health', tlsFingerprintSha256: badPin, timeoutMs: 1000 }),
            /TLS 证书指纹不匹配/
        );

        // proxyCloudHttpRequest invalid URL (400), dead upstream (502), HTML rewrite + cookie capture (200)
        const badTargetRes = await requestCloudGatewayJson(proxyFrontend.url, { path: '/bad-target', timeoutMs: 500 });
        assert.equal(badTargetRes.status, 400);

        const deadTargetRes = await requestCloudGatewayJson(proxyFrontend.url, { path: '/dead-target', timeoutMs: 500 });
        assert.equal(deadTargetRes.status, 502);

        gwMode = 'html';
        const htmlProxyRes = await requestCloudGatewayBinary(proxyFrontend.url, {
            path: '/cloud-proxy/index.html',
            method: 'GET',
            accept: 'text/html',
            timeoutMs: 500
        });
        assert.equal(htmlProxyRes.status, 200);
        assert.equal(htmlProxyRes.headers['x-frame-options'], undefined);
        assert.ok(htmlProxyRes.text.includes('"/cloud-proxy/api/status"'));
        assert.equal(capturedCookie, 'cfx_cloud_token=proxied-tok');
    } finally {
        await proxyFrontend.close();
        await tlsSrv.close();
        await gwFaultSrv.close();
    }
});

test(`Suite 3.4 [seed=${CHAOS_SEED}]: zero unhandled promise rejections occurred across all desktop sync/updater/branding/bridge chaos suites`, () => {
    assert.deepEqual(unhandledRejections, [], `Unexpected unhandled rejections: ${unhandledRejections.map(String).join('; ')}`);
});
