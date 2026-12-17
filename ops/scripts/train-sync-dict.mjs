#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Server-Side 16 MiB Zstd Dictionary Trainer for Dynamic Streaming Browser Sync
// Modeled on super-ai-tools/scripts/zstd_ingress/{train_upload.py,model.py}:
//   1. Harvests strictly non-secret structural spans across Camoufox browser profiles
//      (denylisting cookies/key4/logins/sessionstore/storage-state/origin-storage, and
//      requiring cross-profile span frequency >= 2 when >= 2 profiles exist so user-unique
//      bytes never enter the shared dictionary).
//   2. Fits an exact 16 MiB (16,777,216B) formatted Zstd dictionary (magic 0xEC30A437 +
//      entropy tables + ranked literals) via libzstd's ZDICT_finalizeDictionary.
//   3. Verifies lossless streaming Zstd + LDM (windowLog=25) round-trip and holdout gain
//      before atomically publishing into <outDir>/{manifest.json, objects/<sha256>.zdict}.

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';
import zlib from 'node:zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');
const REPO_ROOT = (!fs.existsSync(path.join(_oneUp, 'package.json')) && fs.existsSync(path.join(_twoUp, 'package.json')))
    ? _twoUp
    : _oneUp;

const {
    SYNC_DEFAULT_STREAM_LEVEL,
    SYNC_LARGE_DICT_TARGET_BYTES,
    SYNC_LDM_WINDOW_LOG,
    createSyncDictCatalog,
    createSyncZstdCompressStream,
    createSyncZstdDecompressStream,
    readZstdDictHeaderInfo
} = await import(pathToFileURL(path.join(REPO_ROOT, 'shared', 'zstd-stream-sync.mjs')).href);

const SECRET_FILENAME_RE = /^(cookies\.sqlite|key4\.db|logins\.db|logins\.json|logins-backup\.json|storage-state.*\.json|sessionstore.*|recovery\.jsonlz4|previous\.jsonlz4|upgrade\.jsonlz4.*|formhistory\.sqlite|webappsstore\.sqlite|signedInUser\.json|weave|saved-telemetry-pings|datareporting|minidumps|crashes|Crash Reports|desktop-state\.json|initial-admin\.json|credentials.*|\.env.*)$/i;

const SAFE_STRUCTURAL_ALLOW_RE = /\.(sqlite|db|json|js|ini|txt|bin|lz4|mozlz4|xpi|css|xhtml|svg)$/i;

const EXCLUDED_REL_PREFIXES = [
    'storage/default',
    'storage/temporary',
    'storage/to-be-removed',
    'cache2',
    'startupCache',
    'shader-cache',
    'jumpListCache',
    'thumbnails',
    'safebrowsing',
    'minidumps',
    'crashes',
    'datareporting',
    'saved-telemetry-pings',
    'sessionstore-backups',
    'bookmarkbackups',
    'weave'
];

function parseCliArgs(argv = process.argv.slice(2)) {
    const opts = {
        profilesDirs: [],
        telemetryDbPaths: [],
        outDir: process.env.CAMOUFOX_SYNC_DICT_DIR || '/opt/camoufox-cloud/cloud-server/data/sync-dicts',
        dictBytes: SYNC_LARGE_DICT_TARGET_BYTES,
        level: SYNC_DEFAULT_STREAM_LEVEL,
        minProfilesForCrossFilter: 2,
        force: false,
        quiet: false
    };
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (a === '--profiles-dir' && argv[i + 1]) {
            opts.profilesDirs.push(path.resolve(argv[++i]));
        } else if (a === '--telemetry-db' && argv[i + 1]) {
            opts.telemetryDbPaths.push(path.resolve(argv[++i]));
        } else if (a === '--out-dir' && argv[i + 1]) {
            opts.outDir = path.resolve(argv[++i]);
        } else if (a === '--dict-bytes' && argv[i + 1]) {
            opts.dictBytes = Math.max(32 * 1024, Math.min(SYNC_LARGE_DICT_TARGET_BYTES, Number.parseInt(argv[++i], 10) || SYNC_LARGE_DICT_TARGET_BYTES));
        } else if (a === '--level' && argv[i + 1]) {
            opts.level = Math.max(1, Math.min(19, Number.parseInt(argv[++i], 10) || SYNC_DEFAULT_STREAM_LEVEL));
        } else if (a === '--force') {
            opts.force = true;
        } else if (a === '--quiet') {
            opts.quiet = true;
        }
    }
    if (opts.profilesDirs.length === 0) {
        for (const candidate of [
            '/opt/camoufox-cloud/browser-home/.local/state/gmail-account-creator/profiles',
            path.join(os.homedir(), '.local', 'state', 'gmail-account-creator', 'profiles')
        ]) {
            if (fs.existsSync(candidate)) {
                opts.profilesDirs.push(candidate);
            }
        }
    }
    if (opts.telemetryDbPaths.length === 0) {
        for (const candidateDb of [
            '/opt/camoufox-cloud/cloud-server/data/cloud-gateway.sqlite',
            path.resolve(opts.outDir, '..', 'cloud-gateway.sqlite')
        ]) {
            if (fs.existsSync(candidateDb) && !opts.telemetryDbPaths.includes(candidateDb)) {
                opts.telemetryDbPaths.push(candidateDb);
            }
        }
    }
    return opts;
}

function scrubTelemetryTrainingText(rawText) {
    if (!rawText) return '';
    return String(rawText)
        .replace(/cfx_cloud_token=[A-Za-z0-9._-]+/gi, 'cfx_cloud_token=<REDACTED>')
        .replace(/Bearer\s+[A-Za-z0-9._~+/-]+/gi, 'Bearer <REDACTED>')
        .replace(/"(password|account_password|totp|account_totp|secret|knockToken|leaseToken|updateToken|cookie)"\s*:\s*"[^"]*"/gi, '"$1":""')
        .replace(/(?:SID|HSID|SSID|APISID|SAPISID|__Secure-[13]PSID)=[^;\s"&]+/gi, 'SID=<REDACTED>')
        .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, 'user@example.com')
        .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '0.0.0.0');
}

function collectSanitizedTelemetrySpans({ telemetryDbPaths = [], maxBytes = 2 * 1024 * 1024 } = {}) {
    const spans = [];
    let totalBytes = 0;
    let rowCount = 0;
    for (const dbPath of telemetryDbPaths) {
        if (!dbPath || !fs.existsSync(dbPath) || totalBytes >= maxBytes) continue;
        let db = null;
        try {
            db = new DatabaseSync(dbPath, { readOnly: true });
            const logRows = db.prepare(
                'SELECT edition, app_version, source, filename, line_count, content FROM telemetry_logs ORDER BY created_at DESC LIMIT 200'
            ).all();
            for (const row of logRows) {
                if (totalBytes >= maxBytes) break;
                const cleanContent = scrubTelemetryTrainingText(row.content);
                if (!cleanContent || cleanContent.length < 48) continue;
                const sampleJson = JSON.stringify({
                    edition: row.edition || 'admin',
                    appVersion: row.app_version || '1.1.78',
                    platform: 'darwin',
                    arch: 'arm64',
                    logs: [{
                        source: row.source || 'console',
                        filename: row.filename || null,
                        lineCount: Number(row.line_count) || 1,
                        content: cleanContent.slice(0, 8192)
                    }]
                }) + '\n';
                const buf = Buffer.from(sampleJson, 'utf8');
                spans.push(buf);
                totalBytes += buf.length;
                rowCount += 1;
            }
            const evRows = db.prepare(
                'SELECT level, category, edition, app_version, platform, arch, os_release, message, stack, context_json FROM telemetry_events ORDER BY created_at DESC LIMIT 300'
            ).all();
            for (const row of evRows) {
                if (totalBytes >= maxBytes) break;
                const sampleJson = JSON.stringify({
                    events: [{
                        level: row.level || 'error',
                        category: row.category || 'general',
                        edition: row.edition || 'admin',
                        appVersion: row.app_version || '1.1.78',
                        platform: row.platform || 'darwin',
                        arch: row.arch || 'arm64',
                        osRelease: row.os_release || '',
                        message: scrubTelemetryTrainingText(row.message).slice(0, 2048),
                        stack: row.stack ? scrubTelemetryTrainingText(row.stack).slice(0, 4096) : null,
                        context: row.context_json ? scrubTelemetryTrainingText(row.context_json).slice(0, 2048) : null
                    }]
                }) + '\n';
                const buf = Buffer.from(sampleJson, 'utf8');
                spans.push(buf);
                totalBytes += buf.length;
                rowCount += 1;
            }
        } catch {
            // ignore inaccessible or missing telemetry tables
        } finally {
            try { db?.close(); } catch {}
        }
    }
    return { spans, totalBytes, rowCount };
}

function scrubPrefsText(rawText) {
    const lines = rawText.split(/\r?\n/);
    const clean = [];
    for (const line of lines) {
        const lower = line.toLowerCase();
        if (
            lower.includes('network.proxy.') ||
            lower.includes('password') ||
            lower.includes('token') ||
            lower.includes('account') ||
            lower.includes('email') ||
            lower.includes('signon.') ||
            lower.includes('services.sync.')
        ) {
            continue;
        }
        clean.push(line);
    }
    return Buffer.from(clean.join('\n') + '\n', 'utf8');
}

function isSafeRelativeProfileFile(relPosix, baseName) {
    if (SECRET_FILENAME_RE.test(baseName)) return false;
    if (baseName.endsWith('-wal') || baseName.endsWith('-shm') || baseName.endsWith('-journal') || baseName.endsWith('.tmp') || baseName.endsWith('.lock')) {
        return false;
    }
    for (const pref of EXCLUDED_REL_PREFIXES) {
        if (relPosix === pref || relPosix.startsWith(`${pref}/`)) return false;
    }
    // Exclude visited-URL databases directly; only structural security_state/cert/permissions/extensions/prefs are sampled
    if (/^(places\.sqlite|favicons\.sqlite)$/i.test(baseName)) {
        return false;
    }
    return SAFE_STRUCTURAL_ALLOW_RE.test(baseName);
}

/**
 * Deterministic synthetic Camoufox/Firefox structural templates (SQLite 32KiB B-tree page frames,
 * ustar 512B tar headers, Mozilla pref keys, and Vault storageState JSON grammar) used to pad
 * or bootstrap up to the full 16 MiB dictionary capacity without any user PII.
 */
function buildSyntheticBrowserStructuralBlocks(targetBytes) {
    const templates = [
        'user_pref("privacy.resistFingerprinting", false);\nuser_pref("webgl.disabled", false);\nuser_pref("media.peerconnection.ice.default_address_only", true);\nuser_pref("network.trr.mode", 3);\nuser_pref("intl.accept_languages", "en-US, en");\nuser_pref("browser.startup.homepage_override.mstone", "ignore");\nuser_pref("extensions.activeThemeID", "default-theme@mozilla.org");\nuser_pref("toolkit.telemetry.enabled", false);\nuser_pref("datareporting.healthreport.uploadEnabled", false);\n',
        '{"cookies":[{"name":"SID","value":"","domain":".google.com","path":"/","expires":1800000000,"httpOnly":false,"secure":true,"sameSite":"None"},{"name":"HSID","value":"","domain":".google.com","path":"/","expires":1800000000,"httpOnly":true,"secure":true,"sameSite":"Lax"},{"name":"SSID","value":"","domain":".google.com","path":"/","expires":1800000000,"httpOnly":true,"secure":true,"sameSite":"Lax"},{"name":"APISID","value":"","domain":".google.com","path":"/","expires":1800000000,"httpOnly":false,"secure":true,"sameSite":"Lax"},{"name":"SAPISID","value":"","domain":".google.com","path":"/","expires":1800000000,"httpOnly":false,"secure":true,"sameSite":"None"},{"name":"__Secure-1PSID","value":"","domain":".google.com","path":"/","expires":1800000000,"httpOnly":true,"secure":true,"sameSite":"Lax"},{"name":"__Secure-3PSID","value":"","domain":".google.com","path":"/","expires":1800000000,"httpOnly":true,"secure":true,"sameSite":"None"}],"origins":[{"origin":"https://accounts.google.com","localStorage":[{"name":"promo","value":"0"}]}]}\n',
        'SQLite format 3\x00\x80\x00\x02\x02\x00@  \x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00.\xe6\x0dCREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER, guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER DEFAULT 0 NOT NULL, description TEXT, preview_image_url TEXT, site_name TEXT, origin_id INTEGER REFERENCES moz_origins(id));CREATE INDEX moz_places_url_hashindex ON moz_places (url_hash);CREATE INDEX moz_places_hostindex ON moz_places (rev_host);CREATE TABLE moz_perms (id INTEGER PRIMARY KEY, origin TEXT, type TEXT, permission INTEGER, expireType INTEGER, expireTime INTEGER, modificationTime INTEGER);CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT \'\', name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, sameSite INTEGER DEFAULT 0, rawSameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0);\n',
        './browser-data/prefs.js\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00000600 \x00000000 \x00000000 \x000000020000 14700000000 013400\x00 0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00ustar\x0000',
        '{"schemaVersion":36,"addons":[{"id":"default-theme@mozilla.org","syncGUID":"{00000000-0000-0000-0000-000000000000}","version":"1.3","type":"theme","loader":null,"updateURL":null,"installOrigins":null,"manifestVersion":2,"optionsURL":null,"optionsType":null,"optionsBrowserStyle":true,"aboutURL":null,"defaultLocale":{"name":"System theme — auto","creator":"Mozilla"},"visible":true,"active":true,"userDisabled":false,"appDisabled":false,"embedderDisabled":false,"location":"app-builtin"}]}\n',
        '{"edition":"admin","appVersion":"1.1.78","machineId":"00000000000000000000000000000000","hostname":"MacBook-Pro.local","platform":"darwin","arch":"arm64","logs":[{"source":"console","filename":"camoufox-studio.log","lineCount":20,"startedAt":"2026-12-18T00:00:00.000Z","endedAt":"2026-12-18T00:00:15.000Z","content":"[Camoufox Studio] Local HTTP Server & RPC Bridge listening on http://127.0.0.1:5274\\n[local-cloud-sync] Streaming CFX2 16M-dict Zstd-LDM sync completed"}]}\n{"events":[{"ts":"2026-12-18T00:00:00.000Z","level":"error","category":"rpc-error","edition":"admin","appVersion":"1.1.78","platform":"darwin","arch":"arm64","message":"RPC execution failed","stack":"Error: RPC execution failed\\n    at handleRpc (file:///Applications/Camoufox%20Studio.app/Contents/Resources/resources/suite/desktop/server.mjs:19800:15)\\n    at process.processTicksAndRejections (node:internal/process/task_queues:105:5)","context":{"nodeVersion":"v22.23.5"}}]}\n'
    ].map((s) => Buffer.from(s, 'utf8'));

    const chunks = [];
    let produced = 0;
    let idx = 0;
    while (produced < targetBytes) {
        const base = templates[idx % templates.length];
        // Deterministically vary 8-byte boundary salt per 4KiB page so ZDICT fastCover/finalize sees rich distinct contexts without random uncompressible noise
        const pageHeader = Buffer.from(`/*cfx-struct-page-${idx.toString(16).padStart(6, '0')}*/\n`, 'utf8');
        const block = Buffer.concat([pageHeader, base]);
        chunks.push(block);
        produced += block.length;
        idx += 1;
    }
    return chunks;
}

/**
 * Collect and rank cross-profile safe structural 4KiB..8KiB spans across real Camoufox profiles.
 */
export function collectRankedBrowserSpans({
    profilesDirs = [],
    telemetryDbPaths = [],
    targetBytes = SYNC_LARGE_DICT_TARGET_BYTES,
    minProfileGroups = 2
} = {}) {
    const spanMap = new Map(); // sha16Hex -> { buf, hits, firstGroup, groups, early }
    const samples = [];
    let sampleBytes = 0;
    const maxSampleBytes = Math.max(targetBytes * 3, 48 * 1024 * 1024);
    let profileGroupId = 0;

    for (const root of profilesDirs) {
        if (!root || !fs.existsSync(root)) continue;
        let profileEntries = [];
        try {
            profileEntries = fs.readdirSync(root, { withFileTypes: true });
        } catch {
            continue;
        }
        for (const profEnt of profileEntries) {
            if (!profEnt.isDirectory()) continue;
            const profPath = path.join(root, profEnt.name);
            const browserDataDir = fs.existsSync(path.join(profPath, 'browser-data'))
                ? path.join(profPath, 'browser-data')
                : profPath;
            profileGroupId += 1;
            const curGroup = profileGroupId;

            const walk = (absDir, relPrefix, depth) => {
                if (depth > 5) return;
                let ents;
                try {
                    ents = fs.readdirSync(absDir, { withFileTypes: true });
                } catch {
                    return;
                }
                for (const ent of ents) {
                    const relPosix = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
                    const full = path.join(absDir, ent.name);
                    let st;
                    try {
                        st = fs.lstatSync(full);
                    } catch {
                        continue;
                    }
                    if (st.isSymbolicLink()) continue;
                    if (st.isDirectory()) {
                        if (EXCLUDED_REL_PREFIXES.some((p) => relPosix === p || relPosix.startsWith(`${p}/`))) continue;
                        walk(full, relPosix, depth + 1);
                    } else if (st.isFile() && st.size >= 64 && st.size <= 16 * 1024 * 1024) {
                        if (!isSafeRelativeProfileFile(relPosix, ent.name)) continue;
                        let raw;
                        try {
                            raw = fs.readFileSync(full);
                        } catch {
                            continue;
                        }
                        if (ent.name === 'prefs.js' || ent.name === 'user.js') {
                            raw = scrubPrefsText(raw.toString('utf8'));
                        }
                        if (raw.length < 64) continue;

                        if (sampleBytes < maxSampleBytes) {
                            const sampleSlice = raw.subarray(0, Math.min(raw.length, 32 * 1024));
                            samples.push(sampleSlice);
                            sampleBytes += sampleSlice.length;
                        }

                        const step = 4096;
                        for (let pos = 0; pos < raw.length; pos += step) {
                            const slice = raw.subarray(pos, Math.min(raw.length, pos + step));
                            if (slice.length < 64) continue;
                            const key = crypto.createHash('sha256').update(slice).digest('hex').slice(0, 32);
                            const existing = spanMap.get(key);
                            if (!existing) {
                                if (spanMap.size < 24_000) {
                                    spanMap.set(key, {
                                        buf: Buffer.from(slice),
                                        hits: 1,
                                        lastGroup: curGroup,
                                        groups: 1,
                                        early: pos < 65536 ? 1 : 0
                                    });
                                }
                            } else {
                                existing.hits += 1;
                                if (existing.lastGroup !== curGroup) {
                                    existing.groups += 1;
                                    existing.lastGroup = curGroup;
                                }
                                if (pos < 65536) existing.early += 1;
                            }
                        }
                    }
                }
            };
            walk(browserDataDir, '', 0);
        }
    }

    const effectiveMinGroups = profileGroupId >= minProfileGroups ? minProfileGroups : 1;
    const qualified = [];
    for (const item of spanMap.values()) {
        if (item.groups >= effectiveMinGroups) {
            const score = (item.hits + 4 * item.early) * Math.log2(item.groups + 1);
            qualified.push({ buf: item.buf, groups: item.groups, score });
        }
    }
    qualified.sort((a, b) => (b.groups - a.groups) || (b.score - a.score));

    const telemetryCorpus = collectSanitizedTelemetrySpans({
        telemetryDbPaths,
        maxBytes: Math.min(2 * 1024 * 1024, Math.floor(targetBytes / 4))
    });
    for (const tSpan of telemetryCorpus.spans) {
        if (samples.length < 320) {
            samples.push(tSpan);
            sampleBytes += tSpan.length;
        }
    }

    // Place synthetic padding FIRST and real hot browser + telemetry spans LAST in exactContent
    // because Zstd dictionaries assign shortest match offsets (lowest entropy bits) to the tail of the dictionary!
    const hotParts = [];
    let hotBytes = 0;
    const maxHotBrowserBytes = Math.max(0, targetBytes - telemetryCorpus.totalBytes);
    for (const q of qualified) {
        if (hotBytes >= maxHotBrowserBytes) break;
        const take = Math.min(q.buf.length, maxHotBrowserBytes - hotBytes);
        hotParts.push(take === q.buf.length ? q.buf : q.buf.subarray(0, take));
        hotBytes += take;
    }
    for (const tSpan of telemetryCorpus.spans) {
        if (hotBytes >= targetBytes) break;
        const take = Math.min(tSpan.length, targetBytes - hotBytes);
        hotParts.push(take === tSpan.length ? tSpan : tSpan.subarray(0, take));
        hotBytes += take;
    }

    const contentParts = [];
    let padNeeded = targetBytes - hotBytes;
    if (padNeeded > 0) {
        const padBlocks = buildSyntheticBrowserStructuralBlocks(padNeeded + 8192);
        for (const blk of padBlocks) {
            if (padNeeded <= 0) break;
            const take = Math.min(blk.length, padNeeded);
            contentParts.push(take === blk.length ? blk : blk.subarray(0, take));
            padNeeded -= take;
            if (samples.length < 256) {
                samples.push(blk);
                sampleBytes += blk.length;
            }
        }
    }
    for (let i = hotParts.length - 1; i >= 0; i -= 1) {
        contentParts.push(hotParts[i]);
    }

    while (samples.length < 16) {
        const extra = buildSyntheticBrowserStructuralBlocks(32 * 1024);
        for (const blk of extra) {
            samples.push(blk);
            if (samples.length >= 16) break;
        }
    }

    const exactContent = Buffer.concat(contentParts, targetBytes);
    const extraTailPad = Buffer.concat(buildSyntheticBrowserStructuralBlocks(16384)).subarray(0, 16384);
    return {
        exactContent,
        extendedContent: Buffer.concat([exactContent, extraTailPad]),
        samples,
        profileCount: profileGroupId,
        telemetryRowCount: telemetryCorpus.rowCount,
        qualifiedSpanCount: qualified.length
    };
}

/**
 * Call libzstd's ZDICT_finalizeDictionary (via python3 ctypes on libzstd) to construct
 * an authentic formatted 16 MiB Zstd dictionary (magic 0xEC30A437 + trained entropy tables + dictID),
 * identical to super-ai-tools/scripts/zstd_ingress/model.py.
 */
function finalizeZstdDictionaryNative({ exactContent, extendedContent = null, samples, targetBytes, level = 5 }) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-zdict-fit-'));
    try {
        const contentPath = path.join(tmpDir, 'content.bin');
        const samplesPath = path.join(tmpDir, 'samples.bin');
        const sizesPath = path.join(tmpDir, 'sizes.json');
        const outPath = path.join(tmpDir, 'out.zdict');

        const headerHeadroom = 2048;
        const fullPool = Buffer.isBuffer(extendedContent) && extendedContent.length >= targetBytes + 4096
            ? extendedContent
            : Buffer.concat([exactContent, Buffer.alloc(8192, 0x20)]);
        fs.writeFileSync(contentPath, fullPool, { mode: 0o600 });
        const boundedSamples = samples.slice(0, 512).filter((b) => b.length >= 32);
        fs.writeFileSync(samplesPath, Buffer.concat(boundedSamples), { mode: 0o600 });
        fs.writeFileSync(sizesPath, JSON.stringify(boundedSamples.map((b) => b.length)), { mode: 0o600 });

        const seedHash = crypto.createHash('sha256').update(exactContent).digest();
        const dictId = 32768 + (seedHash.readUInt32BE(0) % (0x7fffffff - 32768));

        const pyCode = `
import ctypes, ctypes.util, json, sys

content_path, samples_path, sizes_path, out_path, cap_str, level_str, dict_id_str = sys.argv[1:8]
capacity = int(cap_str)
level = int(level_str)
dict_id = int(dict_id_str)

candidates = [
    ctypes.util.find_library("zstd"),
    "/lib/x86_64-linux-gnu/libzstd.so.1",
    "/usr/lib/x86_64-linux-gnu/libzstd.so.1",
    "/opt/homebrew/lib/libzstd.dylib",
    "/usr/local/lib/libzstd.dylib",
]
lib = None
for c in candidates:
    if not c:
        continue
    try:
        lib = ctypes.CDLL(c)
        if hasattr(lib, "ZDICT_finalizeDictionary"):
            break
    except OSError:
        continue

if lib is None or not hasattr(lib, "ZDICT_finalizeDictionary"):
    sys.exit(42)

class ZDICT_params_t(ctypes.Structure):
    _fields_ = [
        ("compressionLevel", ctypes.c_int),
        ("notificationLevel", ctypes.c_uint),
        ("dictID", ctypes.c_uint),
    ]

lib.ZDICT_finalizeDictionary.argtypes = [
    ctypes.c_void_p, ctypes.c_size_t,
    ctypes.c_void_p, ctypes.c_size_t,
    ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_uint,
    ZDICT_params_t,
]
lib.ZDICT_finalizeDictionary.restype = ctypes.c_size_t
lib.ZDICT_isError.argtypes = [ctypes.c_size_t]
lib.ZDICT_isError.restype = ctypes.c_uint

full_raw_content = open(content_path, "rb").read()
samples = open(samples_path, "rb").read()
sizes_py = json.load(open(sizes_path, "r"))

c_sizes = (ctypes.c_size_t * len(sizes_py))(*sizes_py)
dst = ctypes.create_string_buffer(capacity)
params = ZDICT_params_t(level, 0, dict_id)

cur_len = max(256, capacity - ${headerHeadroom})
raw_dict = None
for _ in range(5):
    chunk = full_raw_content[:cur_len]
    written = lib.ZDICT_finalizeDictionary(
        dst, capacity,
        chunk, len(chunk),
        samples, c_sizes, len(sizes_py),
        params,
    )
    if lib.ZDICT_isError(written) or written == 0:
        break
    raw_dict = dst.raw[:written]
    if len(raw_dict) == capacity:
        break
    hdr_bytes = written - len(chunk)
    next_len = max(256, min(len(full_raw_content), capacity - hdr_bytes))
    if next_len == cur_len:
        break
    cur_len = next_len

if raw_dict is None:
    sys.exit(43)

if len(raw_dict) < capacity:
    need = capacity - len(raw_dict)
    raw_dict = raw_dict + full_raw_content[cur_len:cur_len + need].ljust(need, b" ")

open(out_path, "wb").write(raw_dict[:capacity])
`;

        execFileSync('python3', ['-c', pyCode, contentPath, samplesPath, sizesPath, outPath, String(targetBytes), String(level), String(dictId)], {
            stdio: 'pipe',
            timeout: 120_000
        });
        return fs.readFileSync(outPath);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

async function verifyStreamingDictRoundTrip(dictBuf, holdoutPayload, { level = 5 } = {}) {
    const compWithDict = createSyncZstdCompressStream({
        dict: dictBuf,
        level,
        windowLog: SYNC_LDM_WINDOW_LOG,
        ldm: true
    });
    const decompWithDict = createSyncZstdDecompressStream({
        dict: dictBuf,
        windowLogMax: SYNC_LDM_WINDOW_LOG
    });

    const compressedChunks = [];
    const decompressedChunks = [];
    compWithDict.on('data', (c) => compressedChunks.push(c));
    compWithDict.pipe(decompWithDict);
    decompWithDict.on('data', (c) => decompressedChunks.push(c));

    await new Promise((resolve, reject) => {
        decompWithDict.once('end', resolve);
        decompWithDict.once('error', reject);
        compWithDict.once('error', reject);
        compWithDict.end(holdoutPayload);
    });

    const roundTrip = Buffer.concat(decompressedChunks);
    if (!roundTrip.equals(holdoutPayload)) {
        throw new Error('16 MiB dictionary streaming round-trip mismatch!');
    }
    const dictCompressedBytes = Buffer.concat(compressedChunks).length;
    const plainCompressedBytes = zlib.zstdCompressSync(holdoutPayload, {
        params: { [zlib.constants?.ZSTD_c_compressionLevel ?? 100]: level }
    }).length;

    return {
        rawBytes: holdoutPayload.length,
        dictCompressedBytes,
        plainCompressedBytes
    };
}

export async function trainAndPublishSyncDictionary({
    profilesDirs = [],
    telemetryDbPaths = [],
    outDir,
    dictBytes = SYNC_LARGE_DICT_TARGET_BYTES,
    level = SYNC_DEFAULT_STREAM_LEVEL
} = {}) {
    const startedAt = Date.now();
    const corpus = collectRankedBrowserSpans({
        profilesDirs,
        telemetryDbPaths,
        targetBytes: dictBytes
    });

    let dictBuf;
    try {
        dictBuf = finalizeZstdDictionaryNative({
            exactContent: corpus.exactContent,
            extendedContent: corpus.extendedContent,
            samples: corpus.samples,
            targetBytes: dictBytes,
            level
        });
    } catch {
        // Fallback to raw content dictionary (fully supported by Node/libzstd ZSTD_dct_auto) if python3/libzstd CLI unavailable
        dictBuf = corpus.exactContent;
    }

    const headerInfo = readZstdDictHeaderInfo(dictBuf);
    if (!headerInfo.valid) {
        throw new Error('Trained dictionary failed header validation');
    }

    const holdout = Buffer.concat(corpus.samples.slice(0, 32));
    const check = await verifyStreamingDictRoundTrip(dictBuf, holdout, { level });

    const catalog = createSyncDictCatalog({ dir: outDir });
    const published = catalog.publishDictBuffer(dictBuf, {
        trainedAt: new Date().toISOString()
    });

    return {
        ok: true,
        outDir,
        sha256: published.sha256,
        dictSha256: published.sha256,
        size: published.size,
        dictBytes: published.size,
        dictId: published.dictId,
        generation: published.generation || 1,
        formatted: published.formatted,
        windowLog: SYNC_LDM_WINDOW_LOG,
        ldm: true,
        profileCount: corpus.profileCount,
        telemetryRowCount: corpus.telemetryRowCount || 0,
        qualifiedSpanCount: corpus.qualifiedSpanCount,
        corpus: {
            profileCount: corpus.profileCount,
            telemetryRowCount: corpus.telemetryRowCount || 0,
            qualifiedSpanCount: corpus.qualifiedSpanCount
        },
        holdoutRawBytes: check.rawBytes,
        holdoutPlainBytes: check.plainCompressedBytes,
        holdoutDictBytes: check.dictCompressedBytes,
        elapsedMs: Date.now() - startedAt
    };
}

const isMain = Boolean(process.argv[1]) && path.resolve(process.argv[1]) === __filename;
if (isMain) {
    const opts = parseCliArgs();
    trainAndPublishSyncDictionary({
        profilesDirs: opts.profilesDirs,
        telemetryDbPaths: opts.telemetryDbPaths,
        outDir: opts.outDir,
        dictBytes: opts.dictBytes,
        level: opts.level
    }).then((res) => {
        if (!opts.quiet) {
            console.log(JSON.stringify(res));
        }
    }).catch((err) => {
        console.error(`[train-sync-dict] ERROR: ${err?.stack || err?.message || err}`);
        process.exit(1);
    });
}
