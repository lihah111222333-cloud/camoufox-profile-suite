#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Publish desktop app updates (Admin Edition `admin` and/or Client Edition `client`)
// to the selected Camoufox Cloud Gateway.
//
// Supports two package types:
//   1. `--file <path>`: Upload an existing `.dmg` or `.tar.gz` update package (streaming, low RAM).
//   2. `--pack-patch`:  Build a lightweight (~2 MB) `.tar.gz` hot-patch from current desktop/dist
//                       + desktop/*.mjs (+ src/, shared/ for admin) and publish it directly!
//
// Usage:
//   node ops/scripts/publish-app-release.mjs \
//     --server https://156.238.245.223:9443 \
//     --user <admin> --pass <pass> \
//     --edition client|admin|both \
//     --version 1.1.6 \
//     [--pack-patch | --file /path/to/pkg.dmg] \
//     [--platform macos-arm64] [--notes "release notes"] [--insecure]

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');
const REPO_ROOT = (!fs.existsSync(path.join(_oneUp, 'package.json')) && fs.existsSync(path.join(_twoUp, 'package.json')))
    ? _twoUp
    : _oneUp;

const CLOUD_SERVER_PRESETS = Object.freeze({
    tp5: 'https://156.240.236.16:8443',
});

export const ALL_OTA_CLIENT_PLATFORMS = Object.freeze(['macos-arm64', 'macos-x64', 'windows-x64']);

export function parseArgs(argv) {
    const opts = {
        tag: (process.env.CAMOUFOX_CLOUD_TARGET || '').trim().toLowerCase(),
        server: process.env.CLOUD_SERVER_URL || '',
        user: process.env.CLOUD_ADMIN_USER || '',
        pass: process.env.CLOUD_ADMIN_PASS || '',
        edition: 'both',
        platform: '',
        platformExplicit: false,
        kind: '',
        version: '',
        notes: '',
        file: '',
        packPatch: false,
        insecure: false
    };
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if ((a === '--tag' || a === '--target') && argv[i + 1]) opts.tag = argv[++i].trim().toLowerCase();
        else if (a === '--server' && argv[i + 1]) opts.server = argv[++i];
        else if (a === '--user' && argv[i + 1]) opts.user = argv[++i];
        else if (a === '--pass' && argv[i + 1]) opts.pass = argv[++i];
        else if (a === '--edition' && argv[i + 1]) opts.edition = argv[++i];
        else if (a === '--platform' && argv[i + 1]) {
            opts.platform = argv[++i];
            opts.platformExplicit = true;
        }
        else if (a === '--kind' && argv[i + 1]) opts.kind = argv[++i].trim();
        else if (a === '--version' && argv[i + 1]) opts.version = argv[++i];
        else if (a === '--notes' && argv[i + 1]) opts.notes = argv[++i];
        else if (a === '--file' && argv[i + 1]) opts.file = argv[++i];
        else if (a === '--pack-patch') opts.packPatch = true;
        else if (a === '--insecure' || a === '-k') opts.insecure = true;
    }
    if (!opts.platform) {
        // Universal JS/UI hot-patches (--pack-patch) MUST default to all client platforms so Intel Macs / Windows
        // never get left on stale manifest slots or suffer single-platform SHA-256 drift.
        opts.platform = opts.packPatch ? 'all' : 'macos-arm64';
    }
    if (opts.tag === 'vpn1' || String(opts.server || '').includes('156.238.245.223')) {
        throw new Error('Retired cloud target');
    }
    if (!opts.server && opts.tag && CLOUD_SERVER_PRESETS[opts.tag]) {
        opts.server = CLOUD_SERVER_PRESETS[opts.tag];
        opts.insecure = true;
    }
    if (!opts.server) {
        opts.server = CLOUD_SERVER_PRESETS.tp5;
        opts.insecure = true;
    }
    opts.server = String(opts.server || '').replace(/\/+$/, '');
    if (!opts.version) {
        try {
            const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'fingerprint/desktop/package.json'), 'utf8'));
            opts.version = String(pkg.version || '').trim();
        } catch {}
    }
    return opts;
}

export function isUniversalAppPatchFile(filePath, explicitKind = '') {
    if (String(explicitKind || '').trim().toLowerCase() === 'app-patch') return true;
    const base = path.basename(String(filePath || '').trim());
    return /-patch-[0-9A-Za-z._-]+\.tar\.gz$/i.test(base);
}

export function resolveTargetPlatforms(opts) {
    const rawPlatformArg = String(opts?.platform || (opts?.packPatch ? 'all' : 'macos-arm64')).trim();
    const targetPlatforms = rawPlatformArg.toLowerCase() === 'all'
        ? [...ALL_OTA_CLIENT_PLATFORMS]
        : rawPlatformArg.split(',').map((s) => s.trim()).filter(Boolean);
    if (opts?.file && targetPlatforms.length > 1 && !isUniversalAppPatchFile(opts.file, opts.kind)) {
        throw new Error('Refusing to upload a single native binary --file to multiple platforms. Specify one --platform per binary.');
    }
    return targetPlatforms;
}

function copyCleanDir(src, dst, { skipDirs = new Set() } = {}) {
    if (!fs.existsSync(src)) return;
    fs.mkdirSync(dst, { recursive: true });
    for (const ent of fs.readdirSync(src, { withFileTypes: true })) {
        if (ent.name === '.DS_Store' || ent.name.startsWith('._') || ent.name === 'node_modules' || ent.name === '__pycache__') continue;
        if (ent.isDirectory() && skipDirs.has(ent.name)) continue;
        const s = path.join(src, ent.name);
        const d = path.join(dst, ent.name);
        if (ent.isDirectory()) copyCleanDir(s, d, { skipDirs });
        else if (ent.isFile()) fs.copyFileSync(s, d);
    }
}

export const APP_PATCH_BUNDLED_EXTENSIONS = Object.freeze(['google-antigravity', 'account-vault']);
export const APP_PATCH_EXTENSIONS_CANONICAL_DIR = 'shared/extensions';

// ---- 摄像头注入模块：唯一口径 ----
// 补丁里一律是 shared/camera-inject/*.mjs：它是所有已发布客户端白名单（desktop/ src/ shared/）的交集，
// 新老版本都能无痛热更；运行时（server.mjs / src/camoufox/profile.js）也把它排在候选路径第一位。
// sources.json 是用户真实人像数据，绝不进补丁（既不泄露也不覆盖用户已配置的来源）。
export const CAMERA_INJECT_SOURCE_DIR = 'camera/inject';
export const CAMERA_INJECT_CANONICAL_DIR = 'shared/camera-inject';
export const CAMERA_INJECT_MODULE_RE = /\.mjs$/i;
export const CAMERA_INJECT_STORE_FILE = 'sources.json';

/** 只搬 .mjs 模块到 shared/camera-inject/，跳过 sources.json；返回搬过去的文件名列表。 */
export function stageCameraInjectModules(cameraSrc, cameraDst) {
    const staged = [];
    if (!fs.existsSync(cameraSrc)) return staged;
    fs.mkdirSync(cameraDst, { recursive: true });
    for (const entry of fs.readdirSync(cameraSrc, { withFileTypes: true })) {
        if (!entry.isFile()) continue;
        if (entry.name === CAMERA_INJECT_STORE_FILE) continue;
        if (!CAMERA_INJECT_MODULE_RE.test(entry.name)) continue;
        fs.copyFileSync(path.join(cameraSrc, entry.name), path.join(cameraDst, entry.name));
        staged.push(entry.name);
    }
    return staged.sort();
}

export function buildAppHotPatch(edition, version) {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), `cfx-patch-${edition}-`));
    const stage = path.join(tmpRoot, 'stage');
    const desktopDir = path.join(REPO_ROOT, 'fingerprint', 'desktop');
    const outName = edition === 'admin'
        ? `Camoufox-Studio-patch-${version}.tar.gz`
        : `Camoufox-Cloud-patch-${version}.tar.gz`;
    const outPath = path.join(tmpRoot, outName);

    fs.mkdirSync(path.join(stage, 'desktop'), { recursive: true });
    copyCleanDir(path.join(desktopDir, 'dist'), path.join(stage, 'desktop', 'dist'));
    fs.copyFileSync(path.join(desktopDir, 'cloud-bridge.mjs'), path.join(stage, 'desktop', 'cloud-bridge.mjs'));
    fs.copyFileSync(path.join(desktopDir, 'app-updater.mjs'), path.join(stage, 'desktop', 'app-updater.mjs'));
    fs.copyFileSync(path.join(desktopDir, 'telemetry.mjs'), path.join(stage, 'desktop', 'telemetry.mjs'));
    fs.copyFileSync(path.join(desktopDir, 'log-collector.mjs'), path.join(stage, 'desktop', 'log-collector.mjs'));
    fs.copyFileSync(path.join(desktopDir, 'browser-telemetry.mjs'), path.join(stage, 'desktop', 'browser-telemetry.mjs'));
    fs.mkdirSync(path.join(stage, 'shared'), { recursive: true });
    fs.copyFileSync(
        path.join(REPO_ROOT, 'fingerprint', 'shared', 'zstd-duplex-dict.mjs'),
        path.join(stage, 'shared', 'zstd-duplex-dict.mjs')
    );
    fs.copyFileSync(
        path.join(REPO_ROOT, 'fingerprint', 'shared', 'proxy-qr.mjs'),
        path.join(stage, 'shared', 'proxy-qr.mjs')
    );
    fs.copyFileSync(
        path.join(REPO_ROOT, 'fingerprint', 'shared', 'zstd-stream-sync.mjs'),
        path.join(stage, 'shared', 'zstd-stream-sync.mjs')
    );
    const pkg = JSON.parse(fs.readFileSync(path.join(desktopDir, 'package.json'), 'utf8'));
    pkg.version = version;
    fs.writeFileSync(path.join(stage, 'desktop', 'package.json'), JSON.stringify(pkg, null, 2) + '\n');

    // Auto-stage every top-level runtime module (*.mjs / *.py) in fingerprint/desktop/
    // so newly added desktop modules (e.g. camera-fingerprint.mjs) are never silently omitted.
    const requiredCoreModules = ['cloud-bridge.mjs', 'app-updater.mjs', 'telemetry.mjs', 'log-collector.mjs', 'browser-telemetry.mjs', 'browser-popup.mjs', 'netd-bridge.mjs', 'camera-fingerprint.mjs'];
    for (const reqFile of requiredCoreModules) {
        const abs = path.join(desktopDir, reqFile);
        if (!fs.existsSync(abs)) {
            throw new Error(`Missing required desktop runtime module: desktop/${reqFile}`);
        }
    }
    const editionEntryFiles = new Set(['server.mjs', 'client-entry.mjs', 'cloud-client-server.mjs']);
    for (const entry of fs.readdirSync(desktopDir, { withFileTypes: true })) {
        if (!entry.isFile()) continue;
        if (entry.name.startsWith('.') || entry.name.includes('.sync-')) continue;
        if (!/\.(mjs|py)$/i.test(entry.name)) continue;
        if (editionEntryFiles.has(entry.name)) continue;
        fs.copyFileSync(path.join(desktopDir, entry.name), path.join(stage, 'desktop', entry.name));
    }
    // Include desktop/core/ (rpc-registry.mjs etc.) required by server.mjs static imports
    const desktopCoreSrc = path.join(desktopDir, 'core');
    if (fs.existsSync(desktopCoreSrc)) {
        copyCleanDir(desktopCoreSrc, path.join(stage, 'desktop', 'core'));
    }
    // Include bundled extensions (including qr-ua-rules.js & google-qr-sms-helper.xpi) so hot-patches are 100% self-contained
    const vendorExtRel = path.join('vendor', 'extensions');
    const vendorExtSrc = path.join(desktopDir, vendorExtRel);
    if (fs.existsSync(vendorExtSrc)) {
        copyCleanDir(vendorExtSrc, path.join(stage, 'desktop', vendorExtRel));
    }
    copyCleanDir(path.join(REPO_ROOT, 'fingerprint', 'src'), path.join(stage, 'src'));
    copyCleanDir(path.join(REPO_ROOT, 'fingerprint', 'shared'), path.join(stage, 'shared'));
    // Stage Studio bridge/cloud extensions inside canonical universal `shared/extensions/` allowlist
    // so legacy installed shells (desktop/ src/ shared/) apply hot-patches cleanly without reinstalling DMG.
    for (const extId of APP_PATCH_BUNDLED_EXTENSIONS) {
        const extSrc = path.join(REPO_ROOT, 'extensions', extId);
        if (fs.existsSync(extSrc)) {
            copyCleanDir(extSrc, path.join(stage, APP_PATCH_EXTENSIONS_CANONICAL_DIR, extId), {
                skipDirs: new Set(['sdk'])
            });
        }
    }
    // Stage query-traffic-attribution.js inside canonical universal shared/ allowlist so OTA hot-patches
    // boot cleanly even in an empty isolated .app directory or legacy client-edition DMG!
    const queryTrafficSrc = path.join(REPO_ROOT, 'fingerprint', 'scripts', 'query-traffic-attribution.js');
    if (fs.existsSync(queryTrafficSrc)) {
        fs.copyFileSync(queryTrafficSrc, path.join(stage, 'shared', 'query-traffic-attribution.js'));
    }
    const baselineSrc = path.join(REPO_ROOT, 'ops', 'scripts', 'ensure-camoufox-baseline.js');
    if (fs.existsSync(baselineSrc)) {
        fs.copyFileSync(baselineSrc, path.join(stage, 'shared', 'ensure-camoufox-baseline.js'));
    }
    // 摄像头接入模块落到 shared/camera-inject/（唯一口径，兼容所有旧版客户端白名单 desktop/ src/ shared/），
    // 跳过本地 sources.json，避免把开发者测试图打入补丁或覆盖用户已配置的摄像头来源。
    const stagedCameraModules = stageCameraInjectModules(
        path.join(REPO_ROOT, CAMERA_INJECT_SOURCE_DIR),
        path.join(stage, CAMERA_INJECT_CANONICAL_DIR)
    );

    if (edition === 'client') {
        fs.copyFileSync(path.join(desktopDir, 'client-entry.mjs'), path.join(stage, 'desktop', 'server.mjs'));
        fs.copyFileSync(path.join(desktopDir, 'server.mjs'), path.join(stage, 'desktop', 'local-server.mjs'));
        fs.copyFileSync(path.join(desktopDir, 'cloud-client-server.mjs'), path.join(stage, 'desktop', 'cloud-client-server.mjs'));
    } else {
        fs.copyFileSync(path.join(desktopDir, 'server.mjs'), path.join(stage, 'desktop', 'server.mjs'));
    }

    // Static relative-import completeness preflight across ALL staged runtime modules (desktop/, src/, shared/):
    // prevents shipping ERR_MODULE_NOT_FOUND patches even when extracted into a brand-new empty directory!
    const staticImportRe = /(?:^|\n)\s*import\s+(?:[^'"]*?\s+from\s+)?['"](\.[^'"]+)['"]/g;
    const missingImports = [];
    const checkStageDir = (dirAbs) => {
        if (!fs.existsSync(dirAbs)) return;
        for (const entry of fs.readdirSync(dirAbs, { withFileTypes: true })) {
            const childAbs = path.join(dirAbs, entry.name);
            const relChild = path.relative(stage, childAbs).replace(/\\/g, '/');
            if (relChild === 'desktop/dist' || relChild.startsWith('desktop/dist/')) continue;
            if (entry.isDirectory()) {
                checkStageDir(childAbs);
            } else if (entry.isFile() && /\.(?:mjs|js)$/i.test(entry.name)) {
                const srcText = fs.readFileSync(childAbs, 'utf8');
                let m;
                staticImportRe.lastIndex = 0;
                while ((m = staticImportRe.exec(srcText)) !== null) {
                    const spec = m[1];
                    const resolved = path.resolve(path.dirname(childAbs), spec);
                    const relFromStage = path.relative(stage, resolved).replace(/\\/g, '/');
                    if (!fs.existsSync(resolved)) {
                        missingImports.push(`${relChild} -> ${spec} (missing ${relFromStage})`);
                    }
                }
            }
        }
    };
    for (const top of ['desktop', 'src', 'shared']) {
        checkStageDir(path.join(stage, top));
    }
    if (missingImports.length > 0) {
        throw new Error(`Hot-patch failed static import completeness check:\n  - ${missingImports.join('\n  - ')}`);
    }

    execFileSync('tar', ['-czf', outPath, '-C', stage, '.'], {
        env: { ...process.env, COPYFILE_DISABLE: '1', GZIP: '-n' },
        stdio: 'pipe'
    });
    // Auto-verify universal legacy patch allowlist (desktop/ src/ shared/) so old installed
    // Admin & Client apps can always hot-update seamlessly without reinstalling a full DMG.
    const universalPrefixes = ['desktop/', 'src/', 'shared/'];
    const entries = execFileSync('tar', ['-tzf', outPath], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 })
        .split('\n')
        .map((s) => s.trim().replace(/^\.\//, '').replace(/\/+$/, ''))
        .filter((s) => s && s !== '.');
    for (const rel of entries) {
        const ok = universalPrefixes.some((p) => rel === p.slice(0, -1) || rel.startsWith(p));
        if (!ok) {
            throw new Error(`Hot-patch contains non-universal path "${rel}" (must stay under desktop/, src/, or shared/)`);
        }
    }
    // 唯一口径自检：摄像头模块只允许出现在 shared/camera-inject/，且绝不能带 sources.json
    for (const rel of entries) {
        if (!CAMERA_INJECT_MODULE_RE.test(rel) && !rel.endsWith(CAMERA_INJECT_STORE_FILE)) continue;
        if (/^(\.\/)?camera\//.test(rel)) {
            throw new Error(`Hot-patch must not carry legacy camera path "${rel}" (canonical is ${CAMERA_INJECT_CANONICAL_DIR}/)`);
        }
        if (rel.endsWith(`/${CAMERA_INJECT_STORE_FILE}`)) {
            throw new Error(`Hot-patch must never contain ${CAMERA_INJECT_STORE_FILE} (user camera data): "${rel}"`);
        }
    }
    if (stagedCameraModules.length > 0) {
        const missing = stagedCameraModules.filter((name) => !entries.includes(`${CAMERA_INJECT_CANONICAL_DIR}/${name}`));
        if (missing.length > 0) {
            throw new Error(`Hot-patch is missing canonical camera modules: ${missing.join(', ')}`);
        }
    }
    const sha256 = crypto.createHash('sha256').update(fs.readFileSync(outPath)).digest('hex');
    const size = fs.statSync(outPath).size;
    return {
        tmpRoot,
        filePath: outPath,
        filename: outName,
        sha256,
        size,
        kind: 'app-patch',
        cameraModules: stagedCameraModules
    };
}

function requestJson(urlString, { method = 'GET', headers = {}, body = null, insecure = false } = {}) {
    return new Promise((resolve, reject) => {
        const u = new URL(urlString);
        const isHttps = u.protocol === 'https:';
        const mod = isHttps ? https : http;
        const req = mod.request({
            protocol: u.protocol,
            hostname: u.hostname,
            port: u.port || (isHttps ? 443 : 80),
            path: `${u.pathname}${u.search}`,
            method,
            headers,
            ...(isHttps ? { rejectUnauthorized: !insecure } : {})
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json = null;
                try { json = JSON.parse(text); } catch {}
                resolve({ status: res.statusCode || 0, headers: res.headers, json, text });
            });
        });
        req.on('error', reject);
        if (body !== null) req.write(body);
        req.end();
    });
}

function uploadFileStreaming(urlString, filePath, { headers = {}, insecure = false } = {}) {
    return new Promise((resolve, reject) => {
        const u = new URL(urlString);
        const isHttps = u.protocol === 'https:';
        const mod = isHttps ? https : http;
        const size = fs.statSync(filePath).size;
        const req = mod.request({
            protocol: u.protocol,
            hostname: u.hostname,
            port: u.port || (isHttps ? 443 : 80),
            path: `${u.pathname}${u.search}`,
            method: 'POST',
            headers: {
                'Content-Type': 'application/octet-stream',
                'Content-Length': String(size),
                ...headers
            },
            ...(isHttps ? { rejectUnauthorized: !insecure } : {})
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json = null;
                try { json = JSON.parse(text); } catch {}
                resolve({ status: res.statusCode || 0, json, text });
            });
        });
        req.on('error', reject);
        fs.createReadStream(filePath).pipe(req);
    });
}

async function computeFileSha256(filePath) {
    return new Promise((resolve, reject) => {
        const h = crypto.createHash('sha256');
        const s = fs.createReadStream(filePath);
        s.on('data', (c) => h.update(c));
        s.on('end', () => resolve(h.digest('hex')));
        s.on('error', reject);
    });
}

async function main() {
    const opts = parseArgs(process.argv.slice(2));
    if (!opts.server || !opts.user || !opts.pass || !opts.version) {
        console.error('Usage: node ops/scripts/publish-app-release.mjs --server <url> --user <admin> --pass <pass> --edition <admin|client|both> --version <ver> [--pack-patch | --file <path>] [--insecure]');
        process.exit(1);
    }
    if (!opts.packPatch && !opts.file) {
        console.error('Must specify either --pack-patch or --file <path>');
        process.exit(1);
    }
    if (opts.file && opts.edition === 'both') {
        console.error('Refusing to upload a single --file to both admin and client editions. Specify --edition admin or --edition client explicitly.');
        process.exit(1);
    }

    const origin = new URL(opts.server).origin;
    const loginRes = await requestJson(`${opts.server}/api/auth/login`, {
        method: 'POST',
        insecure: opts.insecure,
        headers: { 'Content-Type': 'application/json', Origin: origin },
        body: JSON.stringify({ username: opts.user, password: opts.pass })
    });
    if (loginRes.status !== 200) {
        throw new Error(`Admin login failed (${loginRes.status}): ${loginRes.text}`);
    }
    const setCookies = loginRes.headers['set-cookie'];
    const cookie = (Array.isArray(setCookies) ? setCookies[0] : String(setCookies || '')).split(';')[0];
    if (!cookie) throw new Error('No session cookie returned by /api/auth/login');

    let targetPlatforms;
    try {
        targetPlatforms = resolveTargetPlatforms(opts);
    } catch (platErr) {
        console.error(platErr.message);
        process.exit(1);
    }

    const editions = opts.edition === 'both' ? ['admin', 'client'] : [opts.edition];
    for (const ed of editions) {
        let tmpRoot = '';
        try {
            let filePath = opts.file;
            let filename = filePath ? path.basename(filePath).replace(/\s+/g, '-') : '';
            let sha256 = '';
            let kind = opts.kind || (isUniversalAppPatchFile(filePath) ? 'app-patch' : '');
            if (opts.packPatch) {
                const built = buildAppHotPatch(ed, opts.version);
                tmpRoot = built.tmpRoot;
                filePath = built.filePath;
                filename = built.filename;
                sha256 = built.sha256;
                kind = built.kind;
            } else {
                sha256 = await computeFileSha256(filePath);
            }
            for (const plat of targetPlatforms) {
                const qs = new URLSearchParams({
                    edition: ed,
                    version: opts.version,
                    platform: plat,
                    filename,
                    notes: opts.notes || `v${opts.version} 在线更新`,
                    ...(kind ? { kind } : {})
                });
                console.log(`[publish-app-release] Uploading ${ed.toUpperCase()} v${opts.version} [${plat}]: ${filename} (${(fs.statSync(filePath).size / 1048576).toFixed(2)} MB)...`);
                const pubRes = await uploadFileStreaming(`${opts.server}/api/admin/releases/publish?${qs.toString()}`, filePath, {
                    insecure: opts.insecure,
                    headers: {
                        Cookie: cookie,
                        Origin: origin,
                        'X-Release-SHA256': sha256
                    }
                });
                if (pubRes.status !== 200 || !pubRes.json?.ok) {
                    throw new Error(`Publish ${ed} (${plat}) failed (${pubRes.status}): ${pubRes.text}`);
                }
                console.log(`[publish-app-release] OK ${ed.toUpperCase()} v${opts.version} [${plat}] -> ${pubRes.json.asset.downloadPath} (sha256=${pubRes.json.asset.sha256.slice(0, 16)}...)`);
            }
        } finally {
            if (tmpRoot) fs.rmSync(tmpRoot, { recursive: true, force: true });
        }
    }
}

const isMain = Boolean(process.argv[1]) && (() => {
    try {
        return fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);
    } catch {
        return path.resolve(process.argv[1]) === __filename;
    }
})();
if (isMain) {
    main().catch((err) => {
        console.error('[publish-app-release] ERROR:', err?.message || err);
        process.exit(1);
    });
}
