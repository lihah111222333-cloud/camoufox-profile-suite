#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Cross-compile & package Windows x64 NSIS installers (Admin `Camoufox Studio` + Client `Camoufox Cloud`)
// on the TP5 Linux build host using Tauri v2 + cargo-xwin + makensis.
//
// Usage:
//   node fingerprint/desktop/scripts/build-windows.mjs \
//     --tag vpn1|tp5 [--edition both|admin|client] \
//     [--server-url <url>] [--tls-pin <sha256>] [--knock-token <token>] \
//     [--node-version 22.16.0] [--out-dir <dir>] [--skip-camoufox] [--dry-run]

import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { packageGoogleQrSmsHelper } from './package-extensions.mjs';
import { planProductStaging, verifyStagedEsmImports } from './stage-resources.mjs';
import { installIntoApp as installKernelCameraIntoApp } from '../../../camera/kernel/install.mjs';

export const WINDOWS_BUNDLED_EXTENSIONS = Object.freeze(['google-antigravity', 'account-vault']);
const PRODUCT_ID_RE = /^[a-z0-9][a-z0-9-]*$/;
const DEFAULT_PRODUCT_ALIASES = Object.freeze({
    admin: 'platform-studio',
    studio: 'platform-studio',
    unified: 'platform-studio',
    client: 'operator-client'
});

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const desktopDir = path.resolve(__dirname, '..');
const tauriDir = path.join(desktopDir, 'src-tauri');
const stageRoot = path.join(tauriDir, 'resources', 'suite');
const _parentOfDesktop = path.resolve(desktopDir, '..');
const _grandParentOfDesktop = path.resolve(desktopDir, '..', '..');
const repoRoot = (!fs.existsSync(path.join(_parentOfDesktop, 'package.json')) && fs.existsSync(path.join(_grandParentOfDesktop, 'package.json')))
    ? _grandParentOfDesktop
    : _parentOfDesktop;

const DEFAULT_NODE_VERSION = '22.16.0';
const TARGET_TRIPLE = 'x86_64-pc-windows-msvc';

const CLOUD_TARGET_PRESETS = Object.freeze({
    tp5: {
        tag: 'tp5',
        host: '156.240.236.16',
        serverUrl: 'https://156.240.236.16:8443',
        tlsPin: 'F9:52:BB:91:08:EC:B8:B4:09:AF:7E:F6:11:F7:47:8B:7A:E7:BE:AD:98:7B:3E:9A:DC:B4:DB:81:AC:88:8E:57'
    },
    vpn1: {
        tag: 'vpn1',
        host: '156.238.245.223',
        serverUrl: 'https://156.238.245.223:9443',
        tlsPin: '9A:00:7B:26:06:33:F6:DD:53:15:C7:E7:A8:3D:52:04:BA:C6:62:E9:95:59:F6:0F:16:BA:92:2C:52:C2:57:FD'
    }
});

export function parseArgs(argv) {
    const defaultCacheBase = process.env.CAMOUFOX_REMOTE_CACHE_DIR || '/root/.cache/camoufox-remote-build';
    const opts = {
        product: '',
        edition: 'admin', // unified dual-role Camoufox Studio (auto-routes Admin vs Sub-Account on login)
        target: (process.env.CAMOUFOX_CLOUD_TARGET || '').trim().toLowerCase(),
        profileTag: (process.env.CAMOUFOX_CLOUD_PROFILE_TAG || '').trim(),
        serverUrl: (process.env.CAMOUFOX_CLOUD_SERVER_URL || '').trim(),
        tlsPin: (process.env.CAMOUFOX_CLOUD_TLS_PIN || '').trim(),
        knockToken: (process.env.CAMOUFOX_CLOUD_KNOCK_TOKEN || '').trim(),
        knockTokenFile: (process.env.CAMOUFOX_CLOUD_KNOCK_TOKEN_FILE || '').trim(),
        nodeVersion: (process.env.CAMOUFOX_WIN_NODE_VERSION || DEFAULT_NODE_VERSION).trim(),
        cacheDir: path.join(defaultCacheBase, 'win-assets'),
        outDir: '',
        skipCamoufox: process.env.CAMOUFOX_BUNDLE_OFFLINE === '0',
        bundleFonts: process.env.CAMOUFOX_WIN_BUNDLE_FONTS === '1',
        fontsUrl: (process.env.CAMOUFOX_FONTS_URL || '').trim(),
        dryRun: false
    };
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (a === '--product' && argv[i + 1]) opts.product = argv[++i].trim().toLowerCase();
        else if (a.startsWith('--product=')) opts.product = a.slice('--product='.length).trim().toLowerCase();
        else if (a === '--edition' && argv[i + 1]) opts.edition = argv[++i].trim().toLowerCase();
        else if ((a === '--target' || a === '--env') && argv[i + 1]) opts.target = argv[++i].trim().toLowerCase();
        else if (a === '--tag' && argv[i + 1]) opts.profileTag = argv[++i].trim();
        else if (a === '--server-url' && argv[i + 1]) opts.serverUrl = argv[++i].trim();
        else if (a === '--tls-pin' && argv[i + 1]) opts.tlsPin = argv[++i].trim();
        else if (a === '--knock-token' && argv[i + 1]) opts.knockToken = argv[++i].trim();
        else if (a === '--knock-token-file' && argv[i + 1]) opts.knockTokenFile = argv[++i].trim();
        else if (a === '--node-version' && argv[i + 1]) opts.nodeVersion = argv[++i].trim().replace(/^v/i, '');
        else if (a === '--cache-dir' && argv[i + 1]) opts.cacheDir = path.resolve(argv[++i]);
        else if (a === '--out-dir' && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
        else if (a === '--skip-camoufox') opts.skipCamoufox = true;
        else if (a === '--bundle-fonts') opts.bundleFonts = true;
        else if (a === '--fonts-url' && argv[i + 1]) opts.fontsUrl = argv[++i].trim();
        else if (a === '--dry-run') opts.dryRun = true;
    }

    if (opts.product && !PRODUCT_ID_RE.test(opts.product)) {
        throw new Error(`Invalid --product "${opts.product}". Expected kebab-case product identifier.`);
    }
    if (!['admin', 'client', 'both'].includes(opts.edition)) {
        throw new Error(`Invalid --edition "${opts.edition}". Expected admin, client, or both.`);
    }

    const presetKey = opts.target || opts.profileTag.toLowerCase();
    const preset = CLOUD_TARGET_PRESETS[presetKey] || null;
    if (opts.target && !preset) {
        throw new Error(`Unknown --target "${opts.target}". Supported: ${Object.keys(CLOUD_TARGET_PRESETS).join(', ')}`);
    }
    const fallback = preset || CLOUD_TARGET_PRESETS.tp5;
    if (!opts.serverUrl) opts.serverUrl = fallback.serverUrl;
    if (!opts.tlsPin) opts.tlsPin = fallback.tlsPin;
    if (!opts.profileTag && preset) opts.profileTag = preset.tag;
    opts.resolvedPreset = preset ? preset.tag : (opts.serverUrl === CLOUD_TARGET_PRESETS.vpn1.serverUrl ? 'vpn1' : 'tp5');

    if (!opts.knockToken && opts.knockTokenFile && fs.existsSync(opts.knockTokenFile)) {
        opts.knockToken = fs.readFileSync(opts.knockTokenFile, 'utf8').trim();
    }
    if (
        !opts.knockToken
        && !opts.dryRun
        && process.env.CAMOUFOX_AUTO_KNOCK_TOKEN !== '0'
        && opts.serverUrl === CLOUD_TARGET_PRESETS.tp5.serverUrl
        && fs.existsSync('/etc/camoufox-cloud/knock-config.json')
    ) {
        try {
            const kc = JSON.parse(fs.readFileSync('/etc/camoufox-cloud/knock-config.json', 'utf8'));
            if (Array.isArray(kc?.ports) && kc.ports.length === 3 && kc.secret) {
                opts.knockToken = Buffer.from(
                    JSON.stringify({
                        host: CLOUD_TARGET_PRESETS.tp5.host,
                        ports: kc.ports,
                        secret: kc.secret,
                        url: CLOUD_TARGET_PRESETS.tp5.serverUrl
                    }),
                    'utf8'
                ).toString('base64url');
            }
        } catch {
            // ignore unreadable local knock-config.json
        }
    }
    return opts;
}

function readDesktopVersion() {
    const pkg = JSON.parse(fs.readFileSync(path.join(desktopDir, 'package.json'), 'utf8'));
    return String(pkg.version || '1.1.0').trim();
}

function sha256File(filePath) {
    const hash = crypto.createHash('sha256');
    const fd = fs.openSync(filePath, 'r');
    const buf = Buffer.allocUnsafe(1024 * 1024);
    try {
        while (true) {
            const bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
            if (bytesRead <= 0) break;
            hash.update(buf.subarray(0, bytesRead));
        }
    } finally {
        fs.closeSync(fd);
    }
    return hash.digest('hex');
}

function sha512Base64File(filePath) {
    const hash = crypto.createHash('sha512');
    hash.update(fs.readFileSync(filePath));
    return `sha512-${hash.digest('base64')}`;
}

function assertPeExecutable(filePath, label, { requireX64 = false } = {}) {
    const fd = fs.openSync(filePath, 'r');
    try {
        const hdr = Buffer.alloc(4096);
        const n = fs.readSync(fd, hdr, 0, hdr.length, 0);
        if (n < 0x100 || hdr[0] !== 0x4d || hdr[1] !== 0x5a) {
            throw new Error(`${label} is not a valid MZ/PE executable: ${filePath}`);
        }
        const peOff = hdr.readUInt32LE(0x3c);
        if (peOff + 6 > n || hdr.toString('ascii', peOff, peOff + 4) !== 'PE\0\0') {
            throw new Error(`${label} is missing PE signature: ${filePath}`);
        }
        const machine = hdr.readUInt16LE(peOff + 4);
        if (requireX64 && machine !== 0x8664) {
            throw new Error(`${label} PE machine 0x${machine.toString(16)} != 0x8664 (x64): ${filePath}`);
        }
        if (machine !== 0x8664 && machine !== 0x014c) {
            throw new Error(`${label} unexpected PE machine 0x${machine.toString(16)}: ${filePath}`);
        }
    } finally {
        fs.closeSync(fd);
    }
}

function assertPe64Executable(filePath, label) {
    assertPeExecutable(filePath, label, { requireX64: true });
}

function downloadFile(url, dstPath) {
    fs.mkdirSync(path.dirname(dstPath), { recursive: true });
    const tmpPath = `${dstPath}.part-${process.pid}`;
    try {
        execFileSync('curl', ['-fsSL', '--retry', '3', '--retry-delay', '2', '-o', tmpPath, url], {
            stdio: 'inherit'
        });
        fs.renameSync(tmpPath, dstPath);
    } catch (err) {
        try { fs.rmSync(tmpPath, { force: true }); } catch {}
        throw err;
    }
}

function copyDir(src, dst, { skipNodeModules = false, skipTopNames = null, boundaryRoot = src } = {}) {
    fs.mkdirSync(dst, { recursive: true });
    const resolvedBoundary = fs.realpathSync(boundaryRoot);
    for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
        if (entry.name === '.DS_Store' || entry.name.startsWith('.download-') || entry.name.startsWith('._')) continue;
        if (skipNodeModules && entry.name === 'node_modules') continue;
        if (skipTopNames && skipTopNames.has(entry.name)) continue;
        const s = path.join(src, entry.name);
        const d = path.join(dst, entry.name);
        if (entry.isSymbolicLink()) {
            const realTarget = fs.realpathSync(s);
            if (!realTarget.startsWith(resolvedBoundary + path.sep) && realTarget !== resolvedBoundary) {
                throw new Error(`Refusing to stage external symlink ${s} -> ${realTarget}`);
            }
            const statTarget = fs.statSync(realTarget);
            // Windows NSIS cannot safely unpack Unix symlinks: materialize regular copies.
            if (statTarget.isDirectory()) {
                copyDir(realTarget, d, { skipNodeModules, boundaryRoot });
            } else if (statTarget.isFile()) {
                fs.copyFileSync(realTarget, d);
            }
        } else if (entry.isDirectory()) {
            copyDir(s, d, { skipNodeModules, boundaryRoot });
        } else if (entry.isFile()) {
            fs.copyFileSync(s, d);
        }
    }
}

function ensureCompressedFontsArchive(browserInstallDir, cacheDir, versionFolder) {
    const fontsDir = path.join(browserInstallDir, 'fonts');
    if (!fs.existsSync(fontsDir)) return null;
    const archivePath = path.join(cacheDir, 'camoufox', `fonts-${versionFolder}.tar.zst`);
    if (fs.existsSync(archivePath) && fs.statSync(archivePath).size > 0) {
        console.log(`[build-windows] Reusing cached fonts archive -> ${archivePath} (${(fs.statSync(archivePath).size / 1048576).toFixed(1)} MB)`);
        return archivePath;
    }
    fs.mkdirSync(path.dirname(archivePath), { recursive: true });
    const tmpArchive = `${archivePath}.tmp-${process.pid}`;
    console.log(`[build-windows] Compressing Camoufox fonts/ into ${archivePath} (keeps NSIS payload under 2 GiB limit)...`);
    try {
        execFileSync('bash', ['-lc', `tar -cf - -C "$1" fonts | zstd -T0 -6 -q -o "$2"`, '_', browserInstallDir, tmpArchive], {
            stdio: 'inherit'
        });
        fs.renameSync(tmpArchive, archivePath);
    } catch (err) {
        try { fs.rmSync(tmpArchive, { force: true }); } catch {}
        throw err;
    }
    console.log(`[build-windows] Compressed fonts/ -> ${archivePath} (${(fs.statSync(archivePath).size / 1048576).toFixed(1)} MB)`);
    return archivePath;
}

function ensureWindowsNode(cacheDir, nodeVersion) {
    const zipName = `node-v${nodeVersion}-win-x64.zip`;
    const nodeCacheDir = path.join(cacheDir, 'node', `v${nodeVersion}-win-x64`);
    const cachedNodeExe = path.join(nodeCacheDir, 'node.exe');
    if (fs.existsSync(cachedNodeExe)) {
        assertPe64Executable(cachedNodeExe, 'Cached Windows node.exe');
        console.log(`[build-windows] Reusing cached Windows Node.js v${nodeVersion} -> ${cachedNodeExe}`);
        return cachedNodeExe;
    }

    const zipPath = path.join(cacheDir, 'downloads', zipName);
    const sumsPath = path.join(cacheDir, 'downloads', `node-v${nodeVersion}-SHASUMS256.txt`);
    if (!fs.existsSync(sumsPath)) {
        downloadFile(`https://nodejs.org/dist/v${nodeVersion}/SHASUMS256.txt`, sumsPath);
    }
    const sumsText = fs.readFileSync(sumsPath, 'utf8');
    const sumLine = sumsText.split(/\r?\n/).find((l) => l.trim().endsWith(` ${zipName}`));
    if (!sumLine) {
        throw new Error(`Could not find ${zipName} entry in SHASUMS256.txt`);
    }
    const expectedSha = sumLine.trim().split(/\s+/)[0].toLowerCase();

    if (!fs.existsSync(zipPath) || sha256File(zipPath) !== expectedSha) {
        console.log(`[build-windows] Downloading official Node.js v${nodeVersion} (win-x64)...`);
        downloadFile(`https://nodejs.org/dist/v${nodeVersion}/${zipName}`, zipPath);
        const actualSha = sha256File(zipPath);
        if (actualSha !== expectedSha) {
            fs.rmSync(zipPath, { force: true });
            throw new Error(`SHA-256 mismatch for ${zipName}: expected ${expectedSha}, got ${actualSha}`);
        }
    }

    const extractTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-win-node-'));
    try {
        execFileSync('unzip', ['-q', zipPath, `node-v${nodeVersion}-win-x64/node.exe`, '-d', extractTmp], {
            stdio: 'inherit'
        });
        const extractedExe = path.join(extractTmp, `node-v${nodeVersion}-win-x64`, 'node.exe');
        assertPe64Executable(extractedExe, 'Extracted Windows node.exe');
        fs.mkdirSync(nodeCacheDir, { recursive: true });
        fs.copyFileSync(extractedExe, cachedNodeExe);
    } finally {
        fs.rmSync(extractTmp, { recursive: true, force: true });
    }
    console.log(`[build-windows] Verified Windows Node.js v${nodeVersion} -> ${cachedNodeExe}`);
    return cachedNodeExe;
}

function ensureWindowsImpitPkg(cacheDir) {
    const lockPath = path.join(desktopDir, 'package-lock.json');
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    const entry = lock?.packages?.['node_modules/impit-win32-x64-msvc'];
    if (!entry?.resolved || !entry?.version) {
        throw new Error('Could not find impit-win32-x64-msvc entry in fingerprint/desktop/package-lock.json');
    }
    const pkgCacheDir = path.join(cacheDir, 'npm', `impit-win32-x64-msvc-${entry.version}`);
    const markerFile = path.join(pkgCacheDir, 'package.json');
    if (fs.existsSync(markerFile)) {
        console.log(`[build-windows] Reusing cached impit-win32-x64-msvc@${entry.version}`);
        return pkgCacheDir;
    }

    const tgzPath = path.join(cacheDir, 'downloads', `impit-win32-x64-msvc-${entry.version}.tgz`);
    if (!fs.existsSync(tgzPath)) {
        console.log(`[build-windows] Downloading impit-win32-x64-msvc@${entry.version}...`);
        downloadFile(entry.resolved, tgzPath);
    }
    if (entry.integrity && entry.integrity.startsWith('sha512-')) {
        const actual = sha512Base64File(tgzPath);
        if (actual !== entry.integrity) {
            fs.rmSync(tgzPath, { force: true });
            throw new Error(`Integrity mismatch for impit-win32-x64-msvc: expected ${entry.integrity}, got ${actual}`);
        }
    }
    const extractTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-win-impit-'));
    try {
        execFileSync('tar', ['-xzf', tgzPath, '-C', extractTmp], { stdio: 'inherit' });
        const unpacked = path.join(extractTmp, 'package');
        if (!fs.existsSync(path.join(unpacked, 'package.json'))) {
            throw new Error('Extracted impit-win32-x64-msvc tarball is missing package.json');
        }
        fs.rmSync(pkgCacheDir, { recursive: true, force: true });
        copyDir(unpacked, pkgCacheDir);
    } finally {
        fs.rmSync(extractTmp, { recursive: true, force: true });
    }
    console.log(`[build-windows] Cached impit-win32-x64-msvc@${entry.version} -> ${pkgCacheDir}`);
    return pkgCacheDir;
}

async function ensureWindowsCamoufox(cacheDir) {
    const pkgmanCandidates = [
        path.join(desktopDir, 'node_modules', 'camoufox', 'dist', 'pkgman.js'),
        path.join(repoRoot, 'node_modules', 'camoufox', 'dist', 'pkgman.js')
    ];
    const pkgmanPath = pkgmanCandidates.find((p) => fs.existsSync(p));
    if (!pkgmanPath) {
        throw new Error('Could not find installed camoufox/dist/pkgman.js');
    }
    const browserPinPath = path.join(path.dirname(pkgmanPath), 'browser-pin.js');
    const pkgman = await import(pathToFileURL(pkgmanPath).href);
    const browserPin = await import(pathToFileURL(browserPinPath).href);

    const pinned = typeof browserPin.effectivePin === 'function' ? browserPin.effectivePin({}) : null;
    console.log(`[build-windows] Querying Windows x86_64 Camoufox releases (pinned=${pinned ? JSON.stringify(pinned) : 'latest'})...`);

    const versions = await pkgman.listAvailableVersions(undefined, true, 'win', 'x86_64', false);
    if (!Array.isArray(versions) || versions.length === 0) {
        throw new Error('No compatible Windows x86_64 Camoufox releases found.');
    }

    let selected = versions[0];
    if (pinned && typeof browserPin.pinMatches === 'function') {
        const matched = versions.find((v) => browserPin.pinMatches(pinned, v.repoName || 'official', v.version.version, v.version.build));
        if (matched) selected = matched;
    }

    const repoName = selected.repoName || 'official';
    const sha8 = selected.sha8 || (selected.sha256 ? selected.sha256.slice(0, 8) : '');
    const versionFolder = sha8 ? `${selected.version.fullString}-${sha8}` : selected.version.fullString;
    const activeRel = `browsers/${repoName}/${versionFolder}`;
    const installDir = path.join(cacheDir, 'camoufox', activeRel);
    const exePath = path.join(installDir, 'camoufox.exe');

    if (fs.existsSync(exePath) && fs.existsSync(path.join(installDir, 'version.json'))) {
        assertPe64Executable(exePath, 'Cached Windows camoufox.exe');
        console.log(`[build-windows] Reusing cached Windows Camoufox (${activeRel}) -> ${installDir}`);
        return {
            activeRel,
            installDir,
            version: selected.version.version,
            build: selected.version.build,
            downloadUrl: selected.url,
            sha256: selected.sha256 || null
        };
    }

    const zipName = `camoufox-${versionFolder}-win-x86_64.zip`;
    const zipPath = path.join(cacheDir, 'downloads', zipName);
    const expectedSha = selected.sha256 ? String(selected.sha256).toLowerCase() : '';

    if (!fs.existsSync(zipPath) || (expectedSha && sha256File(zipPath) !== expectedSha)) {
        console.log(`[build-windows] Downloading Windows Camoufox: ${selected.url}`);
        downloadFile(selected.url, zipPath);
        if (expectedSha) {
            const actualSha = sha256File(zipPath);
            if (actualSha !== expectedSha) {
                fs.rmSync(zipPath, { force: true });
                throw new Error(`SHA-256 mismatch for ${zipName}: expected ${expectedSha}, got ${actualSha}`);
            }
        }
    }

    const extractTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-win-browser-'));
    try {
        execFileSync('unzip', ['-q', zipPath, '-d', extractTmp], { stdio: 'inherit' });
        const extractedExe = path.join(extractTmp, 'camoufox.exe');
        if (!fs.existsSync(extractedExe)) {
            throw new Error(`Extracted Windows Camoufox archive missing camoufox.exe in ${extractTmp}`);
        }
        assertPe64Executable(extractedExe, 'Extracted Windows camoufox.exe');

        const metadata = typeof selected.toMetadata === 'function'
            ? selected.toMetadata()
            : {
                version: selected.version.version,
                build: selected.version.build,
                prerelease: Boolean(selected.isPrerelease),
                sha256: selected.sha256 ?? null,
                created_at: selected.assetCreatedAt ?? null,
                interface: selected.interface ?? null
            };
        fs.writeFileSync(path.join(extractTmp, 'version.json'), JSON.stringify(metadata));

        fs.rmSync(installDir, { recursive: true, force: true });
        fs.mkdirSync(path.dirname(installDir), { recursive: true });
        copyDir(extractTmp, installDir);
    } finally {
        fs.rmSync(extractTmp, { recursive: true, force: true });
    }
    console.log(`[build-windows] Verified Windows Camoufox (${activeRel}) -> ${installDir}`);
    return {
        activeRel,
        installDir,
        version: selected.version.version,
        build: selected.version.build,
        downloadUrl: selected.url,
        sha256: selected.sha256 || null
    };
}

function findHostCamoufoxDataCache() {
    const candidates = [
        process.env.CAMOUFOX_DATA_CACHE_DIR,
        path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache'), 'camoufox'),
        '/root/.cache/camoufox',
        '/opt/camoufox-cloud/browser-home/.cache/camoufox'
    ].filter(Boolean);
    for (const c of candidates) {
        if (fs.existsSync(path.join(c, 'fpgen')) && fs.existsSync(path.join(c, 'geoip'))) {
            return c;
        }
    }
    return null;
}

function stageNodeModulesForWindows(dstNodeModules, winImpitDir) {
    const moduleSearchRoots = [
        path.join(desktopDir, 'node_modules'),
        path.join(repoRoot, 'node_modules')
    ].filter((p) => fs.existsSync(p));

    function findInstalledPackageDir(pkgName, parentDir = null) {
        let cur = parentDir;
        while (cur && cur.startsWith(repoRoot)) {
            const nested = path.join(cur, 'node_modules', pkgName);
            if (fs.existsSync(path.join(nested, 'package.json'))) return nested;
            const next = path.dirname(cur);
            if (next === cur) break;
            cur = next;
        }
        for (const root of moduleSearchRoots) {
            const candidate = path.join(root, pkgName);
            if (fs.existsSync(path.join(candidate, 'package.json'))) return candidate;
        }
        return null;
    }

    fs.mkdirSync(dstNodeModules, { recursive: true });
    const stagedTopPackages = new Map();
    const visitedSrcDirs = new Set();
    const queue = [
        { name: 'camoufox', parentSrcDir: null, parentDstDir: null, required: true },
        { name: 'playwright-core', parentSrcDir: null, parentDstDir: null, required: true },
        { name: 'dotenv', parentSrcDir: null, parentDstDir: null, required: true }
    ];

    while (queue.length > 0) {
        const { name, parentSrcDir, parentDstDir, required } = queue.shift();
        // Skip non-Windows native optional addons (e.g. impit-linux-x64-gnu, impit-darwin-arm64)
        if (/^impit-(linux|darwin)-/.test(name) || name === 'impit-win32-arm64-msvc') continue;
        if (name === 'impit-win32-x64-msvc') {
            if (!stagedTopPackages.has(name)) {
                stagedTopPackages.set(name, winImpitDir);
                copyDir(winImpitDir, path.join(dstNodeModules, name), { skipNodeModules: true });
            }
            continue;
        }
        const pkgDir = findInstalledPackageDir(name, parentSrcDir);
        if (!pkgDir) {
            if (required) {
                throw new Error(`Required runtime dependency "${name}" is not installed in desktop/ or root node_modules.`);
            }
            continue;
        }
        const isNestedOverride = Boolean(parentSrcDir && pkgDir.startsWith(parentSrcDir + path.sep));
        let targetDstDir;
        if (isNestedOverride && parentDstDir) {
            targetDstDir = path.join(parentDstDir, 'node_modules', name);
        } else {
            if (stagedTopPackages.has(name)) continue;
            stagedTopPackages.set(name, pkgDir);
            targetDstDir = path.join(dstNodeModules, name);
        }
        const visitKey = `${pkgDir}=>${targetDstDir}`;
        if (visitedSrcDirs.has(visitKey)) continue;
        visitedSrcDirs.add(visitKey);

        copyDir(pkgDir, targetDstDir, { skipNodeModules: true });
        try {
            const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));
            const deps = {
                ...(pkgJson.dependencies || {}),
                ...(pkgJson.optionalDependencies || {})
            };
            for (const depName of Object.keys(deps)) {
                queue.push({ name: depName, parentSrcDir: pkgDir, parentDstDir: targetDstDir });
            }
        } catch {
            // ignore
        }
    }

    // Ensure impit-win32-x64-msvc is present whenever impit is staged
    if (stagedTopPackages.has('impit') && !stagedTopPackages.has('impit-win32-x64-msvc')) {
        copyDir(winImpitDir, path.join(dstNodeModules, 'impit-win32-x64-msvc'), { skipNodeModules: true });
    }
}

function writeCloudDefaultsJson(suiteDir, { serverUrl, knockToken, tlsPin }) {
    const payload = {
        serverUrl,
        tlsFingerprintSha256: tlsPin,
        ...(knockToken ? { knockToken } : {})
    };
    const dst = path.join(suiteDir, 'desktop', 'cloud-defaults.json');
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.writeFileSync(dst, JSON.stringify(payload, null, 2) + '\n', { mode: 0o644 });
}

function isPlainObject(v) {
    return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

export function deepMergeJson(base, overlay) {
    if (!isPlainObject(overlay)) return overlay;
    const out = isPlainObject(base) ? { ...base } : {};
    for (const [k, v] of Object.entries(overlay)) {
        if (v === null) {
            delete out[k];
        } else if (isPlainObject(v) && isPlainObject(out[k])) {
            out[k] = deepMergeJson(out[k], v);
        } else {
            out[k] = Array.isArray(v) ? [...v] : v;
        }
    }
    return out;
}

export function resolveWindowsProductManifest(rawProductId, { repoRoot: customRepoRoot = repoRoot } = {}) {
    const resolvedRoot = path.resolve(customRepoRoot);
    const aliases = { ...DEFAULT_PRODUCT_ALIASES };
    const regPath = path.join(resolvedRoot, 'products', 'registry.json');
    let registry = null;
    if (fs.existsSync(regPath)) {
        try {
            registry = JSON.parse(fs.readFileSync(regPath, 'utf8'));
            if (isPlainObject(registry?.aliases)) {
                for (const [k, v] of Object.entries(registry.aliases)) {
                    if (typeof k === 'string' && typeof v === 'string') {
                        aliases[k.trim().toLowerCase()] = v.trim().toLowerCase();
                    }
                }
            }
        } catch {
            registry = null;
        }
    }
    const normalized = String(rawProductId || 'platform-studio').trim().toLowerCase();
    const productId = aliases[normalized] || normalized;
    const relManifest = registry?.products?.[productId]?.manifest || `products/${productId}/product.manifest.json`;
    const manifestPath = path.resolve(resolvedRoot, relManifest);
    if (!fs.existsSync(manifestPath)) {
        throw new Error(`Product manifest not found for "${productId}": ${manifestPath}`);
    }
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    const targets = Array.isArray(manifest?.targets) ? manifest.targets : [];
    if (!targets.includes('windows-nsis') && !targets.includes('desktop-windows')) {
        throw new Error(
            `Product "${productId}" does not support Windows NSIS target (targets: [${targets.join(', ')}])`
        );
    }
    if (!manifest?.desktop) {
        throw new Error(`Product "${productId}" has desktop=null and cannot build a Windows desktop installer.`);
    }
    return { productId, manifest, manifestPath };
}

export function collectWindowsSuiteCopyPlan({
    repoRoot: customRepoRoot = repoRoot,
    desktopDir: customDesktopDir = desktopDir,
    productId = '',
    manifest = null
} = {}) {
    const resolvedRoot = path.resolve(customRepoRoot);
    const resolvedDesktop = path.resolve(customDesktopDir);
    const canonicalProduct = String(productId || '').trim().toLowerCase();
    const isRestrictedProduct = Boolean(canonicalProduct && canonicalProduct !== 'platform-studio');

    if (isRestrictedProduct) {
        const stagedPlan = planProductStaging({
            product: canonicalProduct,
            useProductDir: true,
            repoRoot: resolvedRoot,
            desktopDir: resolvedDesktop
        });
        const frontendOutRel = String(manifest?.frontend?.outDir || `dist-profiles/${canonicalProduct}`).replace(/^\/+|\/+$/g, '');
        return {
            mode: 'product-allowlist',
            productId: canonicalProduct,
            targetStageRoot: stagedPlan.targetDir,
            frontendIndexAbs: path.join(resolvedDesktop, frontendOutRel, 'index.html'),
            files: stagedPlan.files,
            missingIncludeGlobs: stagedPlan.missingIncludeGlobs,
            directories: []
        };
    }

    const dirs = [
        { src: path.join(resolvedDesktop, 'core'), dstRel: 'desktop/core', required: true },
        { src: path.join(resolvedDesktop, 'dist'), dstRel: 'desktop/dist', required: true },
        { src: path.join(resolvedDesktop, 'vendor', 'extensions'), dstRel: 'desktop/vendor/extensions', required: false },
        { src: path.join(resolvedRoot, 'fingerprint', 'shared'), fallbackSrc: path.join(resolvedRoot, 'shared'), dstRel: 'shared', required: true },
        { src: path.join(resolvedRoot, 'fingerprint', 'shared', 'contracts'), dstRel: 'shared/contracts', required: false },
        { src: path.join(resolvedRoot, 'fingerprint', 'src', 'camoufox'), fallbackSrc: path.join(resolvedRoot, 'src', 'camoufox'), dstRel: 'src/camoufox', required: true },
        { src: path.join(resolvedRoot, 'fingerprint', 'src', 'transport'), fallbackSrc: path.join(resolvedRoot, 'src', 'transport'), dstRel: 'src/transport', required: true },
        { src: path.join(resolvedRoot, 'fingerprint', 'src', 'utils'), fallbackSrc: path.join(resolvedRoot, 'src', 'utils'), dstRel: 'src/utils', required: true },
        ...WINDOWS_BUNDLED_EXTENSIONS.map((extId) => ({
            src: path.join(resolvedRoot, 'extensions', extId),
            dstRel: `extensions/${extId}`,
            required: false
        }))
    ];

    const resolvedDirs = dirs.map((d) => {
        const actualSrc = fs.existsSync(d.src) ? d.src : (d.fallbackSrc && fs.existsSync(d.fallbackSrc) ? d.fallbackSrc : d.src);
        return {
            src: actualSrc,
            dstRel: d.dstRel,
            required: d.required,
            exists: fs.existsSync(actualSrc)
        };
    });

    return {
        mode: 'studio-full',
        productId: canonicalProduct || 'platform-studio',
        targetStageRoot: path.join(resolvedDesktop, 'src-tauri', 'resources', 'suite'),
        frontendIndexAbs: path.join(resolvedDesktop, 'dist', 'index.html'),
        directories: resolvedDirs,
        files: []
    };
}

export function buildWindowsProductBuildSpec({
    productId,
    manifest,
    repoRoot: customRepoRoot = repoRoot,
    desktopDir: customDesktopDir = desktopDir
} = {}) {
    const resolvedRoot = path.resolve(customRepoRoot);
    const resolvedDesktop = path.resolve(customDesktopDir);
    const cargoFeatures = Array.from(new Set([
        'core-shell',
        ...(Array.isArray(manifest?.desktop?.cargoFeatures) ? manifest.desktop.cargoFeatures : [])
    ]));

    const overlayPaths = [];
    for (const rel of [manifest?.desktop?.tauriOverlay, manifest?.desktop?.tauriWindowsOverlay]) {
        if (rel && typeof rel === 'string' && rel.trim()) {
            const abs = path.resolve(resolvedRoot, rel.trim());
            if (fs.existsSync(abs)) {
                overlayPaths.push(abs);
            }
        }
    }

    let mergedOverlay = {};
    for (const overlayAbs of overlayPaths) {
        const parsed = JSON.parse(fs.readFileSync(overlayAbs, 'utf8'));
        mergedOverlay = deepMergeJson(mergedOverlay, parsed);
    }

    // Align default platform-studio Windows build overlay with studio-full staging layout
    // (collectWindowsSuiteCopyPlan stages to resources/suite and UI builds into ../dist).
    if (productId === 'platform-studio') {
        mergedOverlay = deepMergeJson(mergedOverlay, {
            build: { frontendDist: '../dist' },
            bundle: { resources: ['resources/suite/**/*'] }
        });
    }

    const productName = String(
        mergedOverlay.productName
        || manifest?.desktop?.productName
        || manifest?.displayName
        || 'Camoufox Studio'
    ).trim();
    const mainBinaryName = String(
        mergedOverlay.mainBinaryName
        || (productId === 'operator-client' ? 'camoufox-operator' : 'camoufox-studio')
    ).trim();
    const version = String(manifest?.version || mergedOverlay.version || readDesktopVersion()).trim();

    return {
        productId,
        version,
        productName,
        mainBinaryName,
        expectedNsisPrefix: `${productName}_`,
        outputFilenamePrefix: productName.replace(/\s+/g, '-'),
        cargoFeatures,
        overlayPaths,
        mergedOverlay,
        frontendIndexAbs: productId === 'platform-studio'
            ? path.join(resolvedDesktop, 'dist', 'index.html')
            : path.join(resolvedDesktop, String(manifest?.frontend?.outDir || `dist-profiles/${productId}`), 'index.html')
    };
}

function copyRelFile(rel, targetRoot = stageRoot) {
    const src = path.join(repoRoot, rel);
    const dst = path.join(targetRoot, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
}

async function stageWindowsSuite({ opts, version, winNodeExe, winImpitDir, winCamoufox, productId = '', manifest = null }) {
    const plan = collectWindowsSuiteCopyPlan({ repoRoot, desktopDir, productId, manifest });
    const targetStageRoot = plan.targetStageRoot;

    fs.rmSync(targetStageRoot, { recursive: true, force: true });
    fs.mkdirSync(targetStageRoot, { recursive: true });

    if (plan.mode === 'product-allowlist') {
        fs.writeFileSync(
            path.join(targetStageRoot, 'package.json'),
            JSON.stringify({ name: `camoufox-${plan.productId}-runtime`, version, private: true, type: 'module' }, null, 2) + '\n'
        );
        for (const item of plan.files) {
            const srcAbs = path.join(repoRoot, item.srcRel);
            const dstAbs = path.join(targetStageRoot, item.dstRel);
            if (!fs.existsSync(srcAbs)) continue;
            fs.mkdirSync(path.dirname(dstAbs), { recursive: true });
            fs.copyFileSync(srcAbs, dstAbs);
        }
        const entrySrc = path.join(repoRoot, manifest?.packaging?.desktopEntry || 'fingerprint/desktop/client-entry.mjs');
        if (fs.existsSync(entrySrc)) {
            const entryDst = path.join(targetStageRoot, 'desktop', 'server.mjs');
            fs.mkdirSync(path.dirname(entryDst), { recursive: true });
            fs.copyFileSync(entrySrc, entryDst);
        }
        const desktopPkgSrc = path.join(desktopDir, 'package.json');
        if (fs.existsSync(desktopPkgSrc)) {
            const desktopPkgDst = path.join(targetStageRoot, 'desktop', 'package.json');
            fs.mkdirSync(path.dirname(desktopPkgDst), { recursive: true });
            fs.copyFileSync(desktopPkgSrc, desktopPkgDst);
        }
        verifyStagedEsmImports(targetStageRoot);
    } else {
        packageGoogleQrSmsHelper({ repoRoot });

        fs.writeFileSync(
            path.join(targetStageRoot, 'package.json'),
            JSON.stringify({ name: 'camoufox-studio-runtime', version, private: true, type: 'module' }, null, 2) + '\n'
        );

        copyRelFile('desktop/telemetry.mjs', targetStageRoot);
        copyRelFile('desktop/log-collector.mjs', targetStageRoot);
        copyRelFile('shared/zstd-duplex-dict.mjs', targetStageRoot);
        for (const d of plan.directories) {
            if (!d.exists) {
                if (d.required) {
                    throw new Error(`Required Windows suite source directory missing: ${d.src}`);
                }
                continue;
            }
            copyDir(fs.realpathSync(d.src), path.join(targetStageRoot, d.dstRel));
        }

        for (const entry of fs.readdirSync(desktopDir, { withFileTypes: true })) {
            if (!entry.isFile()) continue;
            if (entry.name.startsWith('.') || entry.name.includes('.sync-')) continue;
            if (!/\.(mjs|py)$/i.test(entry.name)) continue;
            copyRelFile(`desktop/${entry.name}`, targetStageRoot);
        }

        // Canonical camera-inject path: suite/shared/camera-inject/*.mjs (never sources.json)
        const cameraInjectSrc = path.join(repoRoot, 'camera', 'inject');
        const cameraInjectDst = path.join(targetStageRoot, 'shared', 'camera-inject');
        if (fs.existsSync(cameraInjectSrc)) {
            fs.mkdirSync(cameraInjectDst, { recursive: true });
            for (const entry of fs.readdirSync(cameraInjectSrc, { withFileTypes: true })) {
                if (!entry.isFile() || entry.name === 'sources.json' || !/\.mjs$/i.test(entry.name)) continue;
                fs.copyFileSync(path.join(cameraInjectSrc, entry.name), path.join(cameraInjectDst, entry.name));
            }
        }

        copyRelFile('src/config.js', targetStageRoot);
        copyRelFile('scripts/audit-adspower-profiles.js', targetStageRoot);
        copyRelFile('scripts/ensure-camoufox-baseline.js', targetStageRoot);
        copyRelFile('scripts/query-traffic-attribution.js', targetStageRoot);
        copyRelFile('scripts/verify-camoufox-coherence.js', targetStageRoot);
        copyRelFile('config/names.json', targetStageRoot);
        verifyStagedEsmImports(targetStageRoot);
    }

    stageNodeModulesForWindows(path.join(targetStageRoot, 'node_modules'), winImpitDir);

    // Bundle Windows x64 Node.js runtime
    const stagedNodeExe = path.join(targetStageRoot, 'runtime', 'node', 'node.exe');
    fs.mkdirSync(path.dirname(stagedNodeExe), { recursive: true });
    fs.copyFileSync(winNodeExe, stagedNodeExe);

    // Bundle Windows x64 Camoufox browser kernel + fpgen + geoip
    if (winCamoufox) {
        const bundledCamoufoxRoot = path.join(targetStageRoot, 'runtime', 'camoufox');
        const dstBrowserDir = path.join(bundledCamoufoxRoot, winCamoufox.activeRel);
        // Always omit raw 2.1 GB fonts/ directory from NSIS payload.
        // By default, emit fonts-manifest.json so server.mjs auto-detects missing fonts
        // and downloads/extracts them in the background on first launch (~200 MB installer).
        // Pass --bundle-fonts to embed fonts.tar.zst offline inside the installer.
        copyDir(winCamoufox.installDir, dstBrowserDir, { skipTopNames: new Set(['fonts']) });
        if (opts.bundleFonts) {
            const versionFolder = path.basename(winCamoufox.activeRel);
            const fontsArchive = ensureCompressedFontsArchive(winCamoufox.installDir, opts.cacheDir, versionFolder);
            if (fontsArchive) {
                fs.copyFileSync(fontsArchive, path.join(dstBrowserDir, 'fonts.tar.zst'));
            }
        } else {
            fs.writeFileSync(
                path.join(dstBrowserDir, 'fonts-manifest.json'),
                JSON.stringify({
                    version: winCamoufox.version || null,
                    build: winCamoufox.build || null,
                    sha256: winCamoufox.sha256 || null,
                    downloadUrl: winCamoufox.downloadUrl || null,
                    fontsArchiveUrl: opts.fontsUrl || null,
                    fontsArchiveSha256: null
                }, null, 2) + '\n'
            );
            console.log(`[build-windows] Omitted 2.1 GB fonts/ (auto-download manifest written -> fonts-manifest.json)`);
        }

        const kernelCameraDir = path.join(repoRoot, 'camera', 'kernel');
        if (fs.existsSync(path.join(kernelCameraDir, 'bootstrap.sys.mjs'))) {
            const installed = installKernelCameraIntoApp(dstBrowserDir, kernelCameraDir);
            console.log(`[build-windows] camera/kernel installed into staged Windows Camoufox (changed=${installed.changed})`);
        }

        fs.writeFileSync(
            path.join(bundledCamoufoxRoot, 'config.json'),
            JSON.stringify({ active_version: winCamoufox.activeRel }, null, 2) + '\n'
        );
        fs.writeFileSync(path.join(bundledCamoufoxRoot, '.0.5_FLAG'), '');

        const dataCache = findHostCamoufoxDataCache();
        if (dataCache) {
            const srcFpgen = path.join(dataCache, 'fpgen');
            if (fs.existsSync(srcFpgen)) {
                const dstFpgen = path.join(bundledCamoufoxRoot, 'fpgen');
                fs.mkdirSync(dstFpgen, { recursive: true });
                for (const entry of fs.readdirSync(srcFpgen, { withFileTypes: true })) {
                    if (!entry.isFile() || entry.name === 'values.dat') continue;
                    fs.copyFileSync(path.join(srcFpgen, entry.name), path.join(dstFpgen, entry.name));
                }
                console.log(`[build-windows] Bundled fpgen model -> ${dstFpgen}`);
            }
            const srcGeoip = path.join(dataCache, 'geoip');
            if (fs.existsSync(srcGeoip)) {
                const dstGeoip = path.join(bundledCamoufoxRoot, 'geoip');
                copyDir(srcGeoip, dstGeoip);
                console.log(`[build-windows] Bundled GeoIP database -> ${dstGeoip}`);
            }
        } else {
            console.warn('[build-windows] Warning: host fpgen/geoip cache not found; first launch on Windows will fetch them.');
        }
    }

    writeCloudDefaultsJson(targetStageRoot, {
        serverUrl: opts.serverUrl,
        knockToken: opts.knockToken,
        tlsPin: opts.tlsPin
    });
    return targetStageRoot;
}

function switchStagedSuiteToClientEdition(version) {
    fs.copyFileSync(path.join(desktopDir, 'server.mjs'), path.join(stageRoot, 'desktop', 'local-server.mjs'));
    fs.copyFileSync(path.join(desktopDir, 'cloud-client-server.mjs'), path.join(stageRoot, 'desktop', 'cloud-client-server.mjs'));
    fs.copyFileSync(path.join(desktopDir, 'client-entry.mjs'), path.join(stageRoot, 'desktop', 'server.mjs'));
    fs.copyFileSync(path.join(desktopDir, 'local-cloud-sync.mjs'), path.join(stageRoot, 'desktop', 'local-cloud-sync.mjs'));
    fs.copyFileSync(path.join(desktopDir, 'package.json'), path.join(stageRoot, 'desktop', 'package.json'));
    fs.writeFileSync(
        path.join(stageRoot, 'package.json'),
        JSON.stringify({ name: 'camoufox-cloud-client', version, private: true, type: 'module' }, null, 2) + '\n',
        { mode: 0o644 }
    );
}

function buildCargoEnv() {
    const cacheBase = process.env.CAMOUFOX_REMOTE_CACHE_DIR || '/root/.cache/camoufox-remote-build';
    const cargoTargetDir = process.env.CARGO_TARGET_DIR || path.join(cacheBase, 'cargo-target-win');
    const xwinCacheDir = process.env.XWIN_CACHE_DIR || path.join(cacheBase, 'xwin');
    fs.mkdirSync(cargoTargetDir, { recursive: true });
    fs.mkdirSync(xwinCacheDir, { recursive: true });
    const homeCargoBin = path.join(os.homedir(), '.cargo', 'bin');
    const pathParts = [homeCargoBin, '/usr/local/bin', process.env.PATH || ''].filter(Boolean);
    return {
        ...process.env,
        PATH: pathParts.join(path.delimiter),
        CARGO_TARGET_DIR: cargoTargetDir,
        XWIN_CACHE_DIR: xwinCacheDir,
        XWIN_CROSS_COMPILER: process.env.XWIN_CROSS_COMPILER || 'clang',
        CAMOUFOX_SKIP_UI_BUILD: '1'
    };
}

function runTauriNsisBuild({ configPath, env, expectedPrefix, cargoFeatures = null }) {
    const tauriBin = path.join(desktopDir, 'node_modules', '.bin', 'tauri');
    const cmd = fs.existsSync(tauriBin) ? tauriBin : 'npx';
    const baseArgs = fs.existsSync(tauriBin)
        ? ['build', '--target', TARGET_TRIPLE, '--runner', 'cargo-xwin', '--bundles', 'nsis', '--config', configPath]
        : ['tauri', 'build', '--target', TARGET_TRIPLE, '--runner', 'cargo-xwin', '--bundles', 'nsis', '--config', configPath];
    const args = Array.isArray(cargoFeatures) && cargoFeatures.length > 0
        ? [...baseArgs, '--', '--no-default-features', '--features', cargoFeatures.join(',')]
        : baseArgs;

    execFileSync(cmd, args, {
        cwd: desktopDir,
        env,
        stdio: 'inherit'
    });

    const nsisDir = path.join(env.CARGO_TARGET_DIR, TARGET_TRIPLE, 'release', 'bundle', 'nsis');
    if (!fs.existsSync(nsisDir)) {
        throw new Error(`Expected NSIS output directory not found: ${nsisDir}`);
    }
    const candidates = fs.readdirSync(nsisDir)
        .filter((f) => f.endsWith('-setup.exe') && f.startsWith(expectedPrefix))
        .map((f) => path.join(nsisDir, f))
        .sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
    if (candidates.length === 0) {
        throw new Error(`No NSIS installer matching "${expectedPrefix}*-setup.exe" found in ${nsisDir}`);
    }
    return candidates[0];
}

async function main() {
    const opts = parseArgs(process.argv.slice(2));
    const tagSuffix = opts.profileTag ? `_${opts.profileTag}` : '';
    const outDir = opts.outDir || path.join(
        process.env.CAMOUFOX_REMOTE_CACHE_DIR || '/root/.cache/camoufox-remote-build',
        'win-dist'
    );

    if (opts.product) {
        const { productId, manifest } = resolveWindowsProductManifest(opts.product, { repoRoot });
        const spec = buildWindowsProductBuildSpec({ productId, manifest, repoRoot, desktopDir });
        if (!fs.existsSync(spec.frontendIndexAbs)) {
            throw new Error(
                `Frontend UI dist missing for product "${productId}" (${spec.frontendIndexAbs}). `
                + `Build UI first with "node ops/scripts/remote-ops.mjs build:ui --product ${productId}${productId !== 'platform-studio' ? ' --use-product-outdir' : ''}".`
            );
        }

        const summaryPlan = {
            mode: 'product',
            product: productId,
            productName: spec.productName,
            version: spec.version,
            cargoFeatures: spec.cargoFeatures,
            overlayPaths: spec.overlayPaths,
            target: opts.resolvedPreset,
            tag: opts.profileTag || null,
            nodeVersion: opts.nodeVersion,
            offlineCamoufox: !opts.skipCamoufox,
            serverUrl: opts.serverUrl,
            tlsPin: `${opts.tlsPin.slice(0, 17)}...`,
            hasKnockToken: Boolean(opts.knockToken),
            cacheDir: opts.cacheDir,
            outDir
        };
        console.log('[build-windows] Plan:', JSON.stringify(summaryPlan, null, 2));
        if (opts.dryRun) return;

        fs.mkdirSync(opts.cacheDir, { recursive: true });
        fs.mkdirSync(outDir, { recursive: true });

        const winNodeExe = ensureWindowsNode(opts.cacheDir, opts.nodeVersion);
        const winImpitDir = ensureWindowsImpitPkg(opts.cacheDir);
        const winCamoufox = opts.skipCamoufox ? null : await ensureWindowsCamoufox(opts.cacheDir);

        await stageWindowsSuite({
            opts,
            version: spec.version,
            winNodeExe,
            winImpitDir,
            winCamoufox,
            productId,
            manifest
        });

        const tmpOverlayDir = fs.mkdtempSync(path.join(os.tmpdir(), `cfx-win-overlay-${productId}-`));
        const mergedOverlayPath = path.join(tmpOverlayDir, `${productId}.windows.merged.json`);
        try {
            fs.writeFileSync(mergedOverlayPath, JSON.stringify(spec.mergedOverlay, null, 2) + '\n', 'utf8');
            const buildEnv = {
                ...buildCargoEnv(),
                CAMOUFOX_PRODUCT: productId,
                TAURI_CONFIG: JSON.stringify(spec.mergedOverlay)
            };
            console.log(`\n========== [WIN Product] Building ${spec.productName} (${productId}, features=${spec.cargoFeatures.join(',')}) ==========`);
            const builtExe = runTauriNsisBuild({
                configPath: mergedOverlayPath,
                env: buildEnv,
                expectedPrefix: spec.expectedNsisPrefix,
                cargoFeatures: spec.cargoFeatures
            });
            const builtMainExe = path.join(buildEnv.CARGO_TARGET_DIR, TARGET_TRIPLE, 'release', `${spec.mainBinaryName}.exe`);
            if (fs.existsSync(builtMainExe)) assertPe64Executable(builtMainExe, `${spec.mainBinaryName}.exe`);
            const finalName = `${spec.outputFilenamePrefix}${tagSuffix}_${spec.version}_x64-setup.exe`;
            const finalPath = path.join(outDir, finalName);
            fs.copyFileSync(builtExe, finalPath);
            assertPeExecutable(finalPath, finalName);
            const sizeBytes = fs.statSync(finalPath).size;
            const sha256 = sha256File(finalPath);
            const outputs = [{ product: productId, filename: finalName, path: finalPath, sizeBytes, sha256 }];
            console.log(`[build-windows] PRODUCT OK -> ${finalPath} (${(sizeBytes / 1048576).toFixed(1)} MB, sha256=${sha256})`);
            console.log('\n[build-windows] Summary:');
            console.log(JSON.stringify({ ok: true, product: productId, version: spec.version, target: opts.resolvedPreset, outputs }, null, 2));
        } finally {
            fs.rmSync(tmpOverlayDir, { recursive: true, force: true });
        }
        return;
    }

    const version = readDesktopVersion();
    const distIndex = path.join(desktopDir, 'dist', 'index.html');
    if (!fs.existsSync(distIndex)) {
        throw new Error(`Frontend UI dist missing (${distIndex}). Build UI first with "npm run ui:build".`);
    }

    const summaryPlan = {
        target: opts.resolvedPreset,
        tag: opts.profileTag || null,
        edition: opts.edition,
        version,
        nodeVersion: opts.nodeVersion,
        offlineCamoufox: !opts.skipCamoufox,
        serverUrl: opts.serverUrl,
        tlsPin: `${opts.tlsPin.slice(0, 17)}...`,
        hasKnockToken: Boolean(opts.knockToken),
        cacheDir: opts.cacheDir,
        outDir
    };
    console.log('[build-windows] Plan:', JSON.stringify(summaryPlan, null, 2));
    if (opts.dryRun) return;

    fs.mkdirSync(opts.cacheDir, { recursive: true });
    fs.mkdirSync(outDir, { recursive: true });

    const winNodeExe = ensureWindowsNode(opts.cacheDir, opts.nodeVersion);
    const winImpitDir = ensureWindowsImpitPkg(opts.cacheDir);
    const winCamoufox = opts.skipCamoufox ? null : await ensureWindowsCamoufox(opts.cacheDir);

    const buildEnv = buildCargoEnv();
    const outputs = [];

    // Stage base suite once (Admin layout)
    await stageWindowsSuite({ opts, version, winNodeExe, winImpitDir, winCamoufox });

    if (opts.edition === 'admin' || opts.edition === 'both') {
        console.log('\n========== [WIN Admin] Building Camoufox Studio (NSIS x64) ==========');
        const builtExe = runTauriNsisBuild({
            configPath: 'src-tauri/tauri.windows.conf.json',
            env: buildEnv,
            expectedPrefix: 'Camoufox Studio_'
        });
        const builtMainExe = path.join(buildEnv.CARGO_TARGET_DIR, TARGET_TRIPLE, 'release', 'camoufox-studio.exe');
        if (fs.existsSync(builtMainExe)) assertPe64Executable(builtMainExe, 'camoufox-studio.exe');
        const finalName = `Camoufox-Studio${tagSuffix}_${version}_x64-setup.exe`;
        const finalPath = path.join(outDir, finalName);
        fs.copyFileSync(builtExe, finalPath);
        assertPeExecutable(finalPath, finalName);
        const sizeBytes = fs.statSync(finalPath).size;
        const sha256 = sha256File(finalPath);
        outputs.push({ edition: 'admin', filename: finalName, path: finalPath, sizeBytes, sha256 });
        console.log(`[build-windows] ADMIN OK -> ${finalPath} (${(sizeBytes / 1048576).toFixed(1)} MB, sha256=${sha256})`);
    }

    if (opts.edition === 'client' || opts.edition === 'both') {
        console.log('\n========== [WIN Client] Building Camoufox Cloud (NSIS x64) ==========');
        switchStagedSuiteToClientEdition(version);
        writeCloudDefaultsJson(stageRoot, {
            serverUrl: opts.serverUrl,
            knockToken: opts.knockToken,
            tlsPin: opts.tlsPin
        });
        const builtExe = runTauriNsisBuild({
            configPath: 'src-tauri/tauri.windows.client.conf.json',
            env: buildEnv,
            expectedPrefix: 'Camoufox Cloud_'
        });
        const builtMainExe = path.join(buildEnv.CARGO_TARGET_DIR, TARGET_TRIPLE, 'release', 'camoufox-cloud.exe');
        if (fs.existsSync(builtMainExe)) assertPe64Executable(builtMainExe, 'camoufox-cloud.exe');
        const finalName = `Camoufox-Cloud${tagSuffix}_${version}_x64-setup.exe`;
        const finalPath = path.join(outDir, finalName);
        fs.copyFileSync(builtExe, finalPath);
        assertPeExecutable(finalPath, finalName);
        const sizeBytes = fs.statSync(finalPath).size;
        const sha256 = sha256File(finalPath);
        outputs.push({ edition: 'client', filename: finalName, path: finalPath, sizeBytes, sha256 });
        console.log(`[build-windows] CLIENT OK -> ${finalPath} (${(sizeBytes / 1048576).toFixed(1)} MB, sha256=${sha256})`);
    }

    console.log('\n[build-windows] Summary:');
    console.log(JSON.stringify({ ok: true, version, target: opts.resolvedPreset, outputs }, null, 2));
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
        console.error('[build-windows] ERROR:', err?.stack || err?.message || err);
        process.exit(1);
    });
}
