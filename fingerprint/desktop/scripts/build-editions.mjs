#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Build BOTH signed macOS arm64 editions in one command:
//   1. Admin Edition:       Camoufox Studio_<ver>_aarch64.dmg       (full studio + local Camoufox + cloud knock/console)
//   2. Sub-Account Edition: Camoufox Cloud_<ver>_aarch64.dmg        (lightweight ~35MB, cloud-only login + 5s knock, ZERO local profiles/browser)
//
// Usage:
//   node desktop/scripts/build-editions.mjs [--edition admin|client|both] [--knock-token <token>] [--server-url <url>] [--tls-pin <sha256>] [--keep-version] [--no-copy-desktop] [--local-ui]

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMacosDmg, discoverDefaultAppPath, resolveCargoTargetDir, signMacosApp } from './sign-macos-app.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const desktopDir = path.resolve(__dirname, '..');
const tauriDir = path.join(desktopDir, 'src-tauri');
const _parentOfDesktop = path.resolve(desktopDir, '..');
const _grandParentOfDesktop = path.resolve(desktopDir, '..', '..');
const repoRoot = (!fs.existsSync(path.join(_parentOfDesktop, 'package.json')) && fs.existsSync(path.join(_grandParentOfDesktop, 'package.json')))
    ? _grandParentOfDesktop
    : _parentOfDesktop;

function parseArgs(argv) {
    const opts = {
        edition: 'both', // 'admin' | 'client' | 'both'
        knockToken: process.env.CAMOUFOX_CLOUD_KNOCK_TOKEN || '',
        serverUrl: process.env.CAMOUFOX_CLOUD_SERVER_URL || 'https://156.240.236.16:8443',
        tlsPin: process.env.CAMOUFOX_CLOUD_TLS_PIN || 'F9:52:BB:91:08:EC:B8:B4:09:AF:7E:F6:11:F7:47:8B:7A:E7:BE:AD:98:7B:3E:9A:DC:B4:DB:81:AC:88:8E:57',
        keepVersion: process.env.CAMOUFOX_SKIP_VERSION_BUMP === '1',
        copyDesktop: true,
        localUi: process.env.CAMOUFOX_ALLOW_LOCAL_UI === '1'
    };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a === '--edition' && argv[i + 1]) opts.edition = argv[++i];
        else if (a === '--knock-token' && argv[i + 1]) opts.knockToken = argv[++i];
        else if (a === '--server-url' && argv[i + 1]) opts.serverUrl = argv[++i];
        else if (a === '--tls-pin' && argv[i + 1]) opts.tlsPin = argv[++i];
        else if (a === '--keep-version') opts.keepVersion = true;
        else if (a === '--no-copy-desktop') opts.copyDesktop = false;
        else if (a === '--local-ui') opts.localUi = true;
    }
    return opts;
}

function readDesktopVersion() {
    const pkg = JSON.parse(fs.readFileSync(path.join(desktopDir, 'package.json'), 'utf8'));
    return String(pkg.version || '1.1.4').trim();
}

function run(cmd, args, opts = {}) {
    execFileSync(cmd, args, { stdio: 'inherit', ...opts });
}

function ensureUiDistBuilt({ localUi }) {
    if (localUi) {
        console.log('\n========== [0/2] Building Frontend UI locally (--local-ui) ==========');
        run('npm', ['run', 'build:local'], { cwd: desktopDir });
        return;
    }
    const remoteOps = path.join(repoRoot, 'ops', 'scripts', 'remote-ops.mjs');
    console.log('\n========== [0/2] Incremental Remote UI Build on TP5 -> Pull desktop/dist ==========');
    run(process.execPath, [remoteOps, 'build:ui'], { cwd: repoRoot });
}

function buildAdminEdition({ keepVersion }) {
    console.log('\n========== [1/2] Building Admin Edition (Camoufox Studio — macOS DMG local) ==========');
    run('npm', ['run', keepVersion ? 'app:build:keep-version' : 'app:build'], {
        cwd: desktopDir,
        env: { ...process.env, CAMOUFOX_SKIP_UI_BUILD: '1' }
    });
    const appPath = discoverDefaultAppPath();
    const version = readDesktopVersion();
    const archLabel = process.arch === 'arm64' ? 'aarch64' : process.arch;
    const dmgPath = path.join(path.dirname(path.dirname(appPath)), 'dmg', `Camoufox Studio_${version}_${archLabel}.dmg`);
    return { appPath, dmgPath, version };
}

function buildClientEditionFromAdminApp(adminAppPath, { serverUrl, knockToken, tlsPin, version }) {
    console.log('\n========== [2/2] Building Sub-Account Edition (Camoufox Cloud — Cloud-Only) ==========');
    const bundleMacosDir = path.dirname(adminAppPath);
    const bundleDir = path.dirname(bundleMacosDir);
    const clientAppName = 'Camoufox Cloud.app';
    const clientAppPath = path.join(bundleMacosDir, clientAppName);
    const stagingAppTmp = path.join(bundleMacosDir, `.${clientAppName}.staging`);

    fs.rmSync(stagingAppTmp, { recursive: true, force: true });
    fs.mkdirSync(path.join(stagingAppTmp, 'Contents', 'MacOS'), { recursive: true });
    fs.mkdirSync(path.join(stagingAppTmp, 'Contents', 'Resources', 'resources', 'suite', 'desktop'), { recursive: true });
    fs.mkdirSync(path.join(stagingAppTmp, 'Contents', 'Resources', 'resources', 'suite', 'runtime', 'node', 'bin'), { recursive: true });

    // 1. Copy native Tauri binary + Info.plist + icon from the fresh Admin .app build
    const srcMacos = path.join(adminAppPath, 'Contents', 'MacOS');
    for (const f of fs.readdirSync(srcMacos)) {
        const s = path.join(srcMacos, f);
        const d = path.join(stagingAppTmp, 'Contents', 'MacOS', f);
        fs.copyFileSync(s, d);
        fs.chmodSync(d, 0o755);
    }
    const srcIcon = path.join(adminAppPath, 'Contents', 'Resources', 'icon.icns');
    if (fs.existsSync(srcIcon)) {
        fs.copyFileSync(srcIcon, path.join(stagingAppTmp, 'Contents', 'Resources', 'icon.icns'));
    }
    const srcPlist = path.join(adminAppPath, 'Contents', 'Info.plist');
    const dstPlist = path.join(stagingAppTmp, 'Contents', 'Info.plist');
    fs.copyFileSync(srcPlist, dstPlist);

    // Update bundle metadata so Camoufox Cloud.app has distinct name & identifier (can coexist with Admin App!)
    for (const [key, val] of [
        ['CFBundleName', 'Camoufox Cloud'],
        ['CFBundleDisplayName', 'Camoufox Cloud'],
        ['CFBundleIdentifier', 'dev.camoufox.cloud-client']
    ]) {
        try {
            execFileSync('/usr/libexec/PlistBuddy', ['-c', `Set :${key} ${val}`, dstPlist], { stdio: 'pipe' });
        } catch {
            execFileSync('/usr/libexec/PlistBuddy', ['-c', `Add :${key} string ${val}`, dstPlist], { stdio: 'pipe' });
        }
    }

    // 2. Stage ONLY minimal cloud-only runtime (NO Camoufox browser binary, NO fpgen, NO geoip, NO netd, NO local profile server!)
    const suiteDir = path.join(stagingAppTmp, 'Contents', 'Resources', 'resources', 'suite');
    fs.writeFileSync(
        path.join(suiteDir, 'package.json'),
        JSON.stringify({ name: 'camoufox-cloud-client', version, private: true, type: 'module' }, null, 2) + '\n',
        { mode: 0o644 }
    );
    // Tauri spawns `desktop/server.mjs` -> place `cloud-client-server.mjs` as `desktop/server.mjs`!
    fs.copyFileSync(
        path.join(desktopDir, 'cloud-client-server.mjs'),
        path.join(suiteDir, 'desktop', 'server.mjs')
    );
    fs.copyFileSync(
        path.join(desktopDir, 'cloud-bridge.mjs'),
        path.join(suiteDir, 'desktop', 'cloud-bridge.mjs')
    );
    fs.copyFileSync(
        path.join(desktopDir, 'package.json'),
        path.join(suiteDir, 'desktop', 'package.json')
    );
    // Copy built frontend dist
    execFileSync('/usr/bin/ditto', [
        path.join(desktopDir, 'dist'),
        path.join(suiteDir, 'desktop', 'dist')
    ], { stdio: 'pipe' });

    // Write pre-configured cloud defaults (serverUrl + TLS pin + optional knockToken)
    const defaultsPayload = {
        serverUrl,
        tlsFingerprintSha256: tlsPin,
        ...(knockToken ? { knockToken } : {})
    };
    fs.writeFileSync(
        path.join(suiteDir, 'desktop', 'cloud-defaults.json'),
        JSON.stringify(defaultsPayload, null, 2) + '\n',
        { mode: 0o644 }
    );

    // Bundle self-contained Node.js binary so sub-account Macs need ZERO dependencies
    const bundledNodeSrc = path.join(adminAppPath, 'Contents', 'Resources', 'resources', 'suite', 'runtime', 'node', 'bin', 'node');
    const nodeSrc = fs.existsSync(bundledNodeSrc) ? bundledNodeSrc : fs.realpathSync(process.execPath);
    const nodeDst = path.join(suiteDir, 'runtime', 'node', 'bin', 'node');
    fs.copyFileSync(nodeSrc, nodeDst);
    fs.chmodSync(nodeDst, 0o755);

    // Swap staged app into final bundle path
    fs.rmSync(clientAppPath, { recursive: true, force: true });
    fs.renameSync(stagingAppTmp, clientAppPath);

    // 3. Sign inside-out + strict verify + package signed DMG
    signMacosApp(clientAppPath);
    const archLabel = process.arch === 'arm64' ? 'aarch64' : process.arch;
    const dmgOut = path.join(bundleDir, 'dmg', `Camoufox Cloud_${version}_${archLabel}.dmg`);
    createMacosDmg(clientAppPath, { dmgPath: dmgOut });
    return { appPath: clientAppPath, dmgPath: dmgOut, version };
}

function main() {
    const opts = parseArgs(process.argv.slice(2));
    const results = {};

    let adminAppPath = null;
    let version = readDesktopVersion();

    // Always build UI dist incrementally on TP5 once before local macOS .app / .dmg packaging
    ensureUiDistBuilt({ localUi: opts.localUi });

    if (opts.edition === 'admin' || opts.edition === 'both') {
        results.admin = buildAdminEdition({ keepVersion: opts.keepVersion });
        adminAppPath = results.admin.appPath;
        version = results.admin.version;
    } else {
        // client-only build: reuse pre-built UI dist + existing admin .app Tauri shell
        adminAppPath = discoverDefaultAppPath();
        if (!fs.existsSync(adminAppPath)) {
            throw new Error(`Admin .app shell not found at ${adminAppPath}; run with --edition both once first.`);
        }
    }

    if (opts.edition === 'client' || opts.edition === 'both') {
        results.client = buildClientEditionFromAdminApp(adminAppPath, {
            serverUrl: opts.serverUrl,
            knockToken: opts.knockToken,
            tlsPin: opts.tlsPin,
            version
        });
    }

    if (opts.copyDesktop) {
        const desktopOutDir = path.join(os.homedir(), 'Desktop');
        for (const [label, info] of Object.entries(results)) {
            if (!info?.dmgPath || !fs.existsSync(info.dmgPath)) continue;
            const dst = path.join(desktopOutDir, path.basename(info.dmgPath));
            fs.copyFileSync(info.dmgPath, dst);
            execFileSync('/usr/bin/hdiutil', ['verify', dst], { stdio: 'pipe' });
            const sizeMb = (fs.statSync(dst).size / (1024 * 1024)).toFixed(1);
            console.log(`[build-editions] ${label.toUpperCase()} DMG verified -> ${dst} (${sizeMb} MB)`);
        }
    }
}

main();
