#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Build BOTH signed macOS arm64 editions in one command:
//   1. Admin Edition:       Camoufox Studio_<ver>_aarch64.dmg       (full studio + local Camoufox + cloud knock/console)
//   2. Sub-Account Edition: Camoufox Cloud_<ver>_aarch64.dmg        (sub-account client + local Camoufox + auto Zstd cloud sync; pass --cloud-only for legacy lightweight bundle)
//
// Usage:
//   node desktop/scripts/build-editions.mjs [--tag tp5|vpn1] [--edition admin|client|both] [--cloud-only] [--knock-token <token>] [--server-url <url>] [--tls-pin <sha256>] [--keep-version] [--no-copy-desktop] [--dry-run]

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
    createMacosDmg,
    discoverAppPath,
    discoverDefaultAppPath,
    readBundlePlistValue,
    signMacosApp
} from './sign-macos-app.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const desktopDir = path.resolve(__dirname, '..');
const tauriDir = path.join(desktopDir, 'src-tauri');
if (process.env.CAMOUFOX_CARGO_TARGET_DIR) {
    process.env.CARGO_TARGET_DIR = process.env.CAMOUFOX_CARGO_TARGET_DIR;
} else if (!process.env.CARGO_TARGET_DIR || process.env.CARGO_TARGET_DIR.includes('super-ai-tools')) {
    process.env.CARGO_TARGET_DIR = path.join(tauriDir, 'target');
}
const ADMIN_BUNDLE_SPEC = Object.freeze({
    productName: 'Camoufox Studio',
    identifier: 'dev.camoufox.studio',
    executable: 'camoufox-studio'
});
const CLIENT_BUNDLE_SPEC = Object.freeze({
    productName: 'Camoufox Cloud',
    identifier: 'dev.camoufox.cloud-client',
    executable: 'camoufox-cloud',
    tauriConfigRel: 'src-tauri/tauri.client.conf.json'
});
const _parentOfDesktop = path.resolve(desktopDir, '..');
const _grandParentOfDesktop = path.resolve(desktopDir, '..', '..');
const repoRoot = (!fs.existsSync(path.join(_parentOfDesktop, 'package.json')) && fs.existsSync(path.join(_grandParentOfDesktop, 'package.json')))
    ? _grandParentOfDesktop
    : _parentOfDesktop;

export const CLOUD_TARGET_PRESETS = Object.freeze({
    tp5: {
        tag: 'tp5',
        host: '156.240.236.16',
        serverUrl: 'https://156.240.236.16:8443',
        tlsPin: 'F9:52:BB:91:08:EC:B8:B4:09:AF:7E:F6:11:F7:47:8B:7A:E7:BE:AD:98:7B:3E:9A:DC:B4:DB:81:AC:88:8E:57',
        sshArgs: ['tp5']
    },
    vpn1: {
        tag: 'vpn1',
        host: '156.238.245.223',
        serverUrl: 'https://156.238.245.223:9443',
        tlsPin: '9A:00:7B:26:06:33:F6:DD:53:15:C7:E7:A8:3D:52:04:BA:C6:62:E9:95:59:F6:0F:16:BA:92:2C:52:C2:57:FD',
        sshArgs: ['-F', path.join(os.homedir(), '.ssh', 'vps-three-exits.conf'), 'vpn1']
    }
});

function fetchKnockTokenFromPreset(preset) {
    const remoteScript = `/usr/local/bin/node -e 'const fs=require("node:fs");const c=JSON.parse(fs.readFileSync("/etc/camoufox-cloud/knock-config.json","utf8"));console.log(Buffer.from(JSON.stringify({host:${JSON.stringify(preset.host)},ports:c.ports,secret:c.secret,url:${JSON.stringify(preset.serverUrl)}}),"utf8").toString("base64url"));'`;
    const bindIface = (process.env.CAMOUFOX_SSH_BIND_INTERFACE || '').trim();
    const extraSshArgs = bindIface ? ['-o', `BindInterface=${bindIface}`] : [];
    const out = execFileSync('ssh', ['-o', 'ConnectTimeout=8', ...extraSshArgs, ...preset.sshArgs, remoteScript], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe']
    });
    return String(out || '').trim();
}

function parseArgs(argv) {
    const opts = {
        edition: 'admin', // unified dual-role Camoufox Studio (auto-routes Admin vs Sub-Account on login)
        target: (process.env.CAMOUFOX_CLOUD_TARGET || '').trim().toLowerCase(),
        knockToken: process.env.CAMOUFOX_CLOUD_KNOCK_TOKEN || '',
        serverUrl: process.env.CAMOUFOX_CLOUD_SERVER_URL || '',
        tlsPin: process.env.CAMOUFOX_CLOUD_TLS_PIN || '',
        profileTag: process.env.CAMOUFOX_CLOUD_PROFILE_TAG || '',
        keepVersion: process.env.CAMOUFOX_SKIP_VERSION_BUMP === '1',
        copyDesktop: true,
        localUi: process.env.CAMOUFOX_ALLOW_LOCAL_UI === '1',
        cloudOnly: process.env.CAMOUFOX_CLIENT_CLOUD_ONLY === '1',
        autoKnockToken: process.env.CAMOUFOX_AUTO_KNOCK_TOKEN !== '0',
        dryRun: false
    };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a === '--edition' && argv[i + 1]) {
            const rawEdition = argv[++i].trim().toLowerCase();
            opts.edition = rawEdition === 'unified' ? 'admin' : rawEdition;
        }
        else if ((a === '--target' || a === '--env') && argv[i + 1]) opts.target = argv[++i].trim().toLowerCase();
        else if (a === '--knock-token' && argv[i + 1]) opts.knockToken = argv[++i];
        else if (a === '--server-url' && argv[i + 1]) opts.serverUrl = argv[++i];
        else if (a === '--tls-pin' && argv[i + 1]) opts.tlsPin = argv[++i];
        else if (a === '--tag' && argv[i + 1]) opts.profileTag = argv[++i].trim();
        else if (a === '--keep-version') opts.keepVersion = true;
        else if (a === '--no-copy-desktop') opts.copyDesktop = false;
        else if (a === '--no-auto-knock') opts.autoKnockToken = false;
        else if (a === '--local-ui') opts.localUi = true;
        else if (a === '--cloud-only') opts.cloudOnly = true;
        else if (a === '--dry-run') opts.dryRun = true;
    }

    // Allow `--tag tp5` or `--tag vpn1` to automatically activate the matching server preset!
    const presetKey = opts.target || (opts.profileTag ? opts.profileTag.toLowerCase() : '');
    const preset = CLOUD_TARGET_PRESETS[presetKey] || null;
    if (opts.target && !preset) {
        throw new Error(`Unknown --target "${opts.target}". Supported targets: ${Object.keys(CLOUD_TARGET_PRESETS).join(', ')}`);
    }
    const fallback = preset || CLOUD_TARGET_PRESETS.tp5;
    if (!opts.serverUrl) opts.serverUrl = fallback.serverUrl;
    if (!opts.tlsPin) opts.tlsPin = fallback.tlsPin;
    if (!opts.profileTag && preset) opts.profileTag = preset.tag;
    opts.resolvedPreset = preset ? preset.tag : (opts.serverUrl === CLOUD_TARGET_PRESETS.vpn1.serverUrl ? 'vpn1' : 'tp5');

    const autoKnockPreset = preset || (opts.serverUrl === CLOUD_TARGET_PRESETS.tp5.serverUrl ? CLOUD_TARGET_PRESETS.tp5 : null);
    if (!opts.knockToken && autoKnockPreset && opts.autoKnockToken && !opts.dryRun) {
        try {
            opts.knockToken = fetchKnockTokenFromPreset(autoKnockPreset);
            opts.knockTokenSource = `ssh:${autoKnockPreset.tag}`;
        } catch (err) {
            console.warn(`[build-editions] Warning: could not auto-fetch knock token from ${autoKnockPreset.tag} via SSH (${err?.message || err}); pass --knock-token explicitly if needed.`);
        }
    } else if (opts.knockToken) {
        opts.knockTokenSource = 'arg/env';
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

function writeCloudDefaultsJson(suiteDir, { serverUrl, knockToken, tlsPin }) {
    const defaultsPayload = {
        serverUrl,
        tlsFingerprintSha256: tlsPin,
        ...(knockToken ? { knockToken } : {})
    };
    const dst = path.join(suiteDir, 'desktop', 'cloud-defaults.json');
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.writeFileSync(dst, JSON.stringify(defaultsPayload, null, 2) + '\n', { mode: 0o644 });
}

function ensureUiDistBuilt({ localUi }) {
    if (process.env.CAMOUFOX_SKIP_UI_BUILD === '1') {
        const indexHtml = path.join(desktopDir, 'dist', 'index.html');
        if (!fs.existsSync(indexHtml)) {
            throw new Error(`CAMOUFOX_SKIP_UI_BUILD=1 was set, but ${indexHtml} is missing. Run "npm run ui:build" first.`);
        }
        console.log(`\n========== [0/2] Reusing pre-built UI dist (${indexHtml}) ==========`);
        return;
    }
    if (localUi) {
        console.log('\n========== [0/2] Building Frontend UI locally (--local-ui) ==========');
        run('npm', ['run', 'build:local'], { cwd: desktopDir });
        return;
    }
    const remoteOps = path.join(repoRoot, 'ops', 'scripts', 'remote-ops.mjs');
    console.log('\n========== [0/2] Incremental Remote UI Build on TP5 -> Pull desktop/dist ==========');
    run(process.execPath, [remoteOps, 'build:ui'], { cwd: repoRoot });
}

function assertBundleIdentity(appPath, expected) {
    const bundleId = readBundlePlistValue(appPath, 'CFBundleIdentifier');
    const bundleExe = readBundlePlistValue(appPath, 'CFBundleExecutable');
    const bundleName = readBundlePlistValue(appPath, 'CFBundleName');
    const bundleDisplayName = readBundlePlistValue(appPath, 'CFBundleDisplayName');
    if (bundleId !== expected.identifier) {
        throw new Error(`[build-editions] ${appPath} CFBundleIdentifier="${bundleId}" != expected "${expected.identifier}"`);
    }
    if (bundleExe !== expected.executable) {
        throw new Error(`[build-editions] ${appPath} CFBundleExecutable="${bundleExe}" != expected "${expected.executable}"`);
    }
    if (bundleName !== expected.productName) {
        throw new Error(`[build-editions] ${appPath} CFBundleName="${bundleName}" != expected "${expected.productName}"`);
    }
    if (bundleDisplayName && bundleDisplayName !== expected.productName) {
        throw new Error(`[build-editions] ${appPath} CFBundleDisplayName="${bundleDisplayName}" != expected "${expected.productName}"`);
    }
    const binPath = path.join(appPath, 'Contents', 'MacOS', expected.executable);
    if (!fs.existsSync(binPath)) {
        throw new Error(`[build-editions] Missing main executable: ${binPath}`);
    }
    // Verify the Tauri binary was actually compiled with the expected identifier (not copied from another edition)
    if (process.platform === 'darwin' && fs.existsSync('/usr/bin/strings')) {
        const res = spawnSync('/usr/bin/strings', [binPath], {
            encoding: 'utf8',
            maxBuffer: 64 * 1024 * 1024
        });
        const stdout = String(res.stdout || '');
        if (!stdout.includes(expected.identifier)) {
            throw new Error(
                `[build-editions] Compiled binary ${binPath} does not contain expected Tauri identifier "${expected.identifier}".`
            );
        }
    }
}

function buildAdminEdition({ keepVersion, serverUrl, knockToken, tlsPin, profileTag }) {
    console.log('\n========== [1/2] Building Admin Edition (Camoufox Studio — macOS DMG local) ==========');
    const adminEnv = { ...process.env, CAMOUFOX_SKIP_UI_BUILD: '1' };
    delete adminEnv.TAURI_CONFIG;
    run('npm', ['run', keepVersion ? 'app:build:keep-version' : 'app:build'], {
        cwd: desktopDir,
        env: adminEnv
    });
    const appPath = discoverDefaultAppPath();
    const version = readDesktopVersion();
    const archLabel = process.arch === 'arm64' ? 'aarch64' : process.arch;
    const tagSuffix = profileTag ? `_${profileTag}` : '';
    const dmgPath = path.join(path.dirname(path.dirname(appPath)), 'dmg', `${ADMIN_BUNDLE_SPEC.productName}${tagSuffix}_${version}_${archLabel}.dmg`);

    // Inject pre-configured cloud defaults into Admin .app too, then re-sign & recreate DMG
    const adminSuiteDir = path.join(appPath, 'Contents', 'Resources', 'resources', 'suite');
    writeCloudDefaultsJson(adminSuiteDir, { serverUrl, knockToken, tlsPin });
    assertBundleIdentity(appPath, ADMIN_BUNDLE_SPEC);
    signMacosApp(appPath);
    createMacosDmg(appPath, { dmgPath, volName: ADMIN_BUNDLE_SPEC.productName });
    return { appPath, dmgPath, version };
}

function resolveClientBundledNodeSource(adminAppPath) {
    const candidates = [];
    if (adminAppPath) {
        candidates.push(path.join(adminAppPath, 'Contents', 'Resources', 'resources', 'suite', 'runtime', 'node', 'bin', 'node'));
    }
    candidates.push(path.join(tauriDir, 'resources', 'suite', 'runtime', 'node', 'bin', 'node'));
    for (const cand of candidates) {
        if (fs.existsSync(cand)) return cand;
    }
    return fs.realpathSync(process.execPath);
}

function buildClientEdition({ adminAppPath = null, keepVersion = true, cloudOnly = false, adminJustBuilt = false, serverUrl, knockToken, tlsPin, version, profileTag }) {
    console.log(`\n========== [2/2] Building Sub-Account Edition (Camoufox Cloud — ${cloudOnly ? 'Legacy Cloud-Only' : 'Local Engine + Auto Compressed Cloud Sync'}) ==========`);
    const clientConfigAbs = path.join(desktopDir, CLIENT_BUNDLE_SPEC.tauriConfigRel);
    if (!fs.existsSync(clientConfigAbs)) {
        throw new Error(`[build-editions] Missing Client Tauri config override: ${clientConfigAbs}`);
    }
    if (!keepVersion) {
        run(process.execPath, [path.join(__dirname, 'bump-version.mjs')], { cwd: desktopDir });
        version = readDesktopVersion();
    }

    // 1. Compile a genuinely distinct Tauri binary & .app bundle for Client Edition so:
    //    - compiled-in Tauri identifier is `dev.camoufox.cloud-client` (distinct single-instance socket & window-state/data dir)
    //    - mainBinaryName / CFBundleExecutable is `camoufox-cloud`
    //    - productName / CFBundleName / CFBundleDisplayName is `Camoufox Cloud`
    //    - bundle.resources is `[]` (staged explicitly below)
    const clientEnv = { ...process.env, CAMOUFOX_SKIP_UI_BUILD: '1' };
    delete clientEnv.TAURI_CONFIG;
    run('npm', ['run', 'tauri', '--', 'build', '--config', CLIENT_BUNDLE_SPEC.tauriConfigRel, '--bundles', 'app'], {
        cwd: desktopDir,
        env: clientEnv
    });

    const clientAppPath = discoverAppPath({ productName: CLIENT_BUNDLE_SPEC.productName });
    if (!fs.existsSync(clientAppPath)) {
        throw new Error(`[build-editions] Expected Client .app bundle not found at ${clientAppPath}`);
    }
    const bundleMacosDir = path.dirname(clientAppPath);
    const bundleDir = path.dirname(bundleMacosDir);

    // Ensure CFBundleDisplayName matches productName even if a Tauri CLI version omits it
    const dstPlist = path.join(clientAppPath, 'Contents', 'Info.plist');
    try {
        execFileSync('/usr/libexec/PlistBuddy', ['-c', `Set :CFBundleDisplayName ${CLIENT_BUNDLE_SPEC.productName}`, dstPlist], { stdio: 'pipe' });
    } catch {
        execFileSync('/usr/libexec/PlistBuddy', ['-c', `Add :CFBundleDisplayName string ${CLIENT_BUNDLE_SPEC.productName}`, dstPlist], { stdio: 'pipe' });
    }
    assertBundleIdentity(clientAppPath, CLIENT_BUNDLE_SPEC);

    const suiteDir = path.join(clientAppPath, 'Contents', 'Resources', 'resources', 'suite');
    fs.rmSync(suiteDir, { recursive: true, force: true });

    if (cloudOnly) {
        // Legacy lightweight cloud-only runtime (NO Camoufox browser binary, NO fpgen, NO geoip, NO netd)
        fs.mkdirSync(path.join(suiteDir, 'desktop'), { recursive: true });
        fs.mkdirSync(path.join(suiteDir, 'runtime', 'node', 'bin'), { recursive: true });

        fs.writeFileSync(
            path.join(suiteDir, 'package.json'),
            JSON.stringify({ name: 'camoufox-cloud-client', version, private: true, type: 'module' }, null, 2) + '\n',
            { mode: 0o644 }
        );
        fs.copyFileSync(
            path.join(desktopDir, 'cloud-client-server.mjs'),
            path.join(suiteDir, 'desktop', 'server.mjs')
        );
        fs.copyFileSync(
            path.join(desktopDir, 'cloud-bridge.mjs'),
            path.join(suiteDir, 'desktop', 'cloud-bridge.mjs')
        );
        fs.copyFileSync(
            path.join(desktopDir, 'app-updater.mjs'),
            path.join(suiteDir, 'desktop', 'app-updater.mjs')
        );
        fs.copyFileSync(
            path.join(desktopDir, 'telemetry.mjs'),
            path.join(suiteDir, 'desktop', 'telemetry.mjs')
        );
        fs.copyFileSync(
            path.join(desktopDir, 'log-collector.mjs'),
            path.join(suiteDir, 'desktop', 'log-collector.mjs')
        );
        if (fs.existsSync(path.join(desktopDir, 'boot-crash-reporter.mjs'))) {
            fs.copyFileSync(
                path.join(desktopDir, 'boot-crash-reporter.mjs'),
                path.join(suiteDir, 'desktop', 'boot-crash-reporter.mjs')
            );
        }
        fs.mkdirSync(path.join(suiteDir, 'shared'), { recursive: true });
        fs.copyFileSync(
            path.join(repoRoot, 'shared', 'zstd-duplex-dict.mjs'),
            path.join(suiteDir, 'shared', 'zstd-duplex-dict.mjs')
        );
        if (fs.existsSync(path.join(repoRoot, 'shared', 'proxy-qr.mjs'))) {
            fs.copyFileSync(
                path.join(repoRoot, 'shared', 'proxy-qr.mjs'),
                path.join(suiteDir, 'shared', 'proxy-qr.mjs')
            );
        }
        if (fs.existsSync(path.join(repoRoot, 'shared', 'zstd-stream-sync.mjs'))) {
            fs.copyFileSync(
                path.join(repoRoot, 'shared', 'zstd-stream-sync.mjs'),
                path.join(suiteDir, 'shared', 'zstd-stream-sync.mjs')
            );
        }
        fs.copyFileSync(
            path.join(desktopDir, 'package.json'),
            path.join(suiteDir, 'desktop', 'package.json')
        );
        execFileSync('/usr/bin/ditto', [
            path.join(desktopDir, 'dist'),
            path.join(suiteDir, 'desktop', 'dist')
        ], { stdio: 'pipe' });

        const nodeSrc = resolveClientBundledNodeSource(adminAppPath);
        const nodeDst = path.join(suiteDir, 'runtime', 'node', 'bin', 'node');
        fs.copyFileSync(nodeSrc, nodeDst);
        fs.chmodSync(nodeDst, 0o755);
    } else {
        // 2. Full local-capable Client Edition: bundles Camoufox.app, fpgen, geoip, netd, playwright-core,
        //    local-cloud-sync.mjs (auto Zstd-LDM compressed cloud sync), and adaptive client-entry.mjs!
        const stageRoot = path.join(tauriDir, 'resources', 'suite');
        if (!adminJustBuilt) {
            console.log('[build-editions] Staging standalone local Camoufox runtime for Client Edition...');
            run(process.execPath, [path.join(__dirname, 'stage-resources.mjs')], { cwd: desktopDir });
        }
        if (!fs.existsSync(path.join(stageRoot, 'desktop', 'server.mjs'))) {
            throw new Error(`[build-editions] Staged runtime missing at ${stageRoot}`);
        }
        fs.mkdirSync(path.dirname(suiteDir), { recursive: true });
        execFileSync('/bin/cp', ['-R', stageRoot, suiteDir], { stdio: 'inherit' });

        // Install adaptive client entrypoint at desktop/server.mjs -> loads desktop/local-server.mjs
        fs.copyFileSync(
            path.join(desktopDir, 'server.mjs'),
            path.join(suiteDir, 'desktop', 'local-server.mjs')
        );
        fs.copyFileSync(
            path.join(desktopDir, 'cloud-client-server.mjs'),
            path.join(suiteDir, 'desktop', 'cloud-client-server.mjs')
        );
        fs.copyFileSync(
            path.join(desktopDir, 'client-entry.mjs'),
            path.join(suiteDir, 'desktop', 'server.mjs')
        );
        fs.copyFileSync(
            path.join(desktopDir, 'local-cloud-sync.mjs'),
            path.join(suiteDir, 'desktop', 'local-cloud-sync.mjs')
        );
        fs.copyFileSync(
            path.join(desktopDir, 'package.json'),
            path.join(suiteDir, 'desktop', 'package.json')
        );
        fs.writeFileSync(
            path.join(suiteDir, 'package.json'),
            JSON.stringify({ name: 'camoufox-cloud-client', version, private: true, type: 'module' }, null, 2) + '\n',
            { mode: 0o644 }
        );
    }

    // Write pre-configured cloud defaults (serverUrl + TLS pin + optional knockToken)
    writeCloudDefaultsJson(suiteDir, { serverUrl, knockToken, tlsPin });

    // 3. Sign inside-out + strict verify + package signed DMG with distinct volume name
    signMacosApp(clientAppPath);
    const archLabel = process.arch === 'arm64' ? 'aarch64' : process.arch;
    const tagSuffix = profileTag ? `_${profileTag}` : '';
    const dmgOut = path.join(bundleDir, 'dmg', `${CLIENT_BUNDLE_SPEC.productName}${tagSuffix}_${version}_${archLabel}.dmg`);
    createMacosDmg(clientAppPath, { dmgPath: dmgOut, volName: CLIENT_BUNDLE_SPEC.productName });
    return { appPath: clientAppPath, dmgPath: dmgOut, version };
}

function main() {
    const opts = parseArgs(process.argv.slice(2));
    const results = {};

    let adminAppPath = null;
    let version = readDesktopVersion();
    const archLabel = process.arch === 'arm64' ? 'aarch64' : process.arch;
    const tagSuffix = opts.profileTag ? `_${opts.profileTag}` : '';

    console.log(`[build-editions] Target=${opts.resolvedPreset} tag=${opts.profileTag || '(none)'} edition=${opts.edition} server=${opts.serverUrl} tlsPin=${opts.tlsPin.slice(0, 17)}... knockToken=${opts.knockToken ? `OK(${opts.knockTokenSource || 'set'})` : 'NONE'}`);

    if (opts.dryRun) {
        console.log(JSON.stringify({
            dryRun: true,
            target: opts.resolvedPreset,
            tag: opts.profileTag || null,
            edition: opts.edition,
            version,
            serverUrl: opts.serverUrl,
            tlsPin: opts.tlsPin,
            hasKnockToken: Boolean(opts.knockToken),
            knockTokenSource: opts.knockTokenSource || null,
            outputs: {
                ...(opts.edition === 'admin' || opts.edition === 'both' ? { admin: `Camoufox Studio${tagSuffix}_${version}_${archLabel}.dmg` } : {}),
                ...(opts.edition === 'client' || opts.edition === 'both' ? { client: `Camoufox Cloud${tagSuffix}_${version}_${archLabel}.dmg` } : {})
            }
        }, null, 2));
        return;
    }

    // Always build UI dist incrementally on TP5 once before local macOS .app / .dmg packaging
    ensureUiDistBuilt({ localUi: opts.localUi });

    if (opts.edition === 'admin' || opts.edition === 'both') {
        results.admin = buildAdminEdition({
            keepVersion: opts.keepVersion,
            serverUrl: opts.serverUrl,
            knockToken: opts.knockToken,
            tlsPin: opts.tlsPin,
            profileTag: opts.profileTag
        });
        adminAppPath = results.admin.appPath;
        version = results.admin.version;
    } else {
        const existingAdmin = discoverDefaultAppPath();
        if (existingAdmin && fs.existsSync(existingAdmin)) {
            adminAppPath = existingAdmin;
        }
    }

    if (opts.edition === 'client' || opts.edition === 'both') {
        results.client = buildClientEdition({
            adminAppPath,
            keepVersion: opts.edition === 'both' ? true : opts.keepVersion,
            cloudOnly: opts.cloudOnly,
            adminJustBuilt: Boolean(results.admin),
            serverUrl: opts.serverUrl,
            knockToken: opts.knockToken,
            tlsPin: opts.tlsPin,
            version,
            profileTag: opts.profileTag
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
