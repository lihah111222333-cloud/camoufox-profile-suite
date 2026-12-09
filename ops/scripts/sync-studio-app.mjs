#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { linkXfrpcNetd } from '../../fingerprint/desktop/scripts/link-xfrpc-netd.mjs';
import { packageGoogleQrSmsHelper } from '../../fingerprint/desktop/scripts/package-extensions.mjs';
import { ensureStateDirectory } from '../../fingerprint/src/utils/state-paths.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');
const REPO_ROOT = (!fs.existsSync(path.join(_oneUp, 'package.json')) && fs.existsSync(path.join(_twoUp, 'package.json')))
    ? _twoUp
    : _oneUp;
const APP_SUITE_ROOT = process.env.CAMOUFOX_STUDIO_APP_SUITE
    || '/Applications/Camoufox Studio.app/Contents/Resources/resources/suite';

const SYNC_DIRS = [
    { dir: 'desktop', extRe: /\.mjs$/i },
    { dir: 'shared', extRe: /\.mjs$/i },
    { dir: 'src/camoufox', extRe: /\.js$/i },
    { dir: 'src/utils', extRe: /\.js$/i }
];
const SYNC_EXTRA_FILES = [
    'desktop/browser-hud.py',
    'desktop/scripts/package-extensions.mjs',
    'scripts/query-traffic-attribution.js'
];

function collectSyncRelPaths() {
    const set = new Set();
    for (const { dir, extRe } of SYNC_DIRS) {
        const absDir = path.join(REPO_ROOT, dir);
        if (!fs.existsSync(absDir)) continue;
        for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
            if (!entry.isFile()) continue;
            if (entry.name.startsWith('.') || entry.name.includes('.sync-')) continue;
            if (!extRe.test(entry.name)) continue;
            set.add(`${dir}/${entry.name}`);
        }
    }
    for (const rel of SYNC_EXTRA_FILES) {
        if (fs.existsSync(path.join(REPO_ROOT, rel))) {
            set.add(rel);
        }
    }
    return [...set].sort();
}

function syncFileAtomic(src, dst, mode = null) {
    const srcBuf = fs.readFileSync(src);
    if (fs.existsSync(dst)) {
        try {
            if (fs.readFileSync(dst).equals(srcBuf)) {
                if (mode !== null) fs.chmodSync(dst, mode);
                return false;
            }
        } catch {
            // overwrite
        }
    }
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    const tmp = `${dst}.sync-${process.pid}-${Date.now()}.tmp`;
    fs.writeFileSync(tmp, srcBuf, mode !== null ? { mode } : undefined);
    if (mode !== null) fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, dst);
    return true;
}

function syncTreeRecursive(srcDir, dstDir, relPrefix, { execMode = false } = {}) {
    if (!fs.existsSync(srcDir)) return 0;
    let updated = 0;
    fs.mkdirSync(dstDir, { recursive: true });
    const srcNames = new Set();
    for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
        if (entry.name === '.DS_Store' || entry.name.includes('.sync-') || entry.name.includes('.link-')) continue;
        srcNames.add(entry.name);
        const s = path.join(srcDir, entry.name);
        const d = path.join(dstDir, entry.name);
        const rel = `${relPrefix}/${entry.name}`;
        if (entry.isDirectory()) {
            updated += syncTreeRecursive(s, d, rel, { execMode });
        } else if (entry.isFile()) {
            const isBin = execMode && (
                entry.name === 'netd'
                || entry.name === 'nexus-doh'
                || entry.name.endsWith('.dylib')
                || entry.name.endsWith('.so')
            );
            if (syncFileAtomic(s, d, isBin ? 0o755 : null)) {
                updated += 1;
                console.log(`Synced: ${rel}`);
            }
        }
    }
    // Remove stale assets in desktop/dist and removed extension files (e.g. ua_spoof.js) in desktop/vendor/extensions
    if ((relPrefix.startsWith('desktop/dist') || relPrefix.startsWith('desktop/vendor/extensions')) && fs.existsSync(dstDir)) {
        for (const existing of fs.readdirSync(dstDir)) {
            if (!srcNames.has(existing)) {
                try {
                    fs.rmSync(path.join(dstDir, existing), { recursive: true, force: true });
                } catch {
                    // ignore
                }
            }
        }
    }
    return updated;
}

if (!fs.existsSync(APP_SUITE_ROOT)) {
    console.error(`Target Camoufox Studio suite directory not found: ${APP_SUITE_ROOT}`);
    process.exit(1);
}

// Optional: trigger remote incremental UI build on TP5 and pull desktop/dist/ before syncing
if (process.argv.includes('--build-ui')) {
    const remoteOps = path.join(REPO_ROOT, 'ops', 'scripts', 'remote-ops.mjs');
    execFileSync(process.execPath, [remoteOps, 'build:ui'], { cwd: REPO_ROOT, stdio: 'inherit' });
}

// 0. Automatically link & compile fresh xfrpc-ios native artifacts & package extensions before syncing
linkXfrpcNetd({ repoRoot: REPO_ROOT });
packageGoogleQrSmsHelper({ repoRoot: REPO_ROOT });

const syncFiles = collectSyncRelPaths();

// 1. Validate syntax in source workspace first so broken code never gets synced
for (const rel of syncFiles) {
    const src = path.join(REPO_ROOT, rel);
    if (/\.(?:m?js|cjs)$/i.test(rel)) {
        execFileSync(process.execPath, ['--check', src], { stdio: 'inherit' });
    } else if (/\.py$/i.test(rel)) {
        execFileSync('python3', ['-m', 'py_compile', src], { stdio: 'inherit' });
    }
}

// 2. Sync native xfrpc-ios vendor artifacts, extensions & built frontend dist first (before triggering JS watcher)
let assetCopiedCount = 0;
assetCopiedCount += syncTreeRecursive(
    path.join(REPO_ROOT, 'desktop', 'vendor', 'netd'),
    path.join(APP_SUITE_ROOT, 'desktop', 'vendor', 'netd'),
    'desktop/vendor/netd',
    { execMode: true }
);
assetCopiedCount += syncTreeRecursive(
    path.join(REPO_ROOT, 'desktop', 'vendor', 'extensions'),
    path.join(APP_SUITE_ROOT, 'desktop', 'vendor', 'extensions'),
    'desktop/vendor/extensions'
);
assetCopiedCount += syncTreeRecursive(
    path.join(REPO_ROOT, 'desktop', 'dist'),
    path.join(APP_SUITE_ROOT, 'desktop', 'dist'),
    'desktop/dist'
);

// 3. Sync extension directly into existing browser profile caches ONLY where enabled in desktop-state.json
function syncProfileExtensions() {
    if (process.env.CAMOUFOX_SKIP_PROFILE_EXT_SYNC === '1') return 0;
    const xpiSrc = path.join(REPO_ROOT, 'desktop', 'vendor', 'extensions', 'google-qr-sms-helper.xpi');
    if (!fs.existsSync(xpiSrc)) return 0;

    let manifestVersion = '1.3.0';
    try {
        const manifestRaw = fs.readFileSync(
            path.join(REPO_ROOT, 'desktop', 'vendor', 'extensions', 'google-qr-sms-helper', 'manifest.json'),
            'utf8'
        );
        manifestVersion = JSON.parse(manifestRaw).version || manifestVersion;
    } catch {}

    let enabledProfileSet = null;
    try {
        const statePath = path.join(ensureStateDirectory(), 'desktop-state.json');
        if (fs.existsSync(statePath)) {
            const parsedState = JSON.parse(fs.readFileSync(statePath, 'utf8'));
            enabledProfileSet = new Set();
            for (const [profId, extList] of Object.entries(parsedState?.extensions || {})) {
                if (Array.isArray(extList) && extList.some((x) => x?.id === 'google-qr-sms-helper')) {
                    enabledProfileSet.add(profId);
                }
            }
        }
    } catch {}

    const profilesDir = path.join(
        process.env.HOME || '/Users/mima0000',
        'Library',
        'Caches',
        'CamoufoxStudio',
        'profiles'
    );
    if (!fs.existsSync(profilesDir)) return 0;

    let updated = 0;
    for (const dirName of fs.readdirSync(profilesDir)) {
        const browserDataDir = path.join(profilesDir, dirName, 'browser-data');
        const extDir = path.join(browserDataDir, 'extensions');
        const targetXpi = path.join(extDir, 'google-qr-sms-helper@camoufox.local.xpi');
        const shouldEnable = enabledProfileSet ? enabledProfileSet.has(dirName) : fs.existsSync(targetXpi);

        if (shouldEnable && (fs.existsSync(targetXpi) || fs.existsSync(browserDataDir))) {
            fs.mkdirSync(extDir, { recursive: true });
            if (syncFileAtomic(xpiSrc, targetXpi)) {
                updated += 1;
                console.log(`Synced extension to profile: ${dirName}`);
            }
            for (const stale of [
                path.join(browserDataDir, 'addonStartup.json.lz4'),
                path.join(browserDataDir, 'startupCache', 'addonStartup.json.lz4'),
                path.join(browserDataDir, 'startupCache', 'webext.sc.lz4')
            ]) {
                try { if (fs.existsSync(stale)) fs.rmSync(stale, { force: true }); } catch {}
            }

            const extJsonPath = path.join(browserDataDir, 'extensions.json');
            if (fs.existsSync(extJsonPath)) {
                try {
                    const extData = JSON.parse(fs.readFileSync(extJsonPath, 'utf8'));
                    let modified = false;
                    if (Array.isArray(extData.addons)) {
                        const beforeLen = extData.addons.length;
                        extData.addons = extData.addons.filter(
                            (addon) => !(addon.id === 'google-qr-sms-helper@camoufox.local' && addon.location && addon.location !== 'app-profile')
                        );
                        if (extData.addons.length !== beforeLen) modified = true;
                        for (const addon of extData.addons) {
                            if (addon.id === 'google-qr-sms-helper@camoufox.local') {
                                addon.active = true;
                                addon.visible = true;
                                addon.userDisabled = false;
                                addon.appDisabled = false;
                                addon.embedderDisabled = false;
                                addon.softDisabled = false;
                                addon.version = manifestVersion;
                                modified = true;
                            }
                        }
                    }
                    if (modified) {
                        fs.writeFileSync(extJsonPath, JSON.stringify(extData, null, 2) + '\n');
                    }
                } catch {}
            }
        }
    }
    return updated;
}
const profileExtCount = syncProfileExtensions();

// 4. Copy backend JS/MJS/PY atomically via temp file + rename so watchers trigger clean restart
let copiedCount = 0;
for (const rel of syncFiles) {
    const src = path.join(REPO_ROOT, rel);
    const dst = path.join(APP_SUITE_ROOT, rel);
    const mode = rel.endsWith('.py') ? 0o755 : null;
    if (syncFileAtomic(src, dst, mode)) {
        copiedCount += 1;
        console.log(`Synced: ${rel}`);
    }
}

console.log(
    `Sync complete (${copiedCount}/${syncFiles.length} backend file(s), ${assetCopiedCount} native/dist asset(s), ${profileExtCount} profile(s) updated in ${APP_SUITE_ROOT}).`
);
