#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { linkXfrpcNetd } from '../../fingerprint/desktop/scripts/link-xfrpc-netd.mjs';
import { packageAllExtensions } from '../../fingerprint/desktop/scripts/package-extensions.mjs';
import { ensureStateDirectory } from '../../fingerprint/src/utils/state-paths.js';
import { installKernelCamera } from '../../camera/kernel/install.mjs';
import { shellQuote } from './remote-ops.mjs';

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
    { dir: 'shared/contracts', extRe: /\.mjs$/i },
    { dir: 'src/camoufox', extRe: /\.(m?js)$/i },
    { dir: 'src/transport', extRe: /\.(m?js)$/i },
    { dir: 'src/utils', extRe: /\.(m?js)$/i }
];
const SYNC_EXTRA_FILES = [
    'desktop/package.json',
    'desktop/browser-hud.py',
    'desktop/scripts/package-extensions.mjs',
    'extensions/account-vault/bridge-plugin.mjs',
    'extensions/google-antigravity/bridge-plugin.mjs',
    'scripts/query-traffic-attribution.js',
    'shared/extensions/catalogue.json'
];
export const REQUIRED_DESKTOP_MODULES = [
    'desktop/telemetry.mjs',
    'desktop/log-collector.mjs',
    'desktop/boot-crash-reporter.mjs',
    'desktop/browser-telemetry.mjs',
    'desktop/browser-popup.mjs',
    'desktop/netd-bridge.mjs',
    'desktop/camera-fingerprint.mjs',
    'shared/proxy-qr.mjs',
    'shared/zstd-duplex-dict.mjs',
    'shared/zstd-stream-sync.mjs'
];

export function collectSyncRelPaths() {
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
    for (const rel of [...REQUIRED_DESKTOP_MODULES, ...SYNC_EXTRA_FILES]) {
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

function syncTreeRecursive(srcDir, dstDir, relPrefix, { execMode = false, skipRelPaths = null, prune = true } = {}) {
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
        if (skipRelPaths && skipRelPaths.has(rel)) continue;
        if (entry.isDirectory()) {
            updated += syncTreeRecursive(s, d, rel, { execMode, skipRelPaths, prune });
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
    if (prune && (relPrefix.startsWith('desktop/dist') || relPrefix.startsWith('desktop/vendor/extensions')) && fs.existsSync(dstDir)) {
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

export function mergeCameraSourcesDoc(repoDoc, runtimeDoc, { resetSources = false } = {}) {
    const safeRepo = repoDoc && typeof repoDoc === 'object' && !Array.isArray(repoDoc) ? repoDoc : {};
    const repoProfiles = safeRepo.profiles && typeof safeRepo.profiles === 'object' && !Array.isArray(safeRepo.profiles)
        ? safeRepo.profiles
        : {};
    if (resetSources) {
        return {
            ...safeRepo,
            default: safeRepo.default ?? null,
            profiles: structuredClone(repoProfiles)
        };
    }
    const safeRuntime = runtimeDoc && typeof runtimeDoc === 'object' && !Array.isArray(runtimeDoc) ? runtimeDoc : {};
    const runtimeProfiles = safeRuntime.profiles && typeof safeRuntime.profiles === 'object' && !Array.isArray(safeRuntime.profiles)
        ? safeRuntime.profiles
        : {};
    const mergedProfiles = {
        ...structuredClone(repoProfiles),
        ...structuredClone(runtimeProfiles)
    };
    const mergedDefault = safeRuntime.default !== undefined && safeRuntime.default !== null
        ? structuredClone(safeRuntime.default)
        : (safeRepo.default !== undefined ? structuredClone(safeRepo.default) : null);
    return {
        ...structuredClone(safeRepo),
        ...structuredClone(safeRuntime),
        default: mergedDefault,
        profiles: mergedProfiles
    };
}

function readJsonFileSafe(filePath) {
    try {
        if (!fs.existsSync(filePath)) return null;
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
    } catch {
        return null;
    }
}

export function syncCameraSourcesFile(srcPath, dstPath, { resetSources = false } = {}) {
    const repoDoc = readJsonFileSafe(srcPath) || { default: null, profiles: {} };
    const runtimeDoc = readJsonFileSafe(dstPath);
    const beforeProfilesMap = runtimeDoc?.profiles && typeof runtimeDoc.profiles === 'object' && !Array.isArray(runtimeDoc.profiles)
        ? runtimeDoc.profiles
        : {};
    const beforeProfiles = Object.keys(beforeProfilesMap).sort();

    const merged = mergeCameraSourcesDoc(repoDoc, runtimeDoc, { resetSources });
    const nextBuf = Buffer.from(JSON.stringify(merged, null, 2) + '\n', 'utf8');

    let updated = false;
    const dstExists = fs.existsSync(dstPath);
    let same = false;
    if (dstExists) {
        try {
            same = fs.readFileSync(dstPath).equals(nextBuf);
        } catch {
            same = false;
        }
    }
    if (!same) {
        fs.mkdirSync(path.dirname(dstPath), { recursive: true });
        const tmp = `${dstPath}.sync-${process.pid}-${Date.now()}.tmp`;
        fs.writeFileSync(tmp, nextBuf);
        fs.renameSync(tmp, dstPath);
        updated = true;
    }

    const afterDoc = readJsonFileSafe(dstPath) || { default: null, profiles: {} };
    const afterProfilesMap = afterDoc.profiles && typeof afterDoc.profiles === 'object' && !Array.isArray(afterDoc.profiles)
        ? afterDoc.profiles
        : {};
    const afterProfiles = Object.keys(afterProfilesMap).sort();
    const lostProfiles = [];
    const mutatedProfiles = [];
    if (!resetSources) {
        for (const key of beforeProfiles) {
            if (!(key in afterProfilesMap)) {
                lostProfiles.push(key);
            } else if (JSON.stringify(afterProfilesMap[key]) !== JSON.stringify(beforeProfilesMap[key])) {
                mutatedProfiles.push(key);
            }
        }
    }
    const preserved = resetSources ? true : (lostProfiles.length === 0 && mutatedProfiles.length === 0);
    return {
        updated,
        resetSources,
        beforeProfiles,
        afterProfiles,
        lostProfiles,
        mutatedProfiles,
        preserved
    };
}

function copyStudioFiles(files) {
    let copied = 0;
    for (const rel of files) {
        const src = path.join(REPO_ROOT, rel);
        const dst = path.join(APP_SUITE_ROOT, rel);
        const mode = rel.endsWith('.py') ? 0o755 : null;
        if (syncFileAtomic(src, dst, mode)) {
            copied += 1;
            console.log(`Synced: ${rel}`);
        }
        // Keep canonical OTA `shared/extensions/<id>/...` slot in sync with DMG `extensions/<id>/...`
        if (rel.startsWith('extensions/')) {
            const sharedRel = `shared/${rel}`;
            const sharedDst = path.join(APP_SUITE_ROOT, sharedRel);
            if (syncFileAtomic(src, sharedDst, mode)) {
                copied += 1;
                console.log(`Synced: ${sharedRel}`);
            }
        }
    }
    return copied;
}

async function main() {
const resetSources = process.argv.includes('--reset-sources');

if (!fs.existsSync(APP_SUITE_ROOT)) {
    console.error(`Target Camoufox Studio suite directory not found: ${APP_SUITE_ROOT}`);
    process.exit(1);
}

// Scoped hotfixes leave native assets, extensions, camera bindings and live profiles alone.
// Only --only=desktop/dist includes the UI already built on tp5.
const only = process.argv.slice(2).filter(arg => arg.startsWith('--only=')).map(arg => arg.slice(7));
const allFiles = collectSyncRelPaths();
const includeDist = only.includes('desktop/dist');
if (process.argv.includes('--only') || only.some(rel => rel !== 'desktop/dist' && !allFiles.includes(rel))) {
    throw new Error('Use --only=<relative path> for each file in the Studio runtime manifest');
}
if (only.length && (resetSources || process.argv.includes('--build-ui'))) {
    throw new Error('A scoped runtime sync cannot rebuild UI or reset camera sources');
}
const syncFiles = only.length ? [...new Set(only.filter(rel => rel !== 'desktop/dist'))] : allFiles;
const distDir = path.join(REPO_ROOT, 'desktop', 'dist');
if (includeDist && (!fs.existsSync(path.join(distDir, 'index.html')) || !fs.existsSync(path.join(distDir, 'assets')))) {
    throw new Error('Missing Studio UI. Run npm run ui:build on tp5 before syncing desktop/dist.');
}
const remoteOps = path.join(REPO_ROOT, 'ops', 'scripts', 'remote-ops.mjs');

// Optional: trigger remote incremental UI build on TP5 and pull desktop/dist/ before syncing
if (process.argv.includes('--build-ui')) {
    execFileSync(process.execPath, [remoteOps, 'build:ui'], { cwd: REPO_ROOT, stdio: 'inherit' });
}

// 0. Automatically link & compile fresh xfrpc-ios native artifacts & package extensions before syncing
const skipPrebuild = only.length > 0 || process.argv.includes('--skip-prebuild') || process.env.CAMOUFOX_SYNC_SKIP_PREBUILD === '1';
if (!skipPrebuild) {
    linkXfrpcNetd({ repoRoot: REPO_ROOT });
}
const packagedExtensions = skipPrebuild ? [] : packageAllExtensions({ repoRoot: REPO_ROOT });

const syncFileSet = new Set(allFiles);
const missingDesktopModules = REQUIRED_DESKTOP_MODULES.filter((rel) => !syncFileSet.has(rel));
if (missingDesktopModules.length > 0) {
    console.error(`Missing required desktop runtime module(s) for Studio sync: ${missingDesktopModules.join(', ')}`);
    process.exit(1);
}

// 1. Run the syntax gate in the incremental TP5 workspace before any writes to the app.
const checks = [];
for (const rel of syncFiles) {
    if (/\.(?:m?js|cjs)$/i.test(rel)) {
        checks.push(`node --check ${shellQuote(rel)}`);
    } else if (/\.py$/i.test(rel)) {
        checks.push(`python3 -m py_compile ${shellQuote(rel)}`);
    }
}
if (checks.length) {
    execFileSync(process.execPath, [remoteOps, 'exec', '--ensure-deps', 'none', '--', checks.join(' && ')],
        { cwd: REPO_ROOT, stdio: 'inherit' });
}
if (only.length) {
    // Keep existing hashed assets available to open windows until they reload.
    let uiCopied = 0;
    if (includeDist) {
        const assets = path.join(distDir, 'assets');
        if (!fs.readdirSync(assets).length) throw new Error('Empty Studio UI assets directory');
        uiCopied = syncTreeRecursive(assets, path.join(APP_SUITE_ROOT, 'desktop/dist/assets'),
            'desktop/dist/assets', { prune: false });
        uiCopied += copyStudioFiles(['desktop/dist/index.html']);
    }
    const copied = copyStudioFiles(syncFiles);
    await triggerRunningBridgeReload(copied > 0, uiCopied);
    return;
}

// 2. Sync native xfrpc-ios vendor artifacts, extensions & built frontend dist first (before triggering JS watcher)
const netdCopiedCount = syncTreeRecursive(
    path.join(REPO_ROOT, 'desktop', 'vendor', 'netd'),
    path.join(APP_SUITE_ROOT, 'desktop', 'vendor', 'netd'),
    'desktop/vendor/netd',
    { execMode: true }
);
const extCopiedCount = syncTreeRecursive(
    path.join(REPO_ROOT, 'desktop', 'vendor', 'extensions'),
    path.join(APP_SUITE_ROOT, 'desktop', 'vendor', 'extensions'),
    'desktop/vendor/extensions'
);
const distCopiedCount = syncTreeRecursive(
    path.join(REPO_ROOT, 'desktop', 'dist'),
    path.join(APP_SUITE_ROOT, 'desktop', 'dist'),
    'desktop/dist'
);
// 摄像头注入模块：唯一口径是 suite/shared/camera-inject（与热更新补丁、云端 tarball、app 包一致）。
// 老版本候选路径 Resources/resources/camera/inject 只用软链指过去，避免出现两份互不可见的 sources.json。
// sources.json 默认按运行中 App 绑定做 merge 保留，仅在显式 --reset-sources 时才允许覆盖。
const cameraInjectCodeCopied = syncTreeRecursive(
    path.join(REPO_ROOT, 'camera', 'inject'),
    path.join(APP_SUITE_ROOT, 'shared', 'camera-inject'),
    'shared/camera-inject',
    { skipRelPaths: new Set(['shared/camera-inject/sources.json']) }
);
const sourcesSrcPath = path.join(REPO_ROOT, 'camera', 'inject', 'sources.json');
const sourcesDstPath = path.join(APP_SUITE_ROOT, 'shared', 'camera-inject', 'sources.json');
const sourcesSyncRes = fs.existsSync(sourcesSrcPath)
    ? syncCameraSourcesFile(sourcesSrcPath, sourcesDstPath, { resetSources })
    : {
        updated: false,
        resetSources,
        beforeProfiles: [],
        afterProfiles: [],
        lostProfiles: [],
        mutatedProfiles: [],
        preserved: true
    };
if (sourcesSyncRes.updated) {
    console.log(
        `Synced: shared/camera-inject/sources.json (${resetSources ? 'reset from repo via --reset-sources' : 'merged preserving runtime profile bindings'})`
    );
}
const cameraInjectCopiedCount = cameraInjectCodeCopied + (sourcesSyncRes.updated ? 1 : 0);
const cameraLegacyAlias = path.join(APP_SUITE_ROOT, '..', 'camera', 'inject');
try {
    fs.mkdirSync(path.dirname(cameraLegacyAlias), { recursive: true });
    const existing = fs.lstatSync(cameraLegacyAlias, { throwIfNoEntry: false });
    if (existing && existing.isSymbolicLink()) {
        fs.unlinkSync(cameraLegacyAlias);
    } else if (existing && existing.isDirectory()) {
        // 旧布局遗留的真实目录：仅当里面没有用户 sources.json 时才清掉换成软链
        const legacyStore = path.join(cameraLegacyAlias, 'sources.json');
        if (!fs.existsSync(legacyStore)) fs.rmSync(cameraLegacyAlias, { recursive: true, force: true });
        else console.warn(`[sync-studio-app] keeping legacy real dir ${cameraLegacyAlias} (has user sources.json)`);
    }
    if (!fs.existsSync(cameraLegacyAlias)) {
        fs.symlinkSync(path.join('..', 'suite', 'shared', 'camera-inject'), cameraLegacyAlias, 'dir');
        console.log(`[sync-studio-app] camera/inject -> ../suite/shared/camera-inject (alias)`);
    }
} catch (err) {
    console.warn(`[sync-studio-app] camera legacy alias skipped: ${err?.message || err}`);
}
const runtimeAssetCopiedCount = netdCopiedCount + extCopiedCount + cameraInjectCopiedCount;
const assetCopiedCount = runtimeAssetCopiedCount + distCopiedCount;

// Sync kernel-level virtual camera files (autoconfig.js, camoufox.cfg snippet, bootstrap/child.sys.mjs)
// into Camoufox.app and all /Users/Shared/.CamoufoxStudio-*.noindex runtime copies idempotently.
try {
    const kernelRes = installKernelCamera({ suiteRoot: APP_SUITE_ROOT });
    console.log(`[sync-studio-app] camera/kernel installed across ${kernelRes.targetsCount} app(s) (updated=${kernelRes.changedCount})`);
} catch (err) {
    console.warn(`[sync-studio-app] camera/kernel install skipped: ${err?.message || err}`);
}

// 3. Sync extensions directly into existing browser profile caches ONLY where enabled in desktop-state.json
function syncProfileExtensions() {
    if (process.env.CAMOUFOX_SKIP_PROFILE_EXT_SYNC === '1') return 0;

    const extEntries = [];
    for (const pkg of packagedExtensions) {
        if (!pkg?.xpi || !fs.existsSync(pkg.xpi)) continue;
        let geckoId = `${pkg.id}@camoufox.local`;
        let manifestVersion = '1.0.0';
        try {
            const manifestRaw = fs.readFileSync(
                path.join(REPO_ROOT, 'desktop', 'vendor', 'extensions', pkg.id, 'manifest.json'),
                'utf8'
            );
            const manifest = JSON.parse(manifestRaw);
            geckoId = manifest.browser_specific_settings?.gecko?.id || manifest.applications?.gecko?.id || geckoId;
            manifestVersion = manifest.version || manifestVersion;
        } catch {}
        extEntries.push({ id: pkg.id, geckoId, manifestVersion, xpiSrc: pkg.xpi });
    }
    if (extEntries.length === 0) return 0;

    let enabledByExtId = null;
    try {
        const statePath = path.join(ensureStateDirectory(), 'desktop-state.json');
        if (fs.existsSync(statePath)) {
            const parsedState = JSON.parse(fs.readFileSync(statePath, 'utf8'));
            enabledByExtId = new Map();
            for (const entry of extEntries) {
                const set = new Set();
                for (const [profId, extList] of Object.entries(parsedState?.extensions || {})) {
                    if (Array.isArray(extList) && extList.some((x) => x?.id === entry.id)) {
                        set.add(profId);
                    }
                }
                enabledByExtId.set(entry.id, set);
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
        if (!fs.existsSync(browserDataDir)) continue;
        const extDir = path.join(browserDataDir, 'extensions');
        const extJsonPath = path.join(browserDataDir, 'extensions.json');

        let profileChanged = false;
        const enabledEntriesHere = [];

        for (const entry of extEntries) {
            const targetXpi = path.join(extDir, `${entry.geckoId}.xpi`);
            const enabledSet = enabledByExtId?.get(entry.id) || null;
            const shouldEnable = enabledSet ? enabledSet.has(dirName) : fs.existsSync(targetXpi);
            if (shouldEnable) {
                enabledEntriesHere.push(entry);
                fs.mkdirSync(extDir, { recursive: true });
                if (syncFileAtomic(entry.xpiSrc, targetXpi)) {
                    updated += 1;
                    profileChanged = true;
                    console.log(`Synced extension ${entry.id} to profile: ${dirName}`);
                }
            }
        }

        if (enabledEntriesHere.length > 0 && profileChanged) {
            for (const stale of [
                path.join(browserDataDir, 'addonStartup.json.lz4'),
                path.join(browserDataDir, 'startupCache', 'addonStartup.json.lz4'),
                path.join(browserDataDir, 'startupCache', 'webext.sc.lz4')
            ]) {
                try { if (fs.existsSync(stale)) fs.rmSync(stale, { force: true }); } catch {}
            }

            if (fs.existsSync(extJsonPath)) {
                try {
                    const extData = JSON.parse(fs.readFileSync(extJsonPath, 'utf8'));
                    let modified = false;
                    if (Array.isArray(extData.addons)) {
                        for (const entry of enabledEntriesHere) {
                            const beforeLen = extData.addons.length;
                            extData.addons = extData.addons.filter(
                                (addon) => !(addon.id === entry.geckoId && addon.location && addon.location !== 'app-profile')
                            );
                            if (extData.addons.length !== beforeLen) modified = true;
                            for (const addon of extData.addons) {
                                if (addon.id === entry.geckoId) {
                                    addon.active = true;
                                    addon.visible = true;
                                    addon.userDisabled = false;
                                    addon.appDisabled = false;
                                    addon.embedderDisabled = false;
                                    addon.softDisabled = false;
                                    addon.version = entry.manifestVersion;
                                    modified = true;
                                }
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
const copiedCount = copyStudioFiles(syncFiles);

console.log(
    `Sync complete (${copiedCount}/${syncFiles.length} backend file(s), ${assetCopiedCount} native/dist asset(s), ${profileExtCount} profile(s) updated in ${APP_SUITE_ROOT}).`
);

// 5. Notify/restart the running local Studio backend belonging to APP_SUITE_ROOT so updated code
//    takes effect automatically (the packaged .app disables the 2s filesystem watcher by design).
function getLatestSyncedBackendMtimeMs(appSuiteRoot, relPaths) {
    let latestMs = 0;
    for (const rel of relPaths) {
        try {
            const st = fs.statSync(path.join(appSuiteRoot, rel));
            if (st.mtimeMs > latestMs) latestMs = st.mtimeMs;
        } catch {
            // ignore missing optional file
        }
    }
    return latestMs;
}

function doesPidMatchSuiteRoot(pid, appSuiteRoot) {
    if (!Number.isInteger(pid) || pid <= 0) return false;
    if (process.platform === 'win32') return true;
    try {
        const cmd = execFileSync('ps', ['-p', String(pid), '-o', 'command='], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore']
        }).trim();
        if (!cmd) return false;
        const normalizedRoot = path.resolve(appSuiteRoot);
        let realRoot = normalizedRoot;
        try {
            realRoot = fs.realpathSync(appSuiteRoot);
        } catch {
            // keep resolved path
        }
        return cmd.includes(normalizedRoot) || cmd.includes(realRoot) || cmd.includes(appSuiteRoot);
    } catch {
        return false;
    }
}

function getCandidateStudioPorts() {
    const ports = [];
    const envPort = Number.parseInt(String(process.env.CAMOUFOX_UI_PORT || '').trim(), 10);
    if (Number.isInteger(envPort) && envPort > 0 && envPort <= 65535) {
        ports.push(envPort);
    }
    // Admin edition (17420..=17435) and Client edition (17440..=17455), matching src-tauri/src/main.rs
    for (let p = 17420; p <= 17435; p += 1) ports.push(p);
    for (let p = 17440; p <= 17455; p += 1) ports.push(p);
    return [...new Set(ports)];
}

async function fetchBridgeHealth(port, timeoutMs = 400) {
    try {
        const res = await fetch(`http://127.0.0.1:${port}/api/health`, {
            method: 'GET',
            signal: AbortSignal.timeout(timeoutMs)
        });
        if (!res.ok) return null;
        const data = await res.json();
        if (!data || data.ok !== true || data.service !== 'camoufox-studio-ui') return null;
        return data;
    } catch {
        return null;
    }
}

async function discoverRunningStudioBridges(appSuiteRoot) {
    const ports = getCandidateStudioPorts();
    const probes = await Promise.all(
        ports.map(async (port) => {
            const health = await fetchBridgeHealth(port, 400);
            if (!health) return null;
            const pid = Number(health.pid);
            if (!doesPidMatchSuiteRoot(pid, appSuiteRoot)) return null;
            return { port, pid, health };
        })
    );
    const seenPids = new Set();
    const found = [];
    for (const item of probes) {
        if (!item || seenPids.has(item.pid)) continue;
        seenPids.add(item.pid);
        found.push(item);
    }
    return found;
}

async function callStudioRpc(port, method, params = {}, timeoutMs = 20_000) {
    const headers = { 'Content-Type': 'application/json' };
    const internalToken = String(process.env.STUDIO_INTERNAL_TOKEN || '').trim();
    if (internalToken) {
        headers['x-camoufox-internal-token'] = internalToken;
    }
    const res = await fetch(`http://127.0.0.1:${port}/rpc`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ method, params }),
        signal: AbortSignal.timeout(timeoutMs)
    });
    const text = await res.text();
    let payload = null;
    try {
        payload = JSON.parse(text);
    } catch {
        throw new Error(`HTTP ${res.status}: ${text.slice(0, 160)}`);
    }
    if (!res.ok || !payload?.ok) {
        const err = new Error(payload?.message || `RPC ${method} failed (HTTP ${res.status})`);
        err.status = res.status;
        err.code = payload?.code || null;
        throw err;
    }
    return payload.result || {};
}

async function waitForBridgeRestart(port, oldPid, timeoutMs = 15_000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 250));
        const health = await fetchBridgeHealth(port, 500);
        if (health && Number(health.pid) > 0 && Number(health.pid) !== oldPid) {
            return { ok: true, pid: Number(health.pid), bootedAt: health.bootedAt || null };
        }
    }
    return { ok: false };
}

async function triggerRunningBridgeReload(runtimeChanged, distCopiedCount) {
    const skipRestart = process.argv.includes('--no-restart') || process.env.CAMOUFOX_SYNC_NO_RESTART === '1';
    if (skipRestart) return;

    const wantHotReload = process.argv.includes('--hot-reload');
    const wantForceRestart = process.argv.includes('--force-restart');
    const wantExplicitRestart = process.argv.includes('--restart') || wantHotReload || wantForceRestart;

    const bridges = await discoverRunningStudioBridges(APP_SUITE_ROOT);
    if (bridges.length === 0) {
        if (runtimeChanged || wantExplicitRestart) {
            console.log(`No running Studio backend found for ${APP_SUITE_ROOT}; next app launch will use synced files.`);
        }
        return;
    }

    const latestBackendMtimeMs = getLatestSyncedBackendMtimeMs(APP_SUITE_ROOT, syncFiles);

    for (const { port, pid, health } of bridges) {
        const bootedAtMs = Date.parse(String(health.bootedAt || ''));
        const isStale = Number.isFinite(bootedAtMs) && latestBackendMtimeMs > bootedAtMs + 500;
        const shouldReload = runtimeChanged || isStale || wantExplicitRestart;

        if (!shouldReload) {
            if (distCopiedCount > 0) {
                console.log(
                    `Studio backend on http://127.0.0.1:${port} (PID ${pid}) is already up to date; reload the Studio window to pick up updated UI assets.`
                );
            } else {
                console.log(`Studio backend on http://127.0.0.1:${port} (PID ${pid}) is already running the latest synced backend code.`);
            }
            continue;
        }

        const reasonTag = runtimeChanged
            ? 'synced backend updates'
            : (isStale ? 'running backend booted before latest synced files' : 'explicit restart flag');

        try {
            if (wantHotReload) {
                const res = await callStudioRpc(port, 'suite_hot_reload', { reason: 'sync-studio-app' }, 30_000);
                const restarted = await waitForBridgeRestart(port, pid, 15_000);
                if (restarted.ok) {
                    console.log(
                        `Hot-reloaded Studio backend on http://127.0.0.1:${port} (PID ${pid} -> ${restarted.pid}; relaunching ${Array.isArray(res.profiles) ? res.profiles.length : 0} browser(s), reason: ${reasonTag}).`
                    );
                } else {
                    console.warn(
                        `Hot-reload requested on http://127.0.0.1:${port} (PID ${pid}), but new backend PID did not appear within 15s.`
                    );
                }
                continue;
            }

            const res = await callStudioRpc(port, 'suite_restart_bridge', { force: wantForceRestart });
            if (res.deferred) {
                console.log(
                    `Studio backend restart queued on http://127.0.0.1:${port} (PID ${pid}, ${res.activeSessions || 1} active browser(s); reason: ${reasonTag}). ` +
                    'It will auto-restart as soon as open browsers close (or re-run with --hot-reload to close & reopen browsers now).'
                );
                continue;
            }
            if (res.restarting) {
                const restarted = await waitForBridgeRestart(port, pid, 15_000);
                if (restarted.ok) {
                    console.log(
                        `Studio backend restarted on http://127.0.0.1:${port} (PID ${pid} -> ${restarted.pid}; reason: ${reasonTag}).`
                    );
                } else {
                    console.warn(
                        `Studio backend restart triggered on http://127.0.0.1:${port} (PID ${pid}), but replacement PID did not respond within 15s.`
                    );
                }
            }
        } catch (err) {
            console.warn(
                `Warning: synced files to ${APP_SUITE_ROOT}, but could not auto-restart Studio backend on http://127.0.0.1:${port} (PID ${pid}): ${err?.message || err}. Please restart Camoufox Studio once manually.`
            );
        }
    }
}

console.log(
    `[sync-studio-app] sources.json binding self-check: ${sourcesSyncRes.preserved ? 'OK (unchanged/preserved)' : 'FAILED'} ` +
    `(resetSources=${Boolean(sourcesSyncRes.resetSources)}, before=[${sourcesSyncRes.beforeProfiles.join(', ')}], ` +
    `after=[${sourcesSyncRes.afterProfiles.join(', ')}], lost=[${sourcesSyncRes.lostProfiles.join(', ')}], ` +
    `mutated=[${sourcesSyncRes.mutatedProfiles.join(', ')}])`
);
if (!sourcesSyncRes.preserved) {
    console.error('[sync-studio-app] ERROR: runtime camera profile bindings in sources.json were not preserved!');
    process.exit(1);
}

await triggerRunningBridgeReload(copiedCount > 0 || runtimeAssetCopiedCount > 0, distCopiedCount);
}

const isDirectEntry = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirectEntry) {
    await main();
}
