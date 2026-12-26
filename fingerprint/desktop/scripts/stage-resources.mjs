// SPDX-License-Identifier: AGPL-3.0-or-later
// Stages the minimal self-contained Camoufox Studio Node.js runtime into
// desktop/src-tauri/resources/suite/ for standalone macOS .app / .dmg packaging.

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { linkXfrpcNetd, MACOS_MIN_DEPLOYMENT_TARGET, readMachOMinos } from './link-xfrpc-netd.mjs';
import { packageGoogleQrSmsHelper } from './package-extensions.mjs';
import { isMachOFile } from './sign-macos-app.mjs';
import { installIntoApp as installKernelCameraIntoApp } from '../../../camera/kernel/install.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const desktopDir = path.resolve(__dirname, '..');
const _parentOfDesktop = path.resolve(desktopDir, '..');
const _grandParentOfDesktop = path.resolve(desktopDir, '..', '..');
const repoRoot = (!fs.existsSync(path.join(_parentOfDesktop, 'package.json')) && fs.existsSync(path.join(_grandParentOfDesktop, 'package.json')))
    ? _grandParentOfDesktop
    : _parentOfDesktop;
const stageRoot = path.join(desktopDir, 'src-tauri', 'resources', 'suite');
const DEFAULT_PRODUCT_ID = 'platform-studio';
const DEFAULT_PRODUCT_ALIASES = Object.freeze({
    admin: 'platform-studio',
    client: 'operator-client'
});

const RESTRICTED_DESKTOP_ALWAYS_EXCLUDE_GLOBS = Object.freeze([
    '**/account-manager-store.mjs',
    '**/account-ops-runner.mjs',
    '**/account-vault/**',
    'extensions/account-vault/**',
    'farm/**',
    'biz/**',
    'ops/cloud-server/**',
    '**/.env',
    '**/sources.json',
    '**/*.map',
    '**/__pycache__/**',
    '**/.DS_Store',
    '**/.download-*',
    '**/node_modules/**'
]);

function toPosixPath(p) {
    return String(p || '').replace(/\\/g, '/').replace(/^\.\//, '');
}

function globToRegExp(glob) {
    const clean = toPosixPath(glob);
    let out = '^';
    let i = 0;
    while (i < clean.length) {
        const ch = clean[i];
        if (ch === '*' && clean[i + 1] === '*') {
            if (clean[i + 2] === '/') {
                out += '(?:.*/)?';
                i += 3;
            } else {
                out += '.*';
                i += 2;
            }
            continue;
        }
        if (ch === '*') {
            out += '[^/]*';
            i += 1;
            continue;
        }
        if (ch === '?') {
            out += '[^/]';
            i += 1;
            continue;
        }
        if ('\\^$+?.()|[]{}'.includes(ch)) {
            out += `\\${ch}`;
        } else {
            out += ch;
        }
        i += 1;
    }
    out += '$';
    return new RegExp(out);
}

function matchesAnyGlob(relPosix, regexes) {
    return regexes.some((re) => re.test(relPosix));
}

function resolveStageProductManifest(rawProduct, customRepoRoot = repoRoot) {
    let aliases = { ...DEFAULT_PRODUCT_ALIASES };
    let defaultId = DEFAULT_PRODUCT_ID;
    const registryPath = path.join(customRepoRoot, 'products', 'registry.json');
    if (fs.existsSync(registryPath)) {
        try {
            const reg = JSON.parse(fs.readFileSync(registryPath, 'utf8'));
            if (reg?.defaultProduct) defaultId = String(reg.defaultProduct).trim().toLowerCase();
            if (reg?.aliases && typeof reg.aliases === 'object') {
                aliases = { ...aliases, ...reg.aliases };
            }
        } catch {
            // fallback to defaults
        }
    }
    const cleanRaw = String(rawProduct || '').trim().toLowerCase();
    const productId = cleanRaw ? (aliases[cleanRaw] || cleanRaw) : defaultId;
    const manifestPath = path.join(customRepoRoot, 'products', productId, 'product.manifest.json');
    let manifest = null;
    if (fs.existsSync(manifestPath)) {
        manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    } else if (cleanRaw && productId !== defaultId) {
        throw new Error(`[stage-resources] Product manifest not found for "${productId}": ${manifestPath}`);
    }
    return { productId, defaultId, manifest, manifestPath };
}

function mapRepoRelToStagedRel(srcRelPosix, productId) {
    const productDistPrefix = `fingerprint/desktop/dist-profiles/${productId}/`;
    if (srcRelPosix.startsWith(productDistPrefix)) {
        return `desktop/dist/${srcRelPosix.slice(productDistPrefix.length)}`;
    }
    if (srcRelPosix.startsWith('fingerprint/desktop/')) {
        return `desktop/${srcRelPosix.slice('fingerprint/desktop/'.length)}`;
    }
    if (srcRelPosix.startsWith('fingerprint/src/')) {
        return `src/${srcRelPosix.slice('fingerprint/src/'.length)}`;
    }
    if (srcRelPosix.startsWith('fingerprint/shared/')) {
        return `shared/${srcRelPosix.slice('fingerprint/shared/'.length)}`;
    }
    return srcRelPosix;
}

function collectFilesMatchingPattern(customRepoRoot, pattern, excludeRegexes) {
    const cleanPattern = toPosixPath(pattern);
    const wildcardIdx = cleanPattern.search(/[*?]/);
    const files = [];
    let matchedBase = false;

    if (wildcardIdx === -1) {
        const abs = path.join(customRepoRoot, cleanPattern);
        if (fs.existsSync(abs)) {
            const st = fs.lstatSync(abs);
            if (st.isFile() && !st.isSymbolicLink()) {
                matchedBase = true;
                if (!matchesAnyGlob(cleanPattern, excludeRegexes)) {
                    files.push(cleanPattern);
                }
            }
        }
        return { files, matchedBase };
    }

    const prefixBeforeWildcard = cleanPattern.slice(0, wildcardIdx).replace(/\/+$/, '');
    const baseDirAbs = prefixBeforeWildcard
        ? path.join(customRepoRoot, prefixBeforeWildcard)
        : customRepoRoot;
    if (!fs.existsSync(baseDirAbs)) {
        return { files, matchedBase: false };
    }
    matchedBase = true;
    const includeRe = globToRegExp(cleanPattern);

    const walk = (dirAbs, dirRel) => {
        for (const entry of fs.readdirSync(dirAbs, { withFileTypes: true })) {
            if (shouldSkipStagingEntry(entry.name) || entry.name === 'node_modules' || entry.name === '.git' || entry.name === '__pycache__') {
                continue;
            }
            const childAbs = path.join(dirAbs, entry.name);
            const childRel = dirRel ? `${dirRel}/${entry.name}` : entry.name;
            let st;
            try {
                st = fs.lstatSync(childAbs);
            } catch {
                continue;
            }
            if (st.isSymbolicLink()) continue;
            if (st.isDirectory()) {
                if (matchesAnyGlob(`${childRel}/`, excludeRegexes)) continue;
                walk(childAbs, childRel);
            } else if (st.isFile()) {
                if (includeRe.test(childRel) && !matchesAnyGlob(childRel, excludeRegexes)) {
                    files.push(childRel);
                }
            }
        }
    };

    walk(baseDirAbs, prefixBeforeWildcard);
    return { files, matchedBase };
}

export function parseStageCliArgs(argv = process.argv.slice(2), env = process.env) {
    let product = '';
    let useProductDir = false;
    let dryRun = false;
    let json = false;
    for (let i = 0; i < argv.length; i += 1) {
        const arg = String(argv[i] || '');
        if (arg === '--product' && i + 1 < argv.length) {
            product = String(argv[i + 1] || '').trim();
            i += 1;
        } else if (arg.startsWith('--product=')) {
            product = arg.slice('--product='.length).trim();
        } else if (arg === '--use-product-dir') {
            useProductDir = true;
        } else if (arg === '--dry-run') {
            dryRun = true;
        } else if (arg === '--json') {
            json = true;
        }
    }
    if (!product && env?.CAMOUFOX_PRODUCT && String(env.CAMOUFOX_PRODUCT).trim()) {
        product = String(env.CAMOUFOX_PRODUCT).trim();
    }
    return { product, useProductDir, dryRun, json };
}

export function planProductStaging({
    product = '',
    useProductDir = false,
    repoRoot: customRepoRoot = repoRoot,
    desktopDir: customDesktopDir = desktopDir
} = {}) {
    const { productId, defaultId, manifest, manifestPath } = resolveStageProductManifest(product, customRepoRoot);
    const isLegacyDefault = productId === defaultId && !useProductDir;
    const targetDir = isLegacyDefault
        ? path.join(customDesktopDir, 'src-tauri', 'resources', 'suite')
        : path.join(customDesktopDir, 'src-tauri', 'resources', 'suites', productId);
    const targetDirRel = toPosixPath(path.relative(customRepoRoot, targetDir));

    if (isLegacyDefault) {
        return {
            productId,
            mode: 'legacy-studio',
            targetDir,
            targetDirRel,
            manifestPath: manifest ? toPosixPath(path.relative(customRepoRoot, manifestPath)) : null,
            manifestVersion: manifest?.version || null,
            desktopEntry: manifest?.packaging?.desktopEntry || 'fingerprint/desktop/server.mjs',
            files: [],
            missingIncludeGlobs: []
        };
    }

    if (!manifest) {
        throw new Error(`[stage-resources] Cannot stage product "${productId}" without product.manifest.json`);
    }
    if (!manifest.desktop) {
        throw new Error(`[stage-resources] Product "${productId}" has desktop=null and is not a desktop target.`);
    }

    const includeGlobs = Array.isArray(manifest.packaging?.include) ? manifest.packaging.include : [];
    const excludeGlobs = [
        ...(Array.isArray(manifest.packaging?.exclude) ? manifest.packaging.exclude : []),
        ...(productId === 'operator-client' ? RESTRICTED_DESKTOP_ALWAYS_EXCLUDE_GLOBS : [])
    ];
    const excludeRegexes = excludeGlobs.map(globToRegExp);

    const seenDst = new Set();
    const files = [];
    const missingIncludeGlobs = [];

    for (const pattern of includeGlobs) {
        const { files: matched, matchedBase } = collectFilesMatchingPattern(customRepoRoot, pattern, excludeRegexes);
        if (!matchedBase) {
            missingIncludeGlobs.push(pattern);
            continue;
        }
        for (const srcRel of matched) {
            const dstRel = mapRepoRelToStagedRel(srcRel, productId);
            if (seenDst.has(dstRel)) continue;
            seenDst.add(dstRel);
            files.push({ srcRel, dstRel });
        }
    }

    files.sort((a, b) => (a.dstRel < b.dstRel ? -1 : a.dstRel > b.dstRel ? 1 : 0));

    const sidecars = {
        bundleNetd: manifest.packaging?.bundleNetd !== undefined
            ? Boolean(manifest.packaging.bundleNetd)
            : manifest.features?.netdSidecar !== false,
        bundleOfflineNode: manifest.packaging?.bundleOfflineNode !== undefined
            ? Boolean(manifest.packaging.bundleOfflineNode)
            : true,
        bundleOfflineCamoufox: manifest.packaging?.bundleOfflineCamoufox !== undefined
            ? Boolean(manifest.packaging.bundleOfflineCamoufox)
            : manifest.features?.localCamoufoxEngine !== false
    };

    const desktopEntry = manifest.packaging?.desktopEntry || 'fingerprint/desktop/client-entry.mjs';
    const desktopEntryDst = mapRepoRelToStagedRel(toPosixPath(desktopEntry), productId);

    return {
        productId,
        mode: 'manifest-allowlist',
        targetDir,
        targetDirRel,
        manifestPath: toPosixPath(path.relative(customRepoRoot, manifestPath)),
        manifestVersion: manifest.version || '1.0.0',
        desktopEntry,
        desktopEntryDst,
        sidecars,
        includeGlobs,
        excludeGlobs,
        files,
        missingIncludeGlobs
    };
}

/**
 * Purge legacy app-global / distribution `google-qr-sms-helper*.xpi` copies and
 * machine-specific `addons/google-qr-sms-helper` symlinks from a staged `Camoufox.app`
 * BEFORE ad-hoc codesigning (P0 #7), so disabled profiles never silently load an
 * app-global extension.
 */
export function purgeLegacyBundledAppExtensions(appBundlePath) {
    const removed = [];
    if (!appBundlePath) return removed;
    const resourcesDir = path.join(appBundlePath, 'Contents', 'Resources');

    const qrAddonLink = path.join(resourcesDir, 'addons', 'google-qr-sms-helper');
    try {
        const st = fs.lstatSync(qrAddonLink);
        if (st.isSymbolicLink() || st.isFile() || st.isDirectory()) {
            fs.rmSync(qrAddonLink, { recursive: true, force: true });
            removed.push(qrAddonLink);
        }
    } catch {
        // not present
    }

    const extensionDirs = [
        path.join(resourcesDir, 'browser', 'extensions'),
        path.join(resourcesDir, 'distribution', 'extensions')
    ];
    for (const extDir of extensionDirs) {
        if (!fs.existsSync(extDir)) continue;
        let entries = [];
        try {
            entries = fs.readdirSync(extDir);
        } catch {
            continue;
        }
        for (const entry of entries) {
            if (/^google-qr-sms-helper.*\.xpi$/i.test(entry)) {
                const targetPath = path.join(extDir, entry);
                try {
                    fs.rmSync(targetPath, { force: true });
                    removed.push(targetPath);
                } catch {
                    // ignore
                }
            }
        }
    }

    return removed;
}

function shouldSkipStagingEntry(name) {
    if (name === '.DS_Store') return true;
    // Skip transient download temp dirs/files (e.g. geoip/.download-wyXSwW)
    if (name.startsWith('.download-')) return true;
    return false;
}

function copyDir(src, dst, { skipNodeModules = false, boundaryRoot = src } = {}) {
    fs.mkdirSync(dst, { recursive: true });
    const resolvedBoundary = fs.realpathSync(boundaryRoot);
    for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
        if (shouldSkipStagingEntry(entry.name)) continue;
        if (skipNodeModules && entry.name === 'node_modules') continue;
        const s = path.join(src, entry.name);
        const d = path.join(dst, entry.name);
        if (entry.isSymbolicLink()) {
            const realTarget = fs.realpathSync(s);
            if (!realTarget.startsWith(resolvedBoundary + path.sep) && realTarget !== resolvedBoundary) {
                throw new Error(`Refusing to stage external symlink ${s} -> ${realTarget}`);
            }
            const linkTarget = fs.readlinkSync(s);
            try { fs.rmSync(d, { recursive: true, force: true }); } catch {}
            fs.symlinkSync(linkTarget, d);
        } else if (entry.isDirectory()) {
            copyDir(s, d, { skipNodeModules, boundaryRoot });
        } else if (entry.isFile()) {
            fs.copyFileSync(s, d);
        }
    }
}

function parseVersionTuple(ver) {
    return String(ver || '')
        .trim()
        .split('.')
        .map((n) => Number.parseInt(n, 10))
        .filter((n) => Number.isFinite(n));
}

function compareVersionTuples(a, b) {
    const len = Math.max(a.length, b.length);
    for (let i = 0; i < len; i += 1) {
        const av = a[i] || 0;
        const bv = b[i] || 0;
        if (av !== bv) return av - bv;
    }
    return 0;
}

function getConfiguredMinSystemVersion() {
    try {
        const conf = JSON.parse(fs.readFileSync(path.join(desktopDir, 'src-tauri', 'tauri.conf.json'), 'utf8'));
        const minVer = conf?.bundle?.macOS?.minimumSystemVersion;
        if (typeof minVer === 'string' && minVer.trim()) return minVer.trim();
    } catch {
        // fallback
    }
    return MACOS_MIN_DEPLOYMENT_TARGET || '13.5';
}

function shouldKeepExecutableMode(filePath, currentMode) {
    if ((currentMode & 0o111) !== 0) return true;
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.dylib' || ext === '.so' || ext === '.node') return true;
    if (isMachOFile(filePath)) return true;
    return false;
}

/**
 * Normalize staged permissions (P1 #16) so no world-writable (0666) `.mmdb` or
 * owner-only (0600) `.js` files ship inside the bundle, while keeping 0755 on
 * directories, Mach-O binaries, dylibs, and scripts that already have +x.
 */
function normalizeStagedPermissions(rootDir) {
    const walk = (p) => {
        const st = fs.lstatSync(p);
        if (st.isSymbolicLink()) return;
        if (st.isDirectory()) {
            fs.chmodSync(p, 0o755);
            for (const entry of fs.readdirSync(p)) {
                walk(path.join(p, entry));
            }
            return;
        }
        if (st.isFile()) {
            const targetMode = shouldKeepExecutableMode(p, st.mode) ? 0o755 : 0o644;
            if ((st.mode & 0o777) !== targetMode) {
                fs.chmodSync(p, targetMode);
            }
        }
    };
    walk(rootDir);
}

function getStagedCamoufoxAppPath(rootDir) {
    try {
        const cfgPath = path.join(rootDir, 'runtime', 'camoufox', 'config.json');
        if (!fs.existsSync(cfgPath)) return null;
        const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
        if (!cfg?.active_version) return null;
        const app = path.join(rootDir, 'runtime', 'camoufox', cfg.active_version, 'Camoufox.app');
        return fs.existsSync(app) ? app : null;
    } catch {
        return null;
    }
}

/**
 * Verify every staged macOS Mach-O binary/dylib obeys `minimumSystemVersion` (P0 #1).
 */
function verifyStagedMachOMinos(rootDir, maxMinos) {
    if (process.platform !== 'darwin' || !fs.existsSync('/usr/bin/otool')) return;
    const maxTuple = parseVersionTuple(maxMinos);
    const checked = [];
    const violations = [];
    const walk = (p) => {
        const st = fs.lstatSync(p);
        if (st.isSymbolicLink()) return;
        if (st.isDirectory()) {
            for (const entry of fs.readdirSync(p)) {
                walk(path.join(p, entry));
            }
            return;
        }
        if (!st.isFile() || !isMachOFile(p)) return;
        const minos = readMachOMinos(p);
        checked.push(p);
        if (minos && compareVersionTuples(parseVersionTuple(minos), maxTuple) > 0) {
            violations.push(`${path.relative(rootDir, p)} (minos ${minos} > ${maxMinos})`);
        }
    };
    walk(rootDir);
    if (violations.length > 0) {
        throw new Error(
            `[stage-resources] Bundled Mach-O minos exceeds tauri.conf.json minimumSystemVersion (${maxMinos}):\n  - `
            + violations.join('\n  - ')
        );
    }
    console.log(`[stage-resources] Verified ${checked.length} Mach-O binaries against macOS minos <= ${maxMinos}`);
}

export function verifyStagedEsmImports(targetStageRoot) {
    const importExportRe = /(?:^|\n)\s*(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"](\.[^'"]+)['"]/g;
    const enforcedPrefixes = ['desktop/', 'src/', 'shared/', 'extensions/'];
    const skipDirNames = new Set(['node_modules', 'dist', 'vendor', 'runtime', 'target', 'src-tauri', 'scripts']);
    const missing = [];

    const walk = (dir) => {
        if (!fs.existsSync(dir)) return;
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            if (skipDirNames.has(entry.name)) continue;
            const full = path.join(dir, entry.name);
            if (entry.isDirectory()) {
                walk(full);
                continue;
            }
            if (!entry.isFile() || !/\.(?:mjs|js)$/i.test(entry.name)) continue;
            const relFile = path.relative(targetStageRoot, full).replace(/\\/g, '/');
            // Root src/config.js is a legacy CLI wrapper pointing outside fingerprint/; desktop runtime uses src/camoufox & src/utils
            if (relFile === 'src/config.js') continue;
            const srcText = fs.readFileSync(full, 'utf8');
            if (relFile === 'desktop/boot-crash-reporter.mjs' && /(?:^|\n)\s*import\s+[^'"]*['"]\./.test(srcText)) {
                missing.push(`${relFile} must not contain relative ESM imports`);
            }
            importExportRe.lastIndex = 0;
            let m;
            while ((m = importExportRe.exec(srcText)) !== null) {
                const spec = m[1];
                const resolved = path.resolve(path.dirname(full), spec);
                const relTarget = path.relative(targetStageRoot, resolved).replace(/\\/g, '/');
                if (
                    enforcedPrefixes.some((p) => relTarget.startsWith(p))
                    || relTarget.startsWith('scripts/')
                ) {
                    if (!fs.existsSync(resolved)) {
                        missing.push(`${relFile} -> ${spec} (missing ${relTarget})`);
                    }
                }
            }
        }
    };

    for (const sub of ['desktop', 'src', 'shared', 'extensions']) {
        walk(path.join(targetStageRoot, sub));
    }

    // Dynamic entrypoints imported conditionally by desktop/client-entry.mjs
    const clientEntryPath = path.join(targetStageRoot, 'desktop', 'client-entry.mjs');
    if (fs.existsSync(clientEntryPath)) {
        const hasCloudClient = fs.existsSync(path.join(targetStageRoot, 'desktop', 'cloud-client-server.mjs'));
        const hasLocalServer = fs.existsSync(path.join(targetStageRoot, 'desktop', 'local-server.mjs'));
        if (!hasCloudClient && !hasLocalServer) {
            missing.push('desktop/client-entry.mjs -> ./cloud-client-server.mjs or ./local-server.mjs (both missing)');
        }
    }

    if (missing.length > 0) {
        throw new Error(`[stage-resources] Staged runtime failed static ESM import completeness check:\n  - ${missing.join('\n  - ')}`);
    }
}

function stageRuntimeNodeModulesForRoot(targetRoot, { includeCamoufox = true, includePlaywright = true, includePg = false } = {}) {
    const moduleSearchRoots = [
        path.join(desktopDir, 'node_modules'),
        path.join(repoRoot, 'node_modules')
    ].filter((p) => fs.existsSync(p));

    const findPkgDir = (pkgName, parentDir = null) => {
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
    };

    const dstNodeModules = path.join(targetRoot, 'node_modules');
    fs.mkdirSync(dstNodeModules, { recursive: true });
    const stagedTopPackages = new Map();
    const visitedSrcDirs = new Set();
    const queue = [{ name: 'dotenv', parentSrcDir: null, parentDstDir: null, required: true }];
    if (includeCamoufox) queue.unshift({ name: 'camoufox', parentSrcDir: null, parentDstDir: null, required: true });
    if (includePlaywright) queue.unshift({ name: 'playwright-core', parentSrcDir: null, parentDstDir: null, required: true });
    if (includePg) queue.push({ name: 'pg', parentSrcDir: null, parentDstDir: null, required: false });

    while (queue.length > 0) {
        const { name, parentSrcDir, parentDstDir, required } = queue.shift();
        const pkgDir = findPkgDir(name, parentSrcDir);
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
            // ignore unreadable package.json
        }
    }
}

function stageVendoredNetdForRoot(targetRoot) {
    const vendorNetd = path.join(desktopDir, 'vendor', 'netd');
    if (!fs.existsSync(vendorNetd)) return false;
    const stagedVendorNetd = path.join(targetRoot, 'desktop', 'vendor', 'netd');
    copyDir(vendorNetd, stagedVendorNetd);
    fs.chmodSync(stagedVendorNetd, 0o755);
    const stagedPlugins = path.join(stagedVendorNetd, 'plugins');
    if (fs.existsSync(stagedPlugins)) {
        fs.chmodSync(stagedPlugins, 0o755);
        for (const f of fs.readdirSync(stagedPlugins)) {
            if (f.endsWith('.dylib') || f.endsWith('.so')) {
                fs.chmodSync(path.join(stagedPlugins, f), 0o755);
            }
        }
    }
    for (const binName of ['netd', 'libnetd.dylib', 'libnetd.so', 'nexus-doh']) {
        const p = path.join(stagedVendorNetd, binName);
        if (fs.existsSync(p)) fs.chmodSync(p, 0o755);
    }
    return true;
}

function stageOfflineRuntimeForRoot(targetRoot, { bundleNode = true, bundleCamoufox = true } = {}) {
    if (bundleNode) {
        const bundledNodeDst = path.join(targetRoot, 'runtime', 'node', 'bin', 'node');
        const nodeSrc = fs.realpathSync(process.execPath);
        fs.mkdirSync(path.dirname(bundledNodeDst), { recursive: true });
        fs.copyFileSync(nodeSrc, bundledNodeDst);
        fs.chmodSync(bundledNodeDst, 0o755);
        if (process.platform === 'darwin') {
            if (!fs.existsSync('/usr/bin/codesign')) {
                throw new Error('[stage-resources] /usr/bin/codesign not found; cannot sign bundled Node.js binary.');
            }
            try {
                execFileSync('/usr/bin/codesign', ['--force', '--sign', '-', bundledNodeDst], { stdio: 'pipe' });
                execFileSync('/usr/bin/codesign', ['--verify', '--strict', bundledNodeDst], { stdio: 'pipe' });
            } catch (err) {
                throw new Error(`[stage-resources] Bundled Node.js codesign failed: ${err?.message || err}`);
            }
        }
        console.log(`[stage-resources] Bundled Node.js runtime (${process.version}) -> ${bundledNodeDst}`);
    }

    if (!bundleCamoufox) return;
    const cacheRoot = process.platform === 'darwin'
        ? path.join(os.homedir(), 'Library', 'Caches', 'camoufox')
        : path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache'), 'camoufox');
    const bundledCamoufoxRoot = path.join(targetRoot, 'runtime', 'camoufox');
    if (!fs.existsSync(cacheRoot)) {
        throw new Error(`Camoufox cache directory not found: ${cacheRoot}. Run "npm run setup:camoufox" first.`);
    }

    let activeRel = null;
    try {
        const cfg = JSON.parse(fs.readFileSync(path.join(cacheRoot, 'config.json'), 'utf8'));
        if (cfg?.active_version) activeRel = cfg.active_version;
    } catch {}
    let activeDir = activeRel ? path.join(cacheRoot, activeRel) : null;
    if (!activeDir || !fs.existsSync(path.join(activeDir, 'Camoufox.app'))) {
        const browsersRoot = path.join(cacheRoot, 'browsers');
        if (fs.existsSync(browsersRoot)) {
            outer: for (const repoEntry of fs.readdirSync(browsersRoot, { withFileTypes: true })) {
                if (!repoEntry.isDirectory() || repoEntry.name.startsWith('.')) continue;
                const repoDir = path.join(browsersRoot, repoEntry.name);
                const versions = fs.readdirSync(repoDir, { withFileTypes: true })
                    .filter((d) => d.isDirectory())
                    .map((d) => d.name)
                    .sort()
                    .reverse();
                for (const ver of versions) {
                    const cand = path.join(repoDir, ver);
                    if (fs.existsSync(path.join(cand, 'Camoufox.app'))) {
                        activeRel = `browsers/${repoEntry.name}/${ver}`;
                        activeDir = cand;
                        break outer;
                    }
                }
            }
        }
    }

    if (!activeDir || !activeRel || !fs.existsSync(path.join(activeDir, 'Camoufox.app'))) {
        throw new Error(`Camoufox browser kernel not found under ${cacheRoot}. Run "npm run setup:camoufox" first.`);
    }

    const dstVersionDir = path.join(bundledCamoufoxRoot, activeRel);
    const dstApp = path.join(dstVersionDir, 'Camoufox.app');
    fs.mkdirSync(dstVersionDir, { recursive: true });
    const srcApp = path.join(activeDir, 'Camoufox.app');
    if (process.platform === 'darwin') {
        execFileSync('/bin/cp', ['-R', srcApp, dstApp], { stdio: 'inherit' });
    } else {
        copyDir(srcApp, dstApp);
    }
    const srcVerJson = path.join(activeDir, 'version.json');
    if (fs.existsSync(srcVerJson)) {
        fs.copyFileSync(srcVerJson, path.join(dstVersionDir, 'version.json'));
    }
    purgeLegacyBundledAppExtensions(dstApp);
    const kernelCameraDir = path.join(repoRoot, 'camera', 'kernel');
    if (fs.existsSync(path.join(kernelCameraDir, 'bootstrap.sys.mjs'))) {
        installKernelCameraIntoApp(dstApp, kernelCameraDir);
    }
    if (process.platform === 'darwin') {
        const plistPath = path.join(dstApp, 'Contents', 'Info.plist');
        if (fs.existsSync(plistPath)) {
            for (const [key, val] of [
                ['CFBundleIdentifier', 'org.mozilla.camoufox'],
                ['CFBundleName', 'Camoufox'],
                ['CFBundleDisplayName', 'Camoufox']
            ]) {
                try {
                    execFileSync('/usr/libexec/PlistBuddy', ['-c', `Set :${key} ${val}`, plistPath], { stdio: 'pipe' });
                } catch {
                    try {
                        execFileSync('/usr/libexec/PlistBuddy', ['-c', `Add :${key} string ${val}`, plistPath], { stdio: 'pipe' });
                    } catch {}
                }
            }
        }
        if (fs.existsSync('/usr/bin/xattr')) {
            execFileSync('/usr/bin/xattr', ['-cr', dstApp], { stdio: 'pipe' });
        }
        if (!fs.existsSync('/usr/bin/codesign')) {
            throw new Error('[stage-resources] /usr/bin/codesign not found; cannot sign staged Camoufox.app.');
        }
        execFileSync('/usr/bin/codesign', ['--force', '--deep', '--sign', '-', dstApp], { stdio: 'pipe' });
        execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', dstApp], { stdio: 'pipe' });
    }
    fs.writeFileSync(path.join(bundledCamoufoxRoot, 'config.json'), JSON.stringify({ active_version: activeRel }, null, 2) + '\n');
    fs.writeFileSync(path.join(bundledCamoufoxRoot, '.0.5_FLAG'), '');

    const srcFpgen = path.join(cacheRoot, 'fpgen');
    if (fs.existsSync(srcFpgen)) {
        const dstFpgen = path.join(bundledCamoufoxRoot, 'fpgen');
        fs.mkdirSync(dstFpgen, { recursive: true });
        for (const entry of fs.readdirSync(srcFpgen, { withFileTypes: true })) {
            if (!entry.isFile() || entry.name === 'values.dat') continue;
            fs.copyFileSync(path.join(srcFpgen, entry.name), path.join(dstFpgen, entry.name));
        }
    }
    const srcGeoip = path.join(cacheRoot, 'geoip');
    if (fs.existsSync(srcGeoip)) {
        copyDir(srcGeoip, path.join(bundledCamoufoxRoot, 'geoip'));
    }
}

function copyFile(rel) {
    const src = path.join(repoRoot, rel);
    const dst = path.join(stageRoot, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
}

function runProductAllowlistStaging(plan, { dryRun = false, json = false } = {}) {
    if (dryRun) {
        if (json) {
            console.log(JSON.stringify(plan, null, 2));
        } else {
            console.log(`[stage-resources] DRY-RUN product=${plan.productId} -> ${plan.targetDirRel} (${plan.files.length} files)`);
        }
        return plan;
    }

    const targetRoot = plan.targetDir;
    const sidecars = plan.sidecars || { bundleNetd: true, bundleOfflineNode: true, bundleOfflineCamoufox: true };
    if (sidecars.bundleNetd) {
        linkXfrpcNetd({ repoRoot, vendorDir: path.join(desktopDir, 'vendor', 'netd') });
    }

    fs.rmSync(targetRoot, { recursive: true, force: true });
    fs.mkdirSync(targetRoot, { recursive: true });

    fs.writeFileSync(
        path.join(targetRoot, 'package.json'),
        JSON.stringify({
            name: `camoufox-${plan.productId}-runtime`,
            version: plan.manifestVersion || '1.0.0',
            private: true,
            type: 'module'
        }, null, 2) + '\n'
    );

    for (const { srcRel, dstRel } of plan.files) {
        const srcAbs = path.join(repoRoot, srcRel);
        const dstAbs = path.join(targetRoot, dstRel);
        fs.mkdirSync(path.dirname(dstAbs), { recursive: true });
        fs.copyFileSync(srcAbs, dstAbs);
    }

    // Verify configured runtimeEntry (and client-entry.mjs target cloud-client-server.mjs) are present
    const entryDstRel = plan.desktopEntryDst || mapRepoRelToStagedRel(toPosixPath(plan.desktopEntry), plan.productId);
    if (!fs.existsSync(path.join(targetRoot, entryDstRel))) {
        throw new Error(`[stage-resources] Staged product "${plan.productId}" is missing required desktopEntry: ${entryDstRel}`);
    }
    if (entryDstRel === 'desktop/client-entry.mjs') {
        const hasCloudClient = fs.existsSync(path.join(targetRoot, 'desktop', 'cloud-client-server.mjs'));
        const hasLocalServer = fs.existsSync(path.join(targetRoot, 'desktop', 'local-server.mjs'));
        if (!hasCloudClient && !hasLocalServer) {
            throw new Error(
                `[stage-resources] Staged product "${plan.productId}" includes desktop/client-entry.mjs without desktop/cloud-client-server.mjs or desktop/local-server.mjs.`
            );
        }
    }

    // Ship desktop/package.json so runtime version detection remains consistent
    const dstDesktopPkg = path.join(targetRoot, 'desktop', 'package.json');
    fs.mkdirSync(path.dirname(dstDesktopPkg), { recursive: true });
    fs.copyFileSync(path.join(desktopDir, 'package.json'), dstDesktopPkg);

    if (sidecars.bundleNetd) {
        stageVendoredNetdForRoot(targetRoot);
    }

    stageRuntimeNodeModulesForRoot(targetRoot, {
        includeCamoufox: sidecars.bundleOfflineCamoufox,
        includePlaywright: sidecars.bundleOfflineCamoufox,
        includePg: false
    });

    const bundleOffline = !['0', 'false'].includes(String(process.env.CAMOUFOX_BUNDLE_OFFLINE ?? '1').toLowerCase());
    if (bundleOffline && (sidecars.bundleOfflineNode || sidecars.bundleOfflineCamoufox)) {
        stageOfflineRuntimeForRoot(targetRoot, {
            bundleNode: sidecars.bundleOfflineNode,
            bundleCamoufox: sidecars.bundleOfflineCamoufox
        });
    }

    fs.writeFileSync(
        path.join(targetRoot, '.stage-meta.json'),
        JSON.stringify({
            schema: 1,
            product: plan.productId,
            version: plan.manifestVersion,
            desktopEntry: plan.desktopEntry,
            sidecars,
            stagedFiles: plan.files.length,
            stagedAt: new Date().toISOString()
        }, null, 2) + '\n'
    );

    normalizeStagedPermissions(targetRoot);
    const stagedProductApp = getStagedCamoufoxAppPath(targetRoot);
    if (process.platform === 'darwin' && stagedProductApp) {
        execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', stagedProductApp], { stdio: 'pipe' });
    }
    verifyStagedMachOMinos(targetRoot, getConfiguredMinSystemVersion());
    verifyStagedEsmImports(targetRoot);

    if (json) {
        console.log(JSON.stringify(plan, null, 2));
    } else {
        console.log(`Staged product runtime (${plan.productId}) -> ${targetRoot} (${plan.files.length} files)`);
    }
    return plan;
}

export function runStageResources(cliOpts = null) {
const opts = cliOpts || parseStageCliArgs();
const plan = planProductStaging({
    product: opts.product,
    useProductDir: opts.useProductDir
});

if (plan.mode === 'manifest-allowlist') {
    return runProductAllowlistStaging(plan, { dryRun: opts.dryRun, json: opts.json });
}
if (opts.dryRun) {
    if (opts.json) {
        console.log(JSON.stringify(plan, null, 2));
    } else {
        console.log(`[stage-resources] DRY-RUN product=${plan.productId} (legacy-studio) -> ${plan.targetDirRel}`);
    }
    return plan;
}

// Automatically compile (when stale) & link sibling xfrpc-ios native netd + plugins + nexus-doh
linkXfrpcNetd({ repoRoot, vendorDir: path.join(desktopDir, 'vendor', 'netd') });
packageGoogleQrSmsHelper({ repoRoot });

fs.rmSync(stageRoot, { recursive: true, force: true });
fs.mkdirSync(stageRoot, { recursive: true });

// Minimal ESM package marker so Node treats .js files as ES modules
let studioVersion = '1.1.0';
try {
    const desktopPkg = JSON.parse(fs.readFileSync(path.join(desktopDir, 'package.json'), 'utf8'));
    if (desktopPkg?.version) studioVersion = String(desktopPkg.version).trim();
} catch {
    // fallback to default
}
fs.writeFileSync(
    path.join(stageRoot, 'package.json'),
    JSON.stringify({ name: 'camoufox-studio-runtime', version: studioVersion, private: true, type: 'module' }, null, 2) + '\n'
);

// Backend bridge & built frontend (explicit core modules + auto-copy all top-level *.mjs / *.py + full shared/)
copyFile('desktop/telemetry.mjs');
copyFile('desktop/log-collector.mjs');
copyFile('shared/zstd-duplex-dict.mjs');
copyDir(fs.realpathSync(path.join(repoRoot, 'shared')), path.join(stageRoot, 'shared'));
for (const entry of fs.readdirSync(desktopDir, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    if (entry.name.startsWith('.') || entry.name.includes('.sync-')) continue;
    if (!/\.(mjs|py)$/i.test(entry.name)) continue;
    copyFile(`desktop/${entry.name}`);
}
const desktopCoreDir = path.join(desktopDir, 'core');
if (fs.existsSync(desktopCoreDir)) {
    copyDir(desktopCoreDir, path.join(stageRoot, 'desktop', 'core'));
}
copyDir(path.join(desktopDir, 'dist'), path.join(stageRoot, 'desktop', 'dist'));

// Ship the desktop package manifest. The standalone VPN1 upgrade tool and the
// patch installer read <suite>/desktop/package.json to determine the installed
// version; the runtime fallback (suite/package.json) is not enough for them.
fs.copyFileSync(path.join(desktopDir, 'package.json'), path.join(stageRoot, 'desktop', 'package.json'));

// Vendored xfrpc-ios (NexusEdge netd) native engine, nexus-doh & core plugins
const vendorNetd = path.join(desktopDir, 'vendor', 'netd');
if (fs.existsSync(vendorNetd)) {
    const stagedVendorNetd = path.join(stageRoot, 'desktop', 'vendor', 'netd');
    copyDir(vendorNetd, stagedVendorNetd);
    fs.chmodSync(stagedVendorNetd, 0o755);
    const stagedPlugins = path.join(stagedVendorNetd, 'plugins');
    if (fs.existsSync(stagedPlugins)) {
        fs.chmodSync(stagedPlugins, 0o755);
        for (const f of fs.readdirSync(stagedPlugins)) {
            if (f.endsWith('.dylib') || f.endsWith('.so')) {
                fs.chmodSync(path.join(stagedPlugins, f), 0o755);
            }
        }
    }
    for (const binName of ['netd', 'libnetd.dylib', 'libnetd.so', 'nexus-doh']) {
        const p = path.join(stagedVendorNetd, binName);
        if (fs.existsSync(p)) fs.chmodSync(p, 0o755);
    }
}

// Staged extensions (such as google-qr-sms-helper)
const vendorExtensions = path.join(desktopDir, 'vendor', 'extensions');
if (fs.existsSync(vendorExtensions)) {
    copyDir(vendorExtensions, path.join(stageRoot, 'desktop', 'vendor', 'extensions'));
}

// Pure Node.js Camoufox engine, L0 network transport layer, device presets, hardware SKU models, utils & diagnostics
copyDir(path.join(repoRoot, 'src', 'camoufox'), path.join(stageRoot, 'src', 'camoufox'));
const transportSrcDir = fs.existsSync(path.join(repoRoot, 'fingerprint', 'src', 'transport'))
    ? path.join(repoRoot, 'fingerprint', 'src', 'transport')
    : path.join(repoRoot, 'src', 'transport');
if (fs.existsSync(transportSrcDir)) {
    copyDir(fs.realpathSync(transportSrcDir), path.join(stageRoot, 'src', 'transport'));
}
copyDir(path.join(repoRoot, 'src', 'utils'), path.join(stageRoot, 'src', 'utils'));
for (const extId of ['google-antigravity', 'account-vault']) {
    const extSrcDir = path.join(repoRoot, 'extensions', extId);
    if (fs.existsSync(extSrcDir)) {
        copyDir(fs.realpathSync(extSrcDir), path.join(stageRoot, 'extensions', extId));
    }
}
// 摄像头接入模块：唯一口径是 suite/shared/camera-inject/*.mjs。
// 和客户端热更新补丁（publish-app-release → shared/camera-inject）、云端 tarball
// （publish-cloud-release → shared/camera-inject）保持同一路径，模块只会有一份真实副本；
// sources.json 是用户真实人像数据，打包时永不带上（由 app-updater 的安装布局归一负责生成别名）。
const CAMERA_INJECT_SOURCE_DIR = path.join(repoRoot, 'camera', 'inject');
const CAMERA_INJECT_CANONICAL_DIR = path.join(stageRoot, 'shared', 'camera-inject');
if (fs.existsSync(CAMERA_INJECT_SOURCE_DIR)) {
    fs.mkdirSync(CAMERA_INJECT_CANONICAL_DIR, { recursive: true });
    const stagedCameraModules = [];
    for (const entry of fs.readdirSync(CAMERA_INJECT_SOURCE_DIR, { withFileTypes: true })) {
        if (!entry.isFile() || entry.name === 'sources.json' || !/\.mjs$/i.test(entry.name)) continue;
        fs.copyFileSync(path.join(CAMERA_INJECT_SOURCE_DIR, entry.name), path.join(CAMERA_INJECT_CANONICAL_DIR, entry.name));
        stagedCameraModules.push(entry.name);
    }
    if (stagedCameraModules.length === 0) {
        throw new Error(`camera/inject has no .mjs modules to stage into ${CAMERA_INJECT_CANONICAL_DIR}`);
    }
    console.log(`[stage-resources] camera-inject: ${stagedCameraModules.length} module(s) -> suite/shared/camera-inject`);
}
copyFile('src/config.js');
copyFile('scripts/audit-adspower-profiles.js');
copyFile('scripts/ensure-camoufox-baseline.js');
copyFile('scripts/query-traffic-attribution.js');
copyFile('scripts/verify-camoufox-coherence.js');
copyFile('config/names.json');

// Stage exact runtime dependency closure (camoufox + playwright-core + dotenv) without dev bloat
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

const dstNodeModules = path.join(stageRoot, 'node_modules');
fs.mkdirSync(dstNodeModules, { recursive: true });
const stagedTopPackages = new Map();
const visitedSrcDirs = new Set();
const queue = [
    { name: 'camoufox', parentSrcDir: null, parentDstDir: null, required: true },
    { name: 'playwright-core', parentSrcDir: null, parentDstDir: null, required: true },
    { name: 'dotenv', parentSrcDir: null, parentDstDir: null, required: true },
    { name: 'pg', parentSrcDir: null, parentDstDir: null, required: false }
];

while (queue.length > 0) {
    const { name, parentSrcDir, parentDstDir, required } = queue.shift();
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
        // ignore unreadable package.json
    }
}

// ---------------------------------------------------------------------------
// Out-of-the-box standalone runtime assets (Node.js + Camoufox C++ browser + fpgen + GeoIP)
// Controlled by CAMOUFOX_BUNDLE_OFFLINE (defaults to enabled unless set to '0' / 'false').
// ---------------------------------------------------------------------------
const bundleOffline = !['0', 'false'].includes(String(process.env.CAMOUFOX_BUNDLE_OFFLINE ?? '1').toLowerCase());
if (bundleOffline) {
    // 1. Bundle Node.js binary so target machines don't need Node preinstalled
    const bundledNodeDst = path.join(stageRoot, 'runtime', 'node', 'bin', 'node');
    const nodeSrc = fs.realpathSync(process.execPath);
    fs.mkdirSync(path.dirname(bundledNodeDst), { recursive: true });
    fs.copyFileSync(nodeSrc, bundledNodeDst);
    fs.chmodSync(bundledNodeDst, 0o755);
    if (process.platform === 'darwin') {
        if (!fs.existsSync('/usr/bin/codesign')) {
            throw new Error('[stage-resources] /usr/bin/codesign not found; cannot sign bundled Node.js binary.');
        }
        try {
            execFileSync('/usr/bin/codesign', ['--force', '--sign', '-', bundledNodeDst], { stdio: 'pipe' });
            execFileSync('/usr/bin/codesign', ['--verify', '--strict', bundledNodeDst], { stdio: 'pipe' });
        } catch (err) {
            throw new Error(`[stage-resources] Bundled Node.js codesign failed: ${err?.message || err}`);
        }
    }
    console.log(`[stage-resources] Bundled Node.js runtime (${process.version}) -> ${bundledNodeDst}`);

    // 2. Bundle Camoufox C++ browser kernel, fpgen model, and GeoIP mmdb
    const cacheRoot = process.platform === 'darwin'
        ? path.join(os.homedir(), 'Library', 'Caches', 'camoufox')
        : path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache'), 'camoufox');
    const bundledCamoufoxRoot = path.join(stageRoot, 'runtime', 'camoufox');

    if (fs.existsSync(cacheRoot)) {
        let activeRel = null;
        try {
            const cfg = JSON.parse(fs.readFileSync(path.join(cacheRoot, 'config.json'), 'utf8'));
            if (cfg?.active_version) activeRel = cfg.active_version;
        } catch {}

        let activeDir = activeRel ? path.join(cacheRoot, activeRel) : null;
        if (!activeDir || !fs.existsSync(path.join(activeDir, 'Camoufox.app'))) {
            // Fallback: find newest version folder under browsers/
            const browsersRoot = path.join(cacheRoot, 'browsers');
            if (fs.existsSync(browsersRoot)) {
                outer: for (const repoEntry of fs.readdirSync(browsersRoot, { withFileTypes: true })) {
                    if (!repoEntry.isDirectory() || repoEntry.name.startsWith('.')) continue;
                    const repoDir = path.join(browsersRoot, repoEntry.name);
                    const versions = fs.readdirSync(repoDir, { withFileTypes: true })
                        .filter((d) => d.isDirectory())
                        .map((d) => d.name)
                        .sort()
                        .reverse();
                    for (const ver of versions) {
                        const cand = path.join(repoDir, ver);
                        if (fs.existsSync(path.join(cand, 'Camoufox.app'))) {
                            activeRel = `browsers/${repoEntry.name}/${ver}`;
                            activeDir = cand;
                            break outer;
                        }
                    }
                }
            }
        }

        if (activeDir && activeRel && fs.existsSync(path.join(activeDir, 'Camoufox.app'))) {
            const dstVersionDir = path.join(bundledCamoufoxRoot, activeRel);
            const dstApp = path.join(dstVersionDir, 'Camoufox.app');
            fs.mkdirSync(dstVersionDir, { recursive: true });
            const srcApp = path.join(activeDir, 'Camoufox.app');

            // Copy Camoufox.app preserving executable bits & internal structure via ditto/cp
            if (process.platform === 'darwin') {
                execFileSync('/bin/cp', ['-R', srcApp, dstApp], { stdio: 'inherit' });
            } else {
                copyDir(srcApp, dstApp);
            }

            // Copy version.json alongside Camoufox.app
            const srcVerJson = path.join(activeDir, 'version.json');
            if (fs.existsSync(srcVerJson)) {
                fs.copyFileSync(srcVerJson, path.join(dstVersionDir, 'version.json'));
            }

            // Clean any machine-specific symlinks, legacy app-global .xpi extensions (P0 #7),
            // or per-profile branding from bundled Camoufox.app BEFORE ad-hoc codesigning
            const purgedLegacyExts = purgeLegacyBundledAppExtensions(dstApp);
            if (purgedLegacyExts.length > 0) {
                console.log(`[stage-resources] Purged ${purgedLegacyExts.length} legacy app-global extension artifact(s) from staged Camoufox.app`);
            }
            const kernelCameraDir = path.join(repoRoot, 'camera', 'kernel');
            if (fs.existsSync(path.join(kernelCameraDir, 'bootstrap.sys.mjs'))) {
                const installed = installKernelCameraIntoApp(dstApp, kernelCameraDir);
                console.log(`[stage-resources] camera/kernel installed into staged Camoufox.app (changed=${installed.changed})`);
            }
            if (process.platform === 'darwin') {
                // Restore clean generic bundle metadata in Info.plist
                const plistPath = path.join(dstApp, 'Contents', 'Info.plist');
                if (fs.existsSync(plistPath)) {
                    for (const [key, val] of [
                        ['CFBundleIdentifier', 'org.mozilla.camoufox'],
                        ['CFBundleName', 'Camoufox'],
                        ['CFBundleDisplayName', 'Camoufox']
                    ]) {
                        try {
                            execFileSync('/usr/libexec/PlistBuddy', ['-c', `Set :${key} ${val}`, plistPath], { stdio: 'pipe' });
                        } catch {
                            try {
                                execFileSync('/usr/libexec/PlistBuddy', ['-c', `Add :${key} string ${val}`, plistPath], { stdio: 'pipe' });
                            } catch {}
                        }
                    }
                }

                // Remove stale xattrs and re-apply ad-hoc signature to Camoufox.app
                if (fs.existsSync('/usr/bin/xattr')) {
                    execFileSync('/usr/bin/xattr', ['-cr', dstApp], { stdio: 'pipe' });
                }
                if (!fs.existsSync('/usr/bin/codesign')) {
                    throw new Error('[stage-resources] /usr/bin/codesign not found; cannot sign staged Camoufox.app.');
                }
                try {
                    execFileSync('/usr/bin/codesign', ['--force', '--deep', '--sign', '-', dstApp], { stdio: 'pipe' });
                    execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', dstApp], { stdio: 'pipe' });
                } catch (err) {
                    throw new Error(`[stage-resources] Camoufox.app ad-hoc codesign failed: ${err?.message || err}`);
                }
            }

            fs.writeFileSync(
                path.join(bundledCamoufoxRoot, 'config.json'),
                JSON.stringify({ active_version: activeRel }, null, 2) + '\n'
            );
            fs.writeFileSync(path.join(bundledCamoufoxRoot, '.0.5_FLAG'), '');
            console.log(`[stage-resources] Bundled Camoufox browser kernel (${activeRel}) -> ${dstApp}`);
        } else {
            throw new Error(`Camoufox browser kernel not found under ${cacheRoot}. Run "npm run setup:camoufox" first.`);
        }

        // 3. Bundle fpgen model (compressed .zst files + .pinned-model; skip 200MB uncompressed values.dat since fpgen-js auto-decompresses it in <1s)
        const srcFpgen = path.join(cacheRoot, 'fpgen');
        if (fs.existsSync(srcFpgen)) {
            const dstFpgen = path.join(bundledCamoufoxRoot, 'fpgen');
            fs.mkdirSync(dstFpgen, { recursive: true });
            for (const entry of fs.readdirSync(srcFpgen, { withFileTypes: true })) {
                if (!entry.isFile()) continue;
                if (entry.name === 'values.dat') continue; // auto-decompressed from values.dat.zst on first run
                fs.copyFileSync(path.join(srcFpgen, entry.name), path.join(dstFpgen, entry.name));
            }
            console.log(`[stage-resources] Bundled fpgen model -> ${dstFpgen}`);
        }

        // 4. Bundle GeoIP database (mmdb + config.yml)
        const srcGeoip = path.join(cacheRoot, 'geoip');
        if (fs.existsSync(srcGeoip)) {
            const dstGeoip = path.join(bundledCamoufoxRoot, 'geoip');
            copyDir(srcGeoip, dstGeoip);
            console.log(`[stage-resources] Bundled GeoIP database -> ${dstGeoip}`);
        }
    } else {
        throw new Error(`Camoufox cache directory not found: ${cacheRoot}. Run "npm run setup:camoufox" first.`);
    }
}

// Normalize permissions across the entire staged runtime (0644 files, 0755 dirs/executables/Mach-Os)
normalizeStagedPermissions(stageRoot);

// Re-verify staged Camoufox.app signature after permission normalization (chmod only changes mode bits,
// but verifying after guarantees the staged bundle is sealed and untouched).
const stagedCamoufoxApp = getStagedCamoufoxAppPath(stageRoot);
if (process.platform === 'darwin' && stagedCamoufoxApp) {
    try {
        execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', stagedCamoufoxApp], { stdio: 'pipe' });
    } catch (err) {
        throw new Error(`[stage-resources] Staged Camoufox.app signature invalid after permission normalization: ${err?.message || err}`);
    }
}

// Verify every staged macOS Mach-O binary complies with tauri.conf.json minimumSystemVersion
verifyStagedMachOMinos(stageRoot, getConfiguredMinSystemVersion());

// Verify every static relative ESM import across desktop/, src/, shared/ exists inside stageRoot
verifyStagedEsmImports(stageRoot);

console.log(`Staged standalone runtime -> ${stageRoot}`);
}

const isDirectEntry = Boolean(process.argv[1]) && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isDirectEntry) {
    runStageResources();
}
