// SPDX-License-Identifier: AGPL-3.0-or-later
// Stages the minimal self-contained Camoufox Studio Node.js runtime into
// desktop/src-tauri/resources/suite/ for standalone macOS .app / .dmg packaging.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { linkXfrpcNetd } from './link-xfrpc-netd.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(desktopDir, '..');
const stageRoot = path.join(desktopDir, 'src-tauri', 'resources', 'suite');

// Automatically compile (when stale) & link sibling xfrpc-ios native netd + plugins + nexus-doh
linkXfrpcNetd({ repoRoot, vendorDir: path.join(desktopDir, 'vendor', 'netd') });

function copyDir(src, dst, { skipNodeModules = false, boundaryRoot = src } = {}) {
    fs.mkdirSync(dst, { recursive: true });
    const resolvedBoundary = fs.realpathSync(boundaryRoot);
    for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
        if (entry.name === '.DS_Store') continue;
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

function copyFile(rel) {
    const src = path.join(repoRoot, rel);
    const dst = path.join(stageRoot, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
}

fs.rmSync(stageRoot, { recursive: true, force: true });
fs.mkdirSync(stageRoot, { recursive: true });

// Minimal ESM package marker so Node treats .js files as ES modules
fs.writeFileSync(
    path.join(stageRoot, 'package.json'),
    JSON.stringify({ name: 'camoufox-studio-runtime', version: '1.1.0', private: true, type: 'module' }, null, 2) + '\n'
);

// Backend bridge & built frontend
copyFile('desktop/server.mjs');
copyFile('desktop/proxy-relay.mjs');
copyFile('desktop/netd-bridge.mjs');
copyFile('desktop/browser-branding.mjs');
copyFile('desktop/browser-hud.py');
copyDir(path.join(desktopDir, 'dist'), path.join(stageRoot, 'desktop', 'dist'));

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

// Pure Node.js Camoufox engine, device presets, hardware SKU models, utils & diagnostics
copyDir(path.join(repoRoot, 'src', 'camoufox'), path.join(stageRoot, 'src', 'camoufox'));
copyDir(path.join(repoRoot, 'src', 'utils'), path.join(stageRoot, 'src', 'utils'));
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
    { name: 'dotenv', parentSrcDir: null, parentDstDir: null, required: true }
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

console.log(`Staged standalone runtime -> ${stageRoot}`);
