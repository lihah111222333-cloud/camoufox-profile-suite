#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Synchronizes and atomically bumps product/desktop release versions across:
//   - products/<id>/product.manifest.json (when present)
//   - product desktop.tauriOverlay / desktop.tauriWindowsOverlay (when present)
//   - for platform-studio (default): desktop/package.json, src-tauri/tauri.conf.json,
//     src-tauri/Cargo.toml, plus tauri.client.conf.json / tauri.windows*.conf.json if containing `version`
//
// Usage:
//   node desktop/scripts/bump-version.mjs [patch|minor|major|X.Y.Z] [--product <id>] [--base-dir <dir>] [--repo-root <dir>] [--dry-run] [--quiet]
//   CAMOUFOX_SKIP_VERSION_BUMP=1  -> skip automatic bump
//   CAMOUFOX_RELEASE_BUMP=minor   -> override bump kind (default: patch)
//   CAMOUFOX_PRODUCT=<id>         -> default target product (default: platform-studio)

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const desktopDir = path.resolve(__dirname, '..');
const _parentOfDesktop = path.resolve(desktopDir, '..');
const _grandParentOfDesktop = path.resolve(desktopDir, '..', '..');
export const DEFAULT_REPO_ROOT = (
    !fs.existsSync(path.join(_parentOfDesktop, 'package.json')) &&
    fs.existsSync(path.join(_grandParentOfDesktop, 'package.json'))
) ? _grandParentOfDesktop : _parentOfDesktop;

export const DEFAULT_PRODUCT_ID = 'platform-studio';
export const PRODUCT_ID_RE = /^[a-z0-9][a-z0-9-]*$/;
export const PRODUCT_ALIASES = Object.freeze({
    admin: 'platform-studio',
    studio: 'platform-studio',
    unified: 'platform-studio',
    client: 'operator-client'
});

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)$/;

export function parseSemver(version) {
    const m = SEMVER_RE.exec(String(version || '').trim());
    if (!m) {
        throw new Error(`Invalid semantic version "${version}" (expected MAJOR.MINOR.PATCH)`);
    }
    return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]) };
}

export function computeNextVersion(currentVersion, bump = 'patch') {
    const mode = String(bump || 'patch').trim();
    if (SEMVER_RE.test(mode)) {
        return mode;
    }
    const { major, minor, patch } = parseSemver(currentVersion);
    if (mode === 'major') return `${major + 1}.0.0`;
    if (mode === 'minor') return `${major}.${minor + 1}.0`;
    if (mode === 'patch') return `${major}.${minor}.${patch + 1}`;
    throw new Error(`Unsupported version bump target "${bump}". Use patch, minor, major, or X.Y.Z.`);
}

function loadRegistryAliases(repoRoot) {
    const aliases = { ...PRODUCT_ALIASES };
    if (!repoRoot) return aliases;
    const registryPath = path.join(repoRoot, 'products', 'registry.json');
    if (!fs.existsSync(registryPath)) return aliases;
    try {
        const parsed = JSON.parse(fs.readFileSync(registryPath, 'utf8'));
        if (parsed && typeof parsed.aliases === 'object' && parsed.aliases !== null) {
            for (const [alias, target] of Object.entries(parsed.aliases)) {
                if (typeof alias === 'string' && typeof target === 'string' && alias.trim() && target.trim()) {
                    aliases[alias.trim().toLowerCase()] = target.trim().toLowerCase();
                }
            }
        }
    } catch {
        // Ignore malformed registry here; schema validator handles strict checks
    }
    return aliases;
}

export function resolveProductId(rawProduct, { repoRoot = DEFAULT_REPO_ROOT, env = process.env } = {}) {
    const candidate = String(
        rawProduct !== undefined && rawProduct !== null && String(rawProduct).trim() !== ''
            ? rawProduct
            : (env?.CAMOUFOX_PRODUCT || DEFAULT_PRODUCT_ID)
    ).trim().toLowerCase();
    const aliases = loadRegistryAliases(repoRoot);
    const resolved = aliases[candidate] || candidate;
    if (!PRODUCT_ID_RE.test(resolved)) {
        throw new Error(`Invalid product id "${rawProduct ?? candidate}" (expected lowercase alphanumeric/hyphen identifier).`);
    }
    return resolved;
}

function resolvePaths({ baseDesktopDir, repoRoot } = {}) {
    const hasExplicitBase = Boolean(baseDesktopDir && String(baseDesktopDir).trim());
    const hasExplicitRepo = Boolean(repoRoot && String(repoRoot).trim());

    if (hasExplicitRepo && hasExplicitBase) {
        return {
            repoRoot: path.resolve(repoRoot),
            baseDesktopDir: path.resolve(baseDesktopDir)
        };
    }
    if (hasExplicitRepo) {
        const resolvedRepo = path.resolve(repoRoot);
        const monoDesktop = path.join(resolvedRepo, 'fingerprint', 'desktop');
        const flatDesktop = path.join(resolvedRepo, 'desktop');
        const derivedBase = fs.existsSync(monoDesktop)
            ? monoDesktop
            : (fs.existsSync(flatDesktop) ? flatDesktop : monoDesktop);
        return { repoRoot: resolvedRepo, baseDesktopDir: derivedBase };
    }
    if (hasExplicitBase) {
        const resolvedBase = path.resolve(baseDesktopDir);
        if (resolvedBase === path.resolve(desktopDir)) {
            return { repoRoot: DEFAULT_REPO_ROOT, baseDesktopDir: resolvedBase };
        }
        const up1 = path.resolve(resolvedBase, '..');
        const up2 = path.resolve(resolvedBase, '..', '..');
        const derivedRepo = fs.existsSync(path.join(up2, 'products'))
            ? up2
            : (fs.existsSync(path.join(up1, 'products')) ? up1 : up2);
        return { repoRoot: derivedRepo, baseDesktopDir: resolvedBase };
    }
    return { repoRoot: DEFAULT_REPO_ROOT, baseDesktopDir: desktopDir };
}

function resolveOverlayPath(rawOverlay, { repoRoot, manifestDir, baseDesktopDir }) {
    if (!rawOverlay || typeof rawOverlay !== 'string' || !rawOverlay.trim()) return null;
    const trimmed = rawOverlay.trim();
    if (path.isAbsolute(trimmed)) return trimmed;
    const candidates = [
        path.resolve(repoRoot, trimmed),
        manifestDir ? path.resolve(manifestDir, trimmed) : null,
        baseDesktopDir ? path.resolve(baseDesktopDir, trimmed) : null
    ].filter(Boolean);
    for (const cand of candidates) {
        if (fs.existsSync(cand)) return cand;
    }
    return candidates[0] || null;
}

function planJsonVersionUpdate(filePath, nextVersion, { insertIfMissing = false } = {}) {
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(`Expected JSON object in ${filePath}`);
    }
    const hasVersion = Object.prototype.hasOwnProperty.call(parsed, 'version');
    if (!hasVersion && !insertIfMissing) {
        return null;
    }
    if (hasVersion && parsed.version === nextVersion) {
        return { filePath, original: raw, next: raw, changed: false };
    }
    let nextRaw;
    if (hasVersion) {
        const replaced = raw.replace(/("version"\s*:\s*")\d+\.\d+\.\d+(")/, `$1${nextVersion}$2`);
        if (replaced !== raw) {
            nextRaw = replaced;
        } else {
            parsed.version = nextVersion;
            nextRaw = JSON.stringify(parsed, null, 2) + '\n';
        }
    } else {
        parsed.version = nextVersion;
        nextRaw = JSON.stringify(parsed, null, 2) + '\n';
    }
    // Sanity-parse to ensure valid JSON before touching disk
    if (JSON.parse(nextRaw).version !== nextVersion) {
        throw new Error(`Could not update version in ${filePath}`);
    }
    return { filePath, original: raw, next: nextRaw, changed: nextRaw !== raw };
}

function planCargoVersionUpdate(cargoPath, nextVersion) {
    const raw = fs.readFileSync(cargoPath, 'utf8');
    // Only replace the [package] version line, never dependency versions
    const next = raw.replace(
        /(\[package\][\s\S]*?\nversion\s*=\s*")\d+\.\d+\.\d+(")/,
        `$1${nextVersion}$2`
    );
    if (next === raw && !/\[package\][\s\S]*?\nversion\s*=\s*"\d+\.\d+\.\d+"/.test(raw)) {
        throw new Error(`Could not locate [package] version in ${cargoPath}`);
    }
    return { filePath: cargoPath, original: raw, next, changed: next !== raw };
}

function writeFileAtomic(filePath, content) {
    const dir = path.dirname(filePath);
    const tmpPath = path.join(dir, `.${path.basename(filePath)}.bump-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.tmp`);
    fs.writeFileSync(tmpPath, content, 'utf8');
    try {
        fs.renameSync(tmpPath, filePath);
    } catch (err) {
        try { fs.rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
        throw err;
    }
}

function commitPlannedUpdates(plans, { dryRun = false } = {}) {
    if (dryRun) return;
    const written = [];
    try {
        for (const plan of plans) {
            if (!plan.changed) continue;
            writeFileAtomic(plan.filePath, plan.next);
            written.push(plan);
        }
    } catch (err) {
        // Best-effort rollback of already-written files if an unexpected I/O error occurs mid-batch
        for (const prev of written.reverse()) {
            try { writeFileAtomic(prev.filePath, prev.original); } catch { /* ignore */ }
        }
        throw err;
    }
}

export function readCurrentDesktopVersion(baseDesktopDir = desktopDir) {
    const pkg = JSON.parse(fs.readFileSync(path.join(baseDesktopDir, 'package.json'), 'utf8'));
    if (!SEMVER_RE.test(String(pkg.version || ''))) {
        throw new Error(`desktop/package.json has invalid version "${pkg.version}"`);
    }
    return pkg.version;
}

export function readCurrentProductVersion({
    product = DEFAULT_PRODUCT_ID,
    baseDesktopDir = null,
    repoRoot = null,
    env = process.env
} = {}) {
    const paths = resolvePaths({ baseDesktopDir, repoRoot });
    const productId = resolveProductId(product, { repoRoot: paths.repoRoot, env });
    const manifestPath = path.join(paths.repoRoot, 'products', productId, 'product.manifest.json');

    if (fs.existsSync(manifestPath)) {
        const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
        if (!SEMVER_RE.test(String(manifest?.version || ''))) {
            throw new Error(`${manifestPath} has invalid version "${manifest?.version}"`);
        }
        return manifest.version;
    }

    if (productId === DEFAULT_PRODUCT_ID) {
        return readCurrentDesktopVersion(paths.baseDesktopDir);
    }

    throw new Error(`Product manifest not found for "${productId}": ${manifestPath}`);
}

export function writeDesktopVersion(nextVersion, { baseDesktopDir = desktopDir, dryRun = false } = {}) {
    parseSemver(nextVersion);
    const pkgPath = path.join(baseDesktopDir, 'package.json');
    const tauriPath = path.join(baseDesktopDir, 'src-tauri', 'tauri.conf.json');
    const cargoPath = path.join(baseDesktopDir, 'src-tauri', 'Cargo.toml');

    const plans = [
        planJsonVersionUpdate(pkgPath, nextVersion, { insertIfMissing: false }),
        planJsonVersionUpdate(tauriPath, nextVersion, { insertIfMissing: false }),
        planCargoVersionUpdate(cargoPath, nextVersion)
    ];
    if (!plans[0]) throw new Error(`Could not update version in ${pkgPath}`);
    if (!plans[1]) throw new Error(`Could not update version in ${tauriPath}`);

    commitPlannedUpdates(plans, { dryRun });
    return { pkgPath, tauriPath, cargoPath };
}

export function writeProductVersion(nextVersion, {
    product = DEFAULT_PRODUCT_ID,
    baseDesktopDir = null,
    repoRoot = null,
    dryRun = false,
    env = process.env
} = {}) {
    parseSemver(nextVersion);
    const paths = resolvePaths({ baseDesktopDir, repoRoot });
    const productId = resolveProductId(product, { repoRoot: paths.repoRoot, env });
    const manifestPath = path.join(paths.repoRoot, 'products', productId, 'product.manifest.json');

    const plans = [];
    const seenPaths = new Set();
    const pushPlan = (plan) => {
        if (!plan) return;
        const key = path.resolve(plan.filePath);
        if (seenPaths.has(key)) return;
        seenPaths.add(key);
        plans.push(plan);
    };

    let manifest = null;
    if (fs.existsSync(manifestPath)) {
        manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
        pushPlan(planJsonVersionUpdate(manifestPath, nextVersion, { insertIfMissing: true }));

        const manifestDir = path.dirname(manifestPath);
        const desktopCfg = manifest?.desktop;
        if (desktopCfg && typeof desktopCfg === 'object') {
            const primaryOverlay = resolveOverlayPath(desktopCfg.tauriOverlay, {
                repoRoot: paths.repoRoot,
                manifestDir,
                baseDesktopDir: paths.baseDesktopDir
            });
            if (primaryOverlay && fs.existsSync(primaryOverlay)) {
                pushPlan(planJsonVersionUpdate(primaryOverlay, nextVersion, { insertIfMissing: true }));
            }

            const winOverlayRaw = desktopCfg.tauriWindowsOverlay || desktopCfg.windowsOverlay;
            const winOverlay = resolveOverlayPath(winOverlayRaw, {
                repoRoot: paths.repoRoot,
                manifestDir,
                baseDesktopDir: paths.baseDesktopDir
            });
            if (winOverlay && fs.existsSync(winOverlay)) {
                pushPlan(planJsonVersionUpdate(winOverlay, nextVersion, { insertIfMissing: false }));
            }
        }
    } else if (productId !== DEFAULT_PRODUCT_ID) {
        throw new Error(`Product manifest not found for "${productId}": ${manifestPath}`);
    }

    let desktopFiles = null;
    if (productId === DEFAULT_PRODUCT_ID) {
        const pkgPath = path.join(paths.baseDesktopDir, 'package.json');
        const tauriDir = path.join(paths.baseDesktopDir, 'src-tauri');
        const tauriPath = path.join(tauriDir, 'tauri.conf.json');
        const cargoPath = path.join(tauriDir, 'Cargo.toml');

        if (fs.existsSync(pkgPath) || !manifest) {
            const pkgPlan = planJsonVersionUpdate(pkgPath, nextVersion, { insertIfMissing: false });
            if (!pkgPlan) throw new Error(`Could not update version in ${pkgPath}`);
            pushPlan(pkgPlan);

            const tauriPlan = planJsonVersionUpdate(tauriPath, nextVersion, { insertIfMissing: false });
            if (!tauriPlan) throw new Error(`Could not update version in ${tauriPath}`);
            pushPlan(tauriPlan);

            pushPlan(planCargoVersionUpdate(cargoPath, nextVersion));
            desktopFiles = { pkgPath, tauriPath, cargoPath };

            // Also sync tauri.client.conf.json and tauri.windows*.conf.json if they declare a `version` field
            if (fs.existsSync(tauriDir)) {
                const extraNames = fs.readdirSync(tauriDir)
                    .filter((name) => name === 'tauri.client.conf.json' || /^tauri\.windows.*\.conf\.json$/.test(name))
                    .sort();
                for (const name of extraNames) {
                    const extraPath = path.join(tauriDir, name);
                    if (fs.statSync(extraPath).isFile()) {
                        pushPlan(planJsonVersionUpdate(extraPath, nextVersion, { insertIfMissing: false }));
                    }
                }
            }
        }
    }

    // Atomic commit: all files were validated and planned above before writing anything
    commitPlannedUpdates(plans, { dryRun });

    return {
        product: productId,
        manifestPath: manifest ? manifestPath : null,
        updatedFiles: plans.filter((p) => p.changed).map((p) => p.filePath),
        touchedFiles: plans.map((p) => p.filePath),
        ...(desktopFiles || {})
    };
}

export function bumpProductVersion({
    product = DEFAULT_PRODUCT_ID,
    bump = process.env.CAMOUFOX_RELEASE_BUMP || 'patch',
    dryRun = false,
    quiet = false,
    baseDesktopDir = null,
    repoRoot = null,
    env = process.env
} = {}) {
    const paths = resolvePaths({ baseDesktopDir, repoRoot });
    const productId = resolveProductId(product, { repoRoot: paths.repoRoot, env });
    const previous = readCurrentProductVersion({
        product: productId,
        baseDesktopDir: paths.baseDesktopDir,
        repoRoot: paths.repoRoot,
        env
    });

    if (['1', 'true'].includes(String(env?.CAMOUFOX_SKIP_VERSION_BUMP || '').toLowerCase())) {
        if (!quiet) {
            console.log(`[bump-version] Skipped via CAMOUFOX_SKIP_VERSION_BUMP (keeping ${previous}).`);
        }
        return { skipped: true, product: productId, previous, next: previous, updatedFiles: [] };
    }

    const next = computeNextVersion(previous, bump);
    const writeResult = writeProductVersion(next, {
        product: productId,
        baseDesktopDir: paths.baseDesktopDir,
        repoRoot: paths.repoRoot,
        dryRun,
        env
    });

    if (!quiet) {
        const tag = dryRun ? ' (dry-run)' : '';
        const label = productId === DEFAULT_PRODUCT_ID ? 'Camoufox Studio' : `Product ${productId}`;
        console.log(`[bump-version] ${label} version: ${previous} -> ${next}${tag}`);
    }
    return {
        skipped: false,
        product: productId,
        previous,
        next,
        updatedFiles: writeResult.updatedFiles,
        touchedFiles: writeResult.touchedFiles
    };
}

export function bumpDesktopVersion({
    bump = process.env.CAMOUFOX_RELEASE_BUMP || 'patch',
    dryRun = false,
    quiet = false,
    baseDesktopDir = desktopDir,
    repoRoot = null,
    product = DEFAULT_PRODUCT_ID,
    env = process.env
} = {}) {
    return bumpProductVersion({
        product,
        bump,
        dryRun,
        quiet,
        baseDesktopDir,
        repoRoot,
        env
    });
}

export function parseBumpCliArgs(argv = process.argv.slice(2), env = process.env) {
    const opts = {
        bump: null,
        product: env?.CAMOUFOX_PRODUCT || DEFAULT_PRODUCT_ID,
        baseDesktopDir: null,
        repoRoot: null,
        dryRun: false,
        quiet: false
    };
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (a === '--dry-run') {
            opts.dryRun = true;
        } else if (a === '--quiet') {
            opts.quiet = true;
        } else if (a === '--product' && argv[i + 1]) {
            opts.product = argv[++i];
        } else if (a.startsWith('--product=')) {
            opts.product = a.slice('--product='.length);
        } else if (a === '--base-dir' && argv[i + 1]) {
            opts.baseDesktopDir = argv[++i];
        } else if (a.startsWith('--base-dir=')) {
            opts.baseDesktopDir = a.slice('--base-dir='.length);
        } else if (a === '--repo-root' && argv[i + 1]) {
            opts.repoRoot = argv[++i];
        } else if (a.startsWith('--repo-root=')) {
            opts.repoRoot = a.slice('--repo-root='.length);
        } else if (!a.startsWith('--') && opts.bump === null) {
            opts.bump = a;
        }
    }
    if (!opts.bump) {
        opts.bump = env?.CAMOUFOX_RELEASE_BUMP || 'patch';
    }
    return opts;
}

const isMain = Boolean(process.argv[1]) && (() => {
    try {
        return fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);
    } catch {
        return path.resolve(process.argv[1]) === __filename;
    }
})();
if (isMain) {
    try {
        const opts = parseBumpCliArgs(process.argv.slice(2));
        bumpProductVersion(opts);
    } catch (err) {
        console.error(`[bump-version] ${err?.message || err}`);
        process.exit(1);
    }
}
