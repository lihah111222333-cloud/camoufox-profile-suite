#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Project-specific Lightweight SDK Packager (`npm-sdk` target).
//
// Packages a project's dedicated thin SDK (`extensions/<biz>/sdk/**`) together with
// the zero-dependency shared core (`fingerprint/shared/sdk-core/**`) into an isolated,
// symlink-free deterministic `.tgz` npm tarball with zero external runtime dependencies,
// and enforces the L4 product security gate (G1 + G3 + G4 isolated import probe) by default.
//
// Usage:
//   node ops/scripts/pack-sdk.mjs --product <sdk-pool-platform|sdk-promo> [--out <dir-or-tgz>] [--skip-gate] [--json]

import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
    loadProductManifest,
    readCoreVersion,
    resolveProductId
} from './product-manifest.mjs';
import {
    matchGlob,
    runProductSecurityGate
} from './product-security-gate.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');
export const REPO_ROOT = (
    !fs.existsSync(path.join(_oneUp, 'package.json'))
    && fs.existsSync(path.join(_twoUp, 'package.json'))
) ? _twoUp : _oneUp;

const TEXT_REWRITE_EXTS = new Set(['.mjs', '.js', '.cjs', '.mts', '.cts', '.ts', '.d.mts', '.d.ts']);

// ---------------------------------------------------------------------------
// Pure helpers (exported for unit tests)
// ---------------------------------------------------------------------------

export function parsePackSdkArgs(argv = process.argv.slice(2)) {
    const opts = {
        product: '',
        manifestPath: '',
        outPath: '',
        repoRoot: REPO_ROOT,
        skipGate: false,
        json: false,
        help: false
    };
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (a === '--product' && argv[i + 1]) opts.product = argv[++i].trim();
        else if (a.startsWith('--product=')) opts.product = a.slice('--product='.length).trim();
        else if (a === '--manifest' && argv[i + 1]) opts.manifestPath = argv[++i].trim();
        else if (a.startsWith('--manifest=')) opts.manifestPath = a.slice('--manifest='.length).trim();
        else if (a === '--out' && argv[i + 1]) opts.outPath = argv[++i].trim();
        else if (a.startsWith('--out=')) opts.outPath = a.slice('--out='.length).trim();
        else if (a === '--repo-root' && argv[i + 1]) opts.repoRoot = path.resolve(argv[++i]);
        else if (a.startsWith('--repo-root=')) opts.repoRoot = path.resolve(a.slice('--repo-root='.length));
        else if (a === '--skip-gate') opts.skipGate = true;
        else if (a === '--json') opts.json = true;
        else if (a === '--help' || a === '-h') opts.help = true;
    }
    return opts;
}

export function sanitizeNpmTarballName(npmPackageName, version) {
    const pkg = String(npmPackageName || '').trim();
    const ver = String(version || '0.0.0').trim();
    if (!pkg) {
        throw new Error('npmPackageName is required to compute tarball filename');
    }
    // Standard npm pack convention: @scope/name -> scope-name-<version>.tgz
    const base = pkg.replace(/^@/, '').replace(/\//g, '-').replace(/[^a-zA-Z0-9._-]/g, '-');
    return `${base}-${ver}.tgz`;
}

export function rewriteSdkCoreImportPaths(sourceCode, dstRelInPackage = 'ext/index.mjs') {
    const normDst = String(dstRelInPackage || 'ext/index.mjs').replace(/\\/g, '/').replace(/^\/+/, '');
    const fromDir = path.posix.dirname(normDst);
    const rewriteSpec = (spec) => {
        const m = /^(?:\.\.\/)+(?:fingerprint\/)?shared\/sdk-core(?:\/(.*))?$/.exec(spec);
        if (!m) return spec;
        const sub = m[1] ? m[1].replace(/^\/+/, '') : 'index.mjs';
        let rel = path.posix.relative(fromDir, `sdk-core/${sub}`);
        if (!rel.startsWith('.')) rel = `./${rel}`;
        return rel;
    };

    return String(sourceCode)
        .replace(
            /(\bfrom\s*['"])([^'"\n]+)(['"])/g,
            (_full, pre, spec, post) => `${pre}${rewriteSpec(spec)}${post}`
        )
        .replace(
            /(\bimport\s*\(\s*['"])([^'"\n]+)(['"]\s*\))/g,
            (_full, pre, spec, post) => `${pre}${rewriteSpec(spec)}${post}`
        )
        .replace(
            /(\bimport\s+['"])([^'"\n]+)(['"])/g,
            (_full, pre, spec, post) => `${pre}${rewriteSpec(spec)}${post}`
        );
}

export function buildSdkPackageJson(manifest, { coreVersion = null } = {}) {
    if (!manifest || typeof manifest !== 'object') {
        throw new Error('buildSdkPackageJson requires a valid product manifest');
    }
    const pkgName = String(manifest.npmPackageName || '').trim();
    if (!pkgName) {
        throw new Error(`Product "${manifest.id}" manifest is missing npmPackageName`);
    }
    return {
        name: pkgName,
        version: String(manifest.version || '1.0.0').trim(),
        description: String(manifest.description || manifest.displayName || pkgName).trim(),
        type: 'module',
        main: './index.mjs',
        exports: {
            '.': './index.mjs',
            './core': './sdk-core/index.mjs',
            './client': './sdk-core/client.mjs',
            './embed': './sdk-core/embed.mjs'
        },
        files: [
            'index.mjs',
            'sdk-core/',
            'ext/',
            '.sdk-meta.json'
        ],
        sideEffects: false,
        engines: {
            node: '>=20'
        },
        dependencies: {},
        camoufoxProduct: {
            id: manifest.id,
            coreVersion: coreVersion || null,
            executionPolicy: manifest.executionPolicy || 'cloud_only'
        }
    };
}

function readGitShaSafe(repoRoot) {
    try {
        return execFileSync('git', ['rev-parse', '--short=12', 'HEAD'], {
            cwd: repoRoot,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore']
        }).trim() || null;
    } catch {
        return null;
    }
}

function walkRegularFilesSorted(rootDir, currentDir = rootDir, acc = []) {
    if (!fs.existsSync(currentDir)) return acc;
    const entries = fs.readdirSync(currentDir, { withFileTypes: true })
        .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
        const full = path.join(currentDir, ent.name);
        const rel = path.relative(rootDir, full).replace(/\\/g, '/');
        const lstat = fs.lstatSync(full);
        if (lstat.isSymbolicLink()) {
            throw new Error(`Symlink forbidden inside SDK source directory: ${full}`);
        }
        if (lstat.isDirectory()) {
            if (ent.name === 'node_modules' || ent.name === '.git') continue;
            walkRegularFilesSorted(rootDir, full, acc);
        } else if (lstat.isFile()) {
            if (ent.name === '.DS_Store' || ent.name.endsWith('.map')) continue;
            acc.push({ rel, full });
        }
    }
    return acc;
}

function isExcludedByManifest(repoRelPath, excludeGlobs = []) {
    for (const glob of excludeGlobs) {
        if (matchGlob(repoRelPath, glob)) return true;
    }
    return false;
}

function resolveSdkExtensionDir(repoRoot, manifest) {
    const rawSdkEntry = String(manifest?.packaging?.sdkEntry || '').trim().replace(/\\/g, '/').replace(/^\/+/, '');
    if (rawSdkEntry) {
        const entryAbs = path.resolve(repoRoot, rawSdkEntry);
        const resolvedRoot = path.resolve(repoRoot);
        if (!entryAbs.startsWith(resolvedRoot + path.sep)) {
            throw new Error(`packaging.sdkEntry escapes repoRoot: ${rawSdkEntry}`);
        }
        if (!fs.existsSync(entryAbs) || !fs.statSync(entryAbs).isFile()) {
            throw new Error(`packaging.sdkEntry not found: ${rawSdkEntry}`);
        }
        return {
            sdkExtDir: path.dirname(entryAbs),
            entryFileName: path.basename(entryAbs)
        };
    }

    const exts = Array.isArray(manifest?.extensions) ? manifest.extensions : [];
    if (exts.length !== 1) {
        throw new Error(
            `npm-sdk product "${manifest?.id}" must declare packaging.sdkEntry or exactly 1 extension (found ${exts.length})`
        );
    }
    const sdkExtDir = path.join(repoRoot, 'extensions', exts[0], 'sdk');
    const entryAbs = path.join(sdkExtDir, 'index.mjs');
    if (!fs.existsSync(entryAbs) || !fs.statSync(entryAbs).isFile()) {
        throw new Error(`SDK entry not found for extension "${exts[0]}": ${path.relative(repoRoot, entryAbs)}`);
    }
    return {
        sdkExtDir,
        entryFileName: 'index.mjs'
    };
}

function resolveOutputTarballPath(outPath, repoRoot, filename) {
    if (!outPath) {
        return path.join(repoRoot, 'dist', 'sdk', filename);
    }
    const resolved = path.resolve(outPath);
    const lower = resolved.toLowerCase();
    if (lower.endsWith('.tgz') || lower.endsWith('.tar.gz')) {
        return resolved;
    }
    return path.join(resolved, filename);
}

// ---------------------------------------------------------------------------
// Main Packager
// ---------------------------------------------------------------------------

export async function packSdkProduct({
    product = '',
    manifestPath = '',
    outPath = '',
    skipGate = false,
    repoRoot = REPO_ROOT
} = {}) {
    const resolvedRepo = path.resolve(repoRoot);
    let manifest;
    let canonicalId;
    if (manifestPath && String(manifestPath).trim()) {
        manifest = JSON.parse(fs.readFileSync(path.resolve(manifestPath), 'utf8'));
        canonicalId = String(manifest?.id || product || '').trim();
    } else {
        if (!product || !String(product).trim()) {
            throw new Error('packSdkProduct requires --product <id> or --manifest <path>');
        }
        canonicalId = resolveProductId(product, { repoRoot: resolvedRepo });
        manifest = loadProductManifest(canonicalId, { repoRoot: resolvedRepo });
    }

    if (!Array.isArray(manifest?.targets) || !manifest.targets.includes('npm-sdk')) {
        throw new Error(
            `Product "${canonicalId}" does not declare target "npm-sdk" (targets: [${(manifest?.targets || []).join(', ')}])`
        );
    }

    const npmPackageName = String(manifest.npmPackageName || '').trim();
    if (!npmPackageName) {
        throw new Error(`Product "${canonicalId}" manifest is missing required npmPackageName`);
    }

    const sdkCoreDir = path.join(resolvedRepo, 'fingerprint', 'shared', 'sdk-core');
    if (!fs.existsSync(sdkCoreDir) || !fs.statSync(sdkCoreDir).isDirectory()) {
        throw new Error(`Shared sdk-core directory not found: ${path.relative(resolvedRepo, sdkCoreDir)}`);
    }
    const { sdkExtDir, entryFileName } = resolveSdkExtensionDir(resolvedRepo, manifest);
    const excludeGlobs = Array.isArray(manifest.packaging?.exclude) ? manifest.packaging.exclude : [];

    const coreFiles = walkRegularFilesSorted(sdkCoreDir).filter((f) => {
        const repoRel = path.relative(resolvedRepo, f.full).replace(/\\/g, '/');
        return !isExcludedByManifest(repoRel, excludeGlobs);
    });
    const extFiles = walkRegularFilesSorted(sdkExtDir).filter((f) => {
        const repoRel = path.relative(resolvedRepo, f.full).replace(/\\/g, '/');
        return !isExcludedByManifest(repoRel, excludeGlobs);
    });

    if (coreFiles.length === 0) {
        throw new Error(`No files found in shared sdk-core directory: ${sdkCoreDir}`);
    }
    if (extFiles.length === 0) {
        throw new Error(`No files found in project SDK directory: ${sdkExtDir}`);
    }

    const version = String(manifest.version || '1.0.0').trim();
    const coreVersion = readCoreVersion(resolvedRepo) || null;
    const filename = sanitizeNpmTarballName(npmPackageName, version);
    const finalTarPath = resolveOutputTarballPath(outPath, resolvedRepo, filename);

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), `cfx-pack-sdk-${canonicalId}-`));
    const stageRoot = path.join(tmpRoot, 'stage');
    const pkgDir = path.join(stageRoot, 'package');
    const listFile = path.join(tmpRoot, 'files.txt');

    try {
        fs.mkdirSync(path.join(pkgDir, 'sdk-core'), { recursive: true });
        fs.mkdirSync(path.join(pkgDir, 'ext'), { recursive: true });

        // 1. Copy fingerprint/shared/sdk-core/** -> package/sdk-core/**
        for (const f of coreFiles) {
            const dstAbs = path.join(pkgDir, 'sdk-core', f.rel);
            fs.mkdirSync(path.dirname(dstAbs), { recursive: true });
            fs.copyFileSync(f.full, dstAbs);
        }

        // 2. Copy extensions/<biz>/sdk/** -> package/ext/** with rewritten sdk-core imports
        let entryHasDefaultExport = false;
        for (const f of extFiles) {
            const dstRelInPkg = `ext/${f.rel}`;
            const dstAbs = path.join(pkgDir, dstRelInPkg);
            fs.mkdirSync(path.dirname(dstAbs), { recursive: true });
            const ext = path.extname(f.rel).toLowerCase();
            if (TEXT_REWRITE_EXTS.has(ext)) {
                const raw = fs.readFileSync(f.full, 'utf8');
                const rewritten = rewriteSdkCoreImportPaths(raw, dstRelInPkg);
                if (f.rel === entryFileName && /\bexport\s+default\b/.test(rewritten)) {
                    entryHasDefaultExport = true;
                }
                fs.writeFileSync(dstAbs, rewritten, 'utf8');
            } else {
                fs.copyFileSync(f.full, dstAbs);
            }
        }

        // 3. Generate clean package/index.mjs re-exporting ./ext/<entryFileName>
        const indexLines = [
            `// SPDX-License-Identifier: AGPL-3.0-or-later`,
            `// Auto-generated entrypoint for ${npmPackageName} (${canonicalId} v${version})`,
            `export * from './ext/${entryFileName}';`
        ];
        if (entryHasDefaultExport) {
            indexLines.push(`export { default } from './ext/${entryFileName}';`);
        }
        fs.writeFileSync(path.join(pkgDir, 'index.mjs'), `${indexLines.join('\n')}\n`, 'utf8');

        // 4. Generate clean package/package.json (zero external runtime dependencies)
        const pkgJson = buildSdkPackageJson(manifest, { coreVersion });
        fs.writeFileSync(path.join(pkgDir, 'package.json'), `${JSON.stringify(pkgJson, null, 2)}\n`, 'utf8');

        // 5. Generate package/.sdk-meta.json
        const stagedFilesBeforeMeta = walkRegularFilesSorted(stageRoot).map((f) => f.rel);
        const sdkMeta = {
            schema: 1,
            product: canonicalId,
            npmPackageName,
            version,
            coreVersion,
            executionPolicy: manifest.executionPolicy || 'cloud_only',
            extensions: Array.isArray(manifest.extensions) ? [...manifest.extensions] : [],
            gitSha: readGitShaSafe(resolvedRepo),
            builtAt: new Date().toISOString(),
            fileCount: stagedFilesBeforeMeta.length + 1
        };
        fs.writeFileSync(path.join(pkgDir, '.sdk-meta.json'), `${JSON.stringify(sdkMeta, null, 2)}\n`, 'utf8');

        // 6. Pack deterministic symlink-free .tgz
        const allFiles = walkRegularFilesSorted(stageRoot).map((f) => f.rel).sort();
        fs.mkdirSync(path.dirname(finalTarPath), { recursive: true });
        fs.writeFileSync(listFile, `${allFiles.join('\n')}\n`, 'utf8');
        execFileSync(
            'tar',
            ['-czf', finalTarPath, '-C', stageRoot, '-T', listFile],
            {
                env: { ...process.env, COPYFILE_DISABLE: '1' },
                stdio: ['ignore', 'pipe', 'pipe']
            }
        );

        const buf = fs.readFileSync(finalTarPath);
        const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
        const sha512Buf = crypto.createHash('sha512').update(buf).digest();
        const sha512 = sha512Buf.toString('hex');
        const integrity = `sha512-${sha512Buf.toString('base64')}`;

        // 7. Enforce L4 Product Security Gate (G1 + G3 + G4 isolated import probe) by default
        let gateReport = null;
        if (!skipGate) {
            gateReport = await runProductSecurityGate({
                product: canonicalId,
                manifest,
                artifactPath: finalTarPath,
                probe: true,
                repoRoot: resolvedRepo
            });
            if (!gateReport.passed) {
                try { fs.rmSync(finalTarPath, { force: true }); } catch { /* ignore */ }
                const failedSummary = (gateReport.gates || [])
                    .filter((g) => !g.passed)
                    .map((g) => `${g.gateId}: ${g.culprit?.summary || g.actual}`)
                    .join(' | ');
                throw new Error(`Product security gate blocked SDK tarball for "${canonicalId}": ${failedSummary}`);
            }
        }

        return {
            ok: true,
            product: canonicalId,
            npmPackageName,
            version,
            filename: path.basename(finalTarPath),
            tarballPath: finalTarPath,
            size: buf.length,
            sha256,
            sha512,
            integrity,
            fileCount: allFiles.length,
            files: allFiles,
            sdkMeta,
            gateReport
        };
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
}

export function formatPackSdkSummary(result) {
    const lines = [
        `[pack-sdk] Packaged ${result.npmPackageName}@${result.version} (${result.product})`,
        `  Artifact : ${result.tarballPath} (${(result.size / 1024).toFixed(1)} KB, ${result.fileCount} files)`,
        `  SHA-256  : ${result.sha256}`,
        `  Integrity: ${result.integrity}`
    ];
    if (result.gateReport) {
        lines.push(`  L4 Gate  : ${result.gateReport.passed ? 'PASS' : 'FAIL'} (${result.gateReport.passedCount}/${result.gateReport.totalCount})`);
        for (const g of result.gateReport.gates || []) {
            const tag = g.skipped ? 'SKIP' : (g.passed ? 'PASS' : 'FAIL');
            lines.push(`    [${tag}] ${g.gateId}: ${g.culprit?.summary || g.actual}`);
        }
    } else {
        lines.push('  L4 Gate  : SKIPPED (--skip-gate)');
    }
    return lines.join('\n');
}

const isMain = Boolean(process.argv[1]) && (() => {
    try {
        return fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);
    } catch {
        return path.resolve(process.argv[1]) === __filename;
    }
})();

if (isMain) {
    (async () => {
        const opts = parsePackSdkArgs(process.argv.slice(2));
        if (opts.help || (!opts.product && !opts.manifestPath)) {
            console.log(`Usage:
  node ops/scripts/pack-sdk.mjs --product <sdk-pool-platform|sdk-promo> [--out <dir-or-tgz>] [--skip-gate] [--json]
`);
            process.exit(opts.help ? 0 : 1);
        }
        const result = await packSdkProduct(opts);
        if (opts.json) {
            console.log(JSON.stringify(result, null, 2));
        } else {
            console.log(formatPackSdkSummary(result));
        }
    })().catch((err) => {
        console.error(`[pack-sdk] ERROR: ${err?.message || err}`);
        process.exit(1);
    });
}
