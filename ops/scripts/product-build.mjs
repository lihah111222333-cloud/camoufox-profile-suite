#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Unified Product Build Orchestrator for Camoufox Browser Base.
//
// Reads `products/<id>/product.manifest.json`, validates target/platform compatibility,
// plans the exact multi-step pipeline respecting AGENTS.md §1 (all UI builds, cloud/SDK
// packaging, Windows cross-compiles, and L4 security gates execute on TP5 via remote-ops;
// only native macOS .app/.dmg assembly runs locally on macOS with CAMOUFOX_SKIP_UI_BUILD=1),
// and executes steps sequentially (or prints the exact plan under `--dry-run`).
//
// Usage:
//   node ops/scripts/product-build.mjs --product <id> [--target tp5|custom] [--platform cloud|sdk|macos|windows] [--bump patch|minor|major|X.Y.Z] [--out <path>] [--skip-gate] [--dry-run] [--json]

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
    loadProductManifest,
    resolveProductId
} from './product-manifest.mjs';
import { sanitizeNpmTarballName } from './pack-sdk.mjs';
import { computeNextVersion } from '../../fingerprint/desktop/scripts/bump-version.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');
export const REPO_ROOT = (
    !fs.existsSync(path.join(_oneUp, 'package.json'))
    && fs.existsSync(path.join(_twoUp, 'package.json'))
) ? _twoUp : _oneUp;

export const VALID_PLATFORMS = Object.freeze(['cloud', 'sdk', 'macos', 'windows']);
const VALID_BUMP_RE = /^(?:patch|minor|major|\d+\.\d+\.\d+)$/;
const VALID_TARGET_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/i;

const TARGET_TO_PLATFORM = Object.freeze({
    'cloud-bundle': 'cloud',
    'npm-sdk': 'sdk',
    'macos-dmg': 'macos',
    'desktop-macos': 'macos',
    'windows-nsis': 'windows',
    'desktop-windows': 'windows'
});

// ---------------------------------------------------------------------------
// Pure parsing & planning helpers (exported for unit tests)
// ---------------------------------------------------------------------------

export function parseProductBuildArgs(argv = process.argv.slice(2)) {
    const opts = {
        product: '',
        target: 'tp5',
        platform: '',
        bump: '',
        out: '',
        repoRoot: REPO_ROOT,
        skipGate: false,
        dryRun: false,
        json: false,
        help: false
    };
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (a === '--product' && argv[i + 1]) opts.product = argv[++i].trim();
        else if (a.startsWith('--product=')) opts.product = a.slice('--product='.length).trim();
        else if ((a === '--target' || a === '--tag') && argv[i + 1]) opts.target = argv[++i].trim();
        else if (a.startsWith('--target=')) opts.target = a.slice('--target='.length).trim();
        else if (a.startsWith('--tag=')) opts.target = a.slice('--tag='.length).trim();
        else if (a === '--platform' && argv[i + 1]) opts.platform = argv[++i].trim().toLowerCase();
        else if (a.startsWith('--platform=')) opts.platform = a.slice('--platform='.length).trim().toLowerCase();
        else if (a === '--bump' && argv[i + 1]) opts.bump = argv[++i].trim();
        else if (a.startsWith('--bump=')) opts.bump = a.slice('--bump='.length).trim();
        else if (a === '--out' && argv[i + 1]) opts.out = argv[++i].trim();
        else if (a.startsWith('--out=')) opts.out = a.slice('--out='.length).trim();
        else if (a === '--repo-root' && argv[i + 1]) opts.repoRoot = path.resolve(argv[++i]);
        else if (a.startsWith('--repo-root=')) opts.repoRoot = path.resolve(a.slice('--repo-root='.length));
        else if (a === '--skip-gate') opts.skipGate = true;
        else if (a === '--dry-run') opts.dryRun = true;
        else if (a === '--json') opts.json = true;
        else if (a === '--help' || a === '-h') opts.help = true;
    }
    return opts;
}

export function getSupportedPlatformsForManifest(manifest) {
    const targets = Array.isArray(manifest?.targets) ? manifest.targets : [];
    const seen = new Set();
    const platforms = [];
    for (const t of targets) {
        const mapped = TARGET_TO_PLATFORM[t];
        if (mapped && !seen.has(mapped)) {
            seen.add(mapped);
            platforms.push(mapped);
        }
    }
    return platforms;
}

export function deriveDefaultPlatform(manifest) {
    const supported = getSupportedPlatformsForManifest(manifest);
    if (supported.length === 0) {
        throw new Error(`Product "${manifest?.id || 'unknown'}" has no buildable targets in manifest`);
    }
    // Priority: npm-sdk -> desktop macos -> cloud-bundle -> windows
    for (const preferred of ['sdk', 'macos', 'cloud', 'windows']) {
        if (supported.includes(preferred)) return preferred;
    }
    return supported[0];
}

function shellPreviewArg(arg) {
    const s = String(arg);
    if (/^[a-zA-Z0-9_./:=,@+-]+$/.test(s)) return s;
    return JSON.stringify(s);
}

function makeStep({ id, title, host, cmd, args = [], env = {}, cwd = null }) {
    const envPrefix = Object.entries(env)
        .map(([k, v]) => `${k}=${shellPreviewArg(v)}`)
        .join(' ');
    const cmdLine = [envPrefix, cmd, ...args.map(shellPreviewArg)].filter(Boolean).join(' ');
    return {
        id,
        title,
        host,
        cmd,
        args: [...args],
        env: { ...env },
        cwd: cwd ? String(cwd) : null,
        commandLine: cmdLine
    };
}

function resolveFrontendRepoOutDir(manifest) {
    if (!manifest?.frontend) return null;
    if (manifest.id === 'platform-studio') {
        return 'fingerprint/desktop/dist';
    }
    const outDir = String(manifest.frontend.outDir || '').trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    return outDir ? `fingerprint/desktop/${outDir}` : 'fingerprint/desktop/dist';
}

export function planProductBuild({
    product,
    target = 'tp5',
    platform = '',
    bump = '',
    out = '',
    skipGate = false,
    repoRoot = REPO_ROOT
} = {}) {
    if (!product || !String(product).trim()) {
        throw new Error('Missing required --product <id>');
    }
    const resolvedRepo = path.resolve(repoRoot);
    const canonicalId = resolveProductId(product, { repoRoot: resolvedRepo });
    const manifest = loadProductManifest(canonicalId, { repoRoot: resolvedRepo });

    const normTarget = String(target || 'tp5').trim();
    if (normTarget.toLowerCase() === 'vpn1' || !VALID_TARGET_RE.test(normTarget)) {
        throw new Error(`Invalid --target "${target}". Expected tp5, custom, or an alphanumeric target tag.`);
    }

    if (bump && !VALID_BUMP_RE.test(bump)) {
        throw new Error(`Invalid --bump "${bump}". Expected patch, minor, major, or SemVer X.Y.Z.`);
    }

    const supportedPlatforms = getSupportedPlatformsForManifest(manifest);
    const requestedPlatform = String(platform || '').trim().toLowerCase();
    if (requestedPlatform && !VALID_PLATFORMS.includes(requestedPlatform)) {
        throw new Error(`Invalid --platform "${platform}". Expected one of: ${VALID_PLATFORMS.join(', ')}`);
    }
    const resolvedPlatform = requestedPlatform || deriveDefaultPlatform(manifest);
    if (!supportedPlatforms.includes(resolvedPlatform)) {
        throw new Error(
            `Product "${canonicalId}" does not support platform "${resolvedPlatform}" `
            + `(supported platforms: ${supportedPlatforms.join(', ') || 'none'}; manifest targets: ${(manifest.targets || []).join(', ')})`
        );
    }

    const steps = [];
    const frontendRepoOutDir = resolveFrontendRepoOutDir(manifest);
    const nonDefaultProduct = canonicalId !== 'platform-studio';
    const effectiveVersion = bump ? computeNextVersion(manifest.version, bump) : manifest.version;

    // Optional Step 0: Version bump
    if (bump) {
        steps.push(makeStep({
            id: 'bump-version',
            title: `Bump ${canonicalId} version (${manifest.version} -> ${effectiveVersion})`,
            host: 'local',
            cmd: 'node',
            args: ['fingerprint/desktop/scripts/bump-version.mjs', bump, '--product', canonicalId]
        }));
    }

    let outputPath = null;

    if (resolvedPlatform === 'sdk') {
        const filename = sanitizeNpmTarballName(manifest.npmPackageName, effectiveVersion);
        const isExplicitTgz = Boolean(out && /\.(?:tgz|tar\.gz)$/i.test(out));
        const outBase = out || 'dist/sdk';
        outputPath = isExplicitTgz ? outBase : path.posix.join(outBase.replace(/\\/g, '/'), filename);

        const packArgs = [
            'ops/scripts/remote-ops.mjs', 'exec', '--',
            'node', 'ops/scripts/pack-sdk.mjs',
            '--product', canonicalId,
            '--out', outputPath
        ];
        if (skipGate) packArgs.push('--skip-gate');
        steps.push(makeStep({
            id: 'pack-sdk',
            title: `Package isolated npm-sdk tarball on TP5 (${manifest.npmPackageName}@${effectiveVersion})`,
            host: 'tp5',
            cmd: 'node',
            args: packArgs
        }));

        if (!skipGate) {
            steps.push(makeStep({
                id: 'security-gate',
                title: `Run L4 product security gate (G1/G3/G4 isolated import probe) on TP5`,
                host: 'tp5',
                cmd: 'node',
                args: [
                    'ops/scripts/remote-ops.mjs', 'exec', '--',
                    'node', 'ops/scripts/product-security-gate.mjs',
                    '--product', canonicalId,
                    '--artifact', outputPath,
                    '--probe'
                ]
            }));
        }
    } else if (resolvedPlatform === 'cloud') {
        outputPath = out || `dist/cloud/${canonicalId}-${effectiveVersion}.tar.gz`;

        if (manifest.frontend !== null) {
            const uiArgs = ['ops/scripts/remote-ops.mjs', 'build:ui', '--product', canonicalId];
            if (nonDefaultProduct) uiArgs.push('--use-product-outdir');
            uiArgs.push('--no-pull-dist');
            steps.push(makeStep({
                id: 'build-ui',
                title: `Incremental remote UI build on TP5 (${canonicalId})`,
                host: 'tp5',
                cmd: 'node',
                args: uiArgs
            }));
        }

        const publishArgs = [
            'ops/scripts/remote-ops.mjs', 'exec', '--',
            'node', 'ops/scripts/publish-cloud-release.mjs',
            '--product', canonicalId,
            '--out', outputPath
        ];
        if (skipGate) publishArgs.push('--skip-gate');
        steps.push(makeStep({
            id: 'publish-cloud-release',
            title: `Package manifest-driven cloud tarball on TP5 (${canonicalId})`,
            host: 'tp5',
            cmd: 'node',
            args: publishArgs
        }));

        if (!skipGate) {
            steps.push(makeStep({
                id: 'security-gate',
                title: `Run L4 product security gate (G1-G4 cold-start probe) on TP5`,
                host: 'tp5',
                cmd: 'node',
                args: [
                    'ops/scripts/remote-ops.mjs', 'exec', '--',
                    'node', 'ops/scripts/product-security-gate.mjs',
                    '--product', canonicalId,
                    '--artifact', outputPath,
                    '--probe'
                ]
            }));
        }
    } else if (resolvedPlatform === 'macos') {
        outputPath = out || `fingerprint/desktop/src-tauri/target/release/bundle/dmg`;

        // 1. Remote incremental UI compile on TP5 + SHA-256 mtime-preserving pull back to macOS
        const uiArgs = ['ops/scripts/remote-ops.mjs', 'build:ui', '--product', canonicalId];
        if (nonDefaultProduct) uiArgs.push('--use-product-outdir');
        steps.push(makeStep({
            id: 'build-ui',
            title: `Incremental remote UI build on TP5 + pull dist (${canonicalId})`,
            host: 'tp5',
            cmd: 'node',
            args: uiArgs
        }));

        // 2. Stage isolated product suite resources locally for macOS bundle
        const stageArgs = ['fingerprint/desktop/scripts/stage-resources.mjs', '--product', canonicalId];
        if (nonDefaultProduct) stageArgs.push('--use-product-dir');
        steps.push(makeStep({
            id: 'stage-resources',
            title: `Stage product desktop suite resources (${canonicalId})`,
            host: 'local-macos',
            cmd: 'node',
            args: stageArgs
        }));

        // 3. Native macOS Tauri .app/.dmg build & signing (AGENTS.md §1: sole local macOS native build)
        if (canonicalId === 'platform-studio') {
            steps.push(makeStep({
                id: 'tauri-build',
                title: `Build & sign Camoufox Studio macOS DMG (${normTarget})`,
                host: 'local-macos',
                cmd: 'node',
                args: [
                    'fingerprint/desktop/scripts/build-editions.mjs',
                    '--tag', normTarget,
                    '--edition', 'admin',
                    '--keep-version'
                ],
                env: {
                    CAMOUFOX_SKIP_UI_BUILD: '1',
                    CAMOUFOX_PRODUCT: canonicalId
                }
            }));
        } else {
            const cargoFeatures = Array.from(new Set([
                'core-shell',
                ...(Array.isArray(manifest.desktop?.cargoFeatures) ? manifest.desktop.cargoFeatures : [])
            ]));
            const desktopCwd = path.join(resolvedRepo, 'fingerprint', 'desktop');
            const overlayAbs = manifest.desktop?.tauriOverlay
                ? path.resolve(resolvedRepo, manifest.desktop.tauriOverlay)
                : null;
            const tauriArgs = ['tauri', 'build'];
            const tauriEnv = {
                CAMOUFOX_SKIP_UI_BUILD: '1',
                CAMOUFOX_PRODUCT: canonicalId,
                CAMOUFOX_CLOUD_TARGET: normTarget
            };
            if (overlayAbs) {
                tauriArgs.push('--config', overlayAbs);
                if (fs.existsSync(overlayAbs)) {
                    try {
                        tauriEnv.TAURI_CONFIG = JSON.stringify(JSON.parse(fs.readFileSync(overlayAbs, 'utf8')));
                    } catch {
                        // Tauri CLI still reads --config overlayAbs
                    }
                }
            }
            tauriArgs.push('--', '--no-default-features', '--features', cargoFeatures.join(','));
            steps.push(makeStep({
                id: 'tauri-build',
                title: `Build macOS Tauri desktop bundle (${manifest.displayName}, features=${cargoFeatures.join(',')})`,
                host: 'local-macos',
                cwd: desktopCwd,
                cmd: 'npx',
                args: tauriArgs,
                env: tauriEnv
            }));
        }

        // 4. L4 product security gate on TP5
        if (!skipGate && frontendRepoOutDir) {
            steps.push(makeStep({
                id: 'security-gate',
                title: `Run L4 product security gate (G1/G2 frontend scan) on TP5`,
                host: 'tp5',
                cmd: 'node',
                args: [
                    'ops/scripts/remote-ops.mjs', 'exec', '--',
                    'node', 'ops/scripts/product-security-gate.mjs',
                    '--product', canonicalId,
                    '--frontend-dir', frontendRepoOutDir
                ]
            }));
        }
    } else if (resolvedPlatform === 'windows') {
        outputPath = out || `dist/windows/${canonicalId}`;

        // 1. Remote UI build on TP5 (stays on TP5 for cargo-xwin cross-compile)
        const uiArgs = ['ops/scripts/remote-ops.mjs', 'build:ui', '--product', canonicalId];
        if (nonDefaultProduct) uiArgs.push('--use-product-outdir');
        uiArgs.push('--no-pull-dist');
        steps.push(makeStep({
            id: 'build-ui',
            title: `Incremental remote UI build on TP5 (${canonicalId})`,
            host: 'tp5',
            cmd: 'node',
            args: uiArgs
        }));

        // 2. Remote Windows NSIS cross-compile on TP5
        const winArgs = [
            'ops/scripts/remote-ops.mjs', 'exec', '--',
            'node', 'fingerprint/desktop/scripts/build-windows.mjs',
            '--product', canonicalId,
            '--tag', normTarget
        ];
        if (out) winArgs.push('--out-dir', out);
        steps.push(makeStep({
            id: 'windows-build',
            title: `Cross-compile Windows NSIS installer on TP5 (${canonicalId}, ${normTarget})`,
            host: 'tp5',
            cmd: 'node',
            args: winArgs
        }));

        // 3. L4 product security gate on TP5
        if (!skipGate && frontendRepoOutDir) {
            steps.push(makeStep({
                id: 'security-gate',
                title: `Run L4 product security gate (G1/G2 frontend scan) on TP5`,
                host: 'tp5',
                cmd: 'node',
                args: [
                    'ops/scripts/remote-ops.mjs', 'exec', '--',
                    'node', 'ops/scripts/product-security-gate.mjs',
                    '--product', canonicalId,
                    '--frontend-dir', frontendRepoOutDir
                ]
            }));
        }
    }

    return {
        product: canonicalId,
        displayName: manifest.displayName,
        version: manifest.version,
        effectiveVersion,
        nextVersion: bump ? effectiveVersion : null,
        executionPolicy: manifest.executionPolicy,
        platform: resolvedPlatform,
        target: normTarget,
        bump: bump || null,
        skipGate: Boolean(skipGate),
        supportedPlatforms,
        manifestTargets: [...(manifest.targets || [])],
        outputPath,
        steps
    };
}

export function executeProductBuild(plan, {
    repoRoot = REPO_ROOT,
    spawnFn = spawnSync
} = {}) {
    const results = [];
    for (let i = 0; i < plan.steps.length; i += 1) {
        const step = plan.steps[i];
        if (step.host === 'local-macos' && process.platform !== 'darwin') {
            throw new Error(
                `Step "${step.id}" requires macOS (host=local-macos), current platform is "${process.platform}"`
            );
        }
        const t0 = Date.now();
        const res = spawnFn(step.cmd, step.args, {
            cwd: step.cwd || repoRoot,
            stdio: 'inherit',
            env: { ...process.env, ...step.env }
        });
        const elapsedMs = Date.now() - t0;
        const status = res?.status ?? (res?.error ? 1 : 0);
        results.push({ id: step.id, status, elapsedMs });
        if (status !== 0) {
            const reason = res?.error ? res.error.message : `exit code ${status}`;
            throw new Error(`Build step "${step.id}" failed (${reason}): ${step.commandLine}`);
        }
    }
    return {
        ok: true,
        product: plan.product,
        platform: plan.platform,
        outputPath: plan.outputPath,
        results
    };
}

export function formatProductBuildPlan(plan, { dryRun = false } = {}) {
    const lines = [
        `=== Product Build ${dryRun ? '(DRY-RUN) ' : ''}— ${plan.product} (${plan.displayName} v${plan.version}) ===`,
        `  Platform : ${plan.platform} (supported: ${plan.supportedPlatforms.join(', ')})`,
        `  Policy   : ${plan.executionPolicy} | Target: ${plan.target}`,
        `  Output   : ${plan.outputPath}`,
        `  Steps (${plan.steps.length}):`
    ];
    plan.steps.forEach((step, idx) => {
        lines.push(`    ${idx + 1}. [${step.host}] ${step.id} — ${step.title}`);
        lines.push(`       $ ${step.commandLine}`);
    });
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
    try {
        const opts = parseProductBuildArgs(process.argv.slice(2));
        if (opts.help || !opts.product) {
            console.log(`Usage:
  node ops/scripts/product-build.mjs --product <id> [--target tp5|custom] [--platform cloud|sdk|macos|windows] [--bump patch|minor|major|X.Y.Z] [--out <path>] [--skip-gate] [--dry-run] [--json]
`);
            process.exit(opts.help ? 0 : 1);
        }
        const plan = planProductBuild(opts);
        if (opts.dryRun) {
            if (opts.json) console.log(JSON.stringify({ dryRun: true, ...plan }, null, 2));
            else console.log(formatProductBuildPlan(plan, { dryRun: true }));
            process.exit(0);
        }
        if (!opts.json) {
            console.log(formatProductBuildPlan(plan, { dryRun: false }));
        }
        const execResult = executeProductBuild(plan, { repoRoot: opts.repoRoot });
        if (opts.json) {
            console.log(JSON.stringify({ dryRun: false, plan, execution: execResult }, null, 2));
        }
    } catch (err) {
        console.error(`[product-build] ERROR: ${err?.message || err}`);
        process.exit(1);
    }
}
