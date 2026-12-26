#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Unified remote incremental build, test & ops runner targeting TP5 (156.240.236.16).
//
// Policy:
//   - ONLY macOS .app / .dmg native bundling & codesigning runs locally on macOS.
//   - All other builds (UI tsc/vite), syntax checks, tests, verifications, and cloud releases
//     incrementally rsync changed files to TP5 and execute remotely to protect local macOS RAM.
//
// Usage:
//   node ops/scripts/remote-ops.mjs status
//   node ops/scripts/remote-ops.mjs sync [--ensure-deps root|desktop|both|none] [--dry-run]
//   node ops/scripts/remote-ops.mjs build:ui [--product <id>] [--use-product-outdir] [--force-build] [--no-pull-dist]
//   node ops/scripts/remote-ops.mjs test [all|security|pool|farm|isolation|coherence|compat|traffic|version-guard|cloud|<test-file...>]
//   node ops/scripts/remote-ops.mjs check
//   node ops/scripts/remote-ops.mjs verify [auto|full|camoufox] [extra args...]
//   node ops/scripts/remote-ops.mjs deploy:cloud [publish-cloud-release options...]
//   node ops/scripts/remote-ops.mjs prune [--all] [--product <id>] [--stale-days <N>]
//   node ops/scripts/remote-ops.mjs exec -- <command...>

import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');
export const REPO_ROOT = (!fs.existsSync(path.join(_oneUp, 'package.json')) && fs.existsSync(path.join(_twoUp, 'package.json')))
    ? _twoUp
    : _oneUp;

export const DEFAULT_REMOTE_HOST = process.env.CAMOUFOX_REMOTE_HOST || process.env.REMOTE_BUILD_HOST || 'tp5';
export const DEFAULT_REMOTE_DIR = process.env.CAMOUFOX_REMOTE_DIR || process.env.REMOTE_BUILD_DIR || '/root/build-workspaces/camoufox-profile-suite';
export const DEFAULT_REMOTE_CACHE_DIR = process.env.CAMOUFOX_REMOTE_CACHE_DIR || process.env.REMOTE_BUILD_CACHE_DIR || '/root/.cache/camoufox-remote-build';
export const DEFAULT_REMOTE_NODE_PATH = process.env.CAMOUFOX_REMOTE_NODE_PATH || '/opt/node22/bin:/usr/local/bin';

export const DEFAULT_PRODUCT_ID = 'platform-studio';
export const PRODUCT_ID_RE = /^[a-z0-9][a-z0-9-]*$/;
export const PRODUCT_ALIASES = Object.freeze({
    admin: 'platform-studio',
    studio: 'platform-studio',
    unified: 'platform-studio',
    client: 'operator-client'
});

export const RSYNC_EXCLUDES = [
    '.git/',
    '.tmp/',
    '.remote-ops-lockhash-*',
    'node_modules/',
    'fingerprint/desktop/node_modules/',
    'fingerprint/desktop/src-tauri/target/',
    'fingerprint/desktop/src-tauri/resources/',
    'fingerprint/desktop/vendor/netd/',
    'ops/cloud-server/data/',
    'farm/state/',
    'farm/state/**',
    '**/account-outbox/',
    '**/account-upload-queue/',
    '*.vault-meta.json',
    'logs/',
    'accounts/',
    '*.moz_log',
    '.child-*.moz_log',
    '.DS_Store',
    '._*',
    '.venv/',
    '.venv*/',
    'camera/assets/',
    'camera/inject/sources.json',
    '__pycache__/',
    '*.pyc',
    '*.dmg',
    '*.app/',
    '*.tgz',
    '.env',
    '!.env.example',
    '.env.*'
];

// Built-in named test suites (executed inside repo root on TP5 or locally when already remote/Linux)
export const TEST_SUITES = {
    isolation: 'node scripts/test-camoufox-isolation.js',
    coherence: 'node scripts/test-coherence-auditor.js',
    compat: 'node scripts/test-page-compat.js',
    traffic: 'node scripts/test-traffic-attribution.js',
    pool: 'node --test scripts/test-netd-pool.mjs',
    farm: 'node --test tests/farm.test.mjs',
    security: 'cd tests/security && node --test',
    'version-guard': 'node --test tests/version-guard.test.mjs',
    camera: 'node --test tests/camera-fingerprint.test.mjs',
    cloud: 'node --test tests/cloud-updater.test.mjs tests/cloud-gateway.test.mjs tests/cloud-bridge.test.mjs tests/cloud-backend-hardening.test.mjs tests/knockd.test.mjs tests/stream-manager.test.mjs tests/vault-single-window-focus-ota-chaos.test.mjs',
    'desktop-app-updater': 'node --test tests/desktop-app-updater.test.mjs',
    'remote-ops': 'node --test tests/remote-ops.test.mjs',
    all: [
        'node scripts/test-camoufox-isolation.js',
        'node scripts/test-coherence-auditor.js',
        'node scripts/test-page-compat.js',
        'node scripts/test-traffic-attribution.js',
        'node --test scripts/test-netd-pool.mjs',
        'node --test tests/farm.test.mjs',
        'node --test tests/camera-fingerprint.test.mjs',
        'node scripts/verify-camoufox-coherence.js --dry-run',
        'cd tests/security && node --test'
    ].join(' && ')
};

export const VERIFY_SUITES = {
    auto: 'node scripts/verify-auto.mjs',
    full: 'node scripts/verify-full.mjs',
    camoufox: 'node scripts/verify-camoufox-coherence.js'
};

export function shellQuote(arg) {
    const str = String(arg);
    if (str.length === 0) return "''";
    if (/^[A-Za-z0-9_./:@%+=,-]+$/.test(str)) return str;
    return `'${str.replace(/'/g, "'\\''")}'`;
}

function rsyncRshQuote(arg) {
    const str = String(arg);
    if (str.length === 0) return '""';
    // openrsync splits -e on whitespace and handles basic quotes without shell escape sequences;
    // keep clean UTF-8 paths without whitespace/quotes unquoted so openrsync & GNU rsync both pass them verbatim.
    if (!/[\s'"\\]/.test(str)) return str;
    if (!str.includes("'")) return `'${str}'`;
    return `"${str.replace(/"/g, '\\"')}"`;
}

function loadRegistryAliases(repoRoot = REPO_ROOT) {
    const merged = { ...PRODUCT_ALIASES };
    const registryPath = path.join(repoRoot, 'products', 'registry.json');
    if (!fs.existsSync(registryPath)) return merged;
    try {
        const parsed = JSON.parse(fs.readFileSync(registryPath, 'utf8'));
        if (parsed && typeof parsed.aliases === 'object' && parsed.aliases !== null) {
            for (const [alias, target] of Object.entries(parsed.aliases)) {
                if (typeof alias === 'string' && typeof target === 'string' && alias.trim() && target.trim()) {
                    merged[alias.trim().toLowerCase()] = target.trim().toLowerCase();
                }
            }
        }
    } catch {
        // Ignore malformed registry here; schema validator handles strict validation
    }
    return merged;
}

export function resolveProductId(rawProduct, { repoRoot = REPO_ROOT, env = process.env } = {}) {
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

export function loadProductManifestIfPresent(product, { repoRoot = REPO_ROOT, env = process.env } = {}) {
    const productId = resolveProductId(product, { repoRoot, env });
    const manifestPath = path.join(repoRoot, 'products', productId, 'product.manifest.json');
    if (!fs.existsSync(manifestPath)) {
        return { productId, manifestPath, manifest: null };
    }
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    return { productId, manifestPath, manifest };
}

function sanitizeRelativeOutDir(rawOutDir) {
    const normalized = String(rawOutDir || '').trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (!normalized) return null;
    if (path.isAbsolute(String(rawOutDir || '').trim()) || normalized.split('/').some((seg) => !seg || seg === '.' || seg === '..')) {
        throw new Error(`Invalid frontend outDir "${rawOutDir}": must be a safe relative path.`);
    }
    return normalized;
}

export function resolveProductUiOutDir({
    product = DEFAULT_PRODUCT_ID,
    useProductOutDir = false,
    outDir = null,
    repoRoot = REPO_ROOT,
    env = process.env
} = {}) {
    const { productId, manifestPath, manifest } = loadProductManifestIfPresent(product, { repoRoot, env });
    const hasFrontend = manifest ? manifest.frontend !== null : true;
    const manifestOutDir = manifest?.frontend && typeof manifest.frontend.outDir === 'string'
        ? sanitizeRelativeOutDir(manifest.frontend.outDir)
        : null;

    let desktopOutDirRel = 'dist';
    if (outDir !== null && outDir !== undefined && String(outDir).trim() !== '') {
        desktopOutDirRel = sanitizeRelativeOutDir(outDir);
    } else if (manifestOutDir && (useProductOutDir || productId !== DEFAULT_PRODUCT_ID)) {
        desktopOutDirRel = manifestOutDir;
    }

    const repoOutDirRel = `fingerprint/desktop/${desktopOutDirRel}`;
    return {
        productId,
        manifestPath: manifest ? manifestPath : null,
        hasFrontend,
        manifestOutDir,
        desktopOutDirRel,
        repoOutDirRel,
        usesCustomOutDir: desktopOutDirRel !== 'dist'
    };
}

export function computeWorkspaceKey(remoteDir = DEFAULT_REMOTE_DIR) {
    return crypto.createHash('sha256').update(String(remoteDir), 'utf8').digest('hex').slice(0, 12);
}

export function computeProductCachePaths({
    remoteDir = DEFAULT_REMOTE_DIR,
    product = DEFAULT_PRODUCT_ID,
    cacheDir = DEFAULT_REMOTE_CACHE_DIR,
    repoRoot = REPO_ROOT,
    env = process.env
} = {}) {
    const wsKey = computeWorkspaceKey(remoteDir);
    const productId = resolveProductId(product, { repoRoot, env });
    const root = String(cacheDir || DEFAULT_REMOTE_CACHE_DIR).replace(/\/+$/, '');
    return {
        wsKey,
        productId,
        cacheDir: root,
        tscDir: `${root}/tsc/${wsKey}`,
        tsBuildInfoFile: `${root}/tsc/${wsKey}/${productId}.tsbuildinfo`,
        viteCacheDir: `${root}/vite/${wsKey}/${productId}`,
        uiHashFile: `${root}/state/ui-hash-${wsKey}-${productId}`
    };
}

export function sha256File(filePath) {
    const hash = crypto.createHash('sha256');
    hash.update(fs.readFileSync(filePath));
    return hash.digest('hex');
}

function walkRegularFiles(baseDir, currentDir = baseDir, acc = []) {
    if (!fs.existsSync(currentDir)) return acc;
    for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
        const full = path.join(currentDir, entry.name);
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) {
            walkRegularFiles(baseDir, full, acc);
        } else if (entry.isFile()) {
            const rel = path.relative(baseDir, full).split(path.sep).join('/');
            acc.push({ rel, full });
        }
    }
    return acc;
}

export function snapshotDirectoryChecksums(dir) {
    const snapshot = new Map();
    if (!dir || !fs.existsSync(dir)) return snapshot;
    for (const { rel, full } of walkRegularFiles(dir)) {
        const stat = fs.statSync(full);
        snapshot.set(rel, {
            sha256: sha256File(full),
            size: stat.size,
            atimeMs: stat.atimeMs,
            mtimeMs: stat.mtimeMs
        });
    }
    return snapshot;
}

export function restoreUnchangedFileMtimes(dir, previousSnapshot) {
    const prevMap = previousSnapshot instanceof Map ? previousSnapshot : new Map();
    let preserved = 0;
    let updated = 0;
    let added = 0;
    const seen = new Set();

    if (dir && fs.existsSync(dir)) {
        for (const { rel, full } of walkRegularFiles(dir)) {
            seen.add(rel);
            const prev = prevMap.get(rel);
            if (!prev) {
                added += 1;
                continue;
            }
            const stat = fs.statSync(full);
            if (stat.size === prev.size && sha256File(full) === prev.sha256) {
                fs.utimesSync(full, new Date(prev.atimeMs), new Date(prev.mtimeMs));
                preserved += 1;
            } else {
                updated += 1;
            }
        }
    }

    let removed = 0;
    for (const rel of prevMap.keys()) {
        if (!seen.has(rel)) removed += 1;
    }

    return {
        preserved,
        updated,
        added,
        removed,
        total: seen.size
    };
}

function pruneEmptySubdirs(rootDir, currentDir = rootDir) {
    if (!fs.existsSync(currentDir)) return;
    for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
        if (entry.isDirectory() && !entry.isSymbolicLink()) {
            const sub = path.join(currentDir, entry.name);
            pruneEmptySubdirs(rootDir, sub);
            if (fs.readdirSync(sub).length === 0) {
                fs.rmdirSync(sub);
            }
        }
    }
}

export function syncDirPreservingMtimes(srcDir, dstDir) {
    fs.mkdirSync(dstDir, { recursive: true });
    const prevSnapshot = snapshotDirectoryChecksums(dstDir);
    const srcFiles = walkRegularFiles(srcDir);
    const srcSet = new Set();

    let preserved = 0;
    let updated = 0;
    let added = 0;

    for (const { rel, full: srcFile } of srcFiles) {
        srcSet.add(rel);
        const dstFile = path.join(dstDir, ...rel.split('/'));
        const prev = prevSnapshot.get(rel);
        const srcStat = fs.statSync(srcFile);

        if (prev && prev.size === srcStat.size && sha256File(srcFile) === prev.sha256 && fs.existsSync(dstFile)) {
            fs.utimesSync(dstFile, new Date(prev.atimeMs), new Date(prev.mtimeMs));
            preserved += 1;
            continue;
        }

        fs.mkdirSync(path.dirname(dstFile), { recursive: true });
        fs.copyFileSync(srcFile, dstFile);
        if (prev) updated += 1;
        else added += 1;
    }

    let removed = 0;
    for (const rel of prevSnapshot.keys()) {
        if (!srcSet.has(rel)) {
            const stale = path.join(dstDir, ...rel.split('/'));
            fs.rmSync(stale, { force: true });
            removed += 1;
        }
    }
    pruneEmptySubdirs(dstDir);

    return {
        preserved,
        updated,
        added,
        removed,
        total: srcSet.size
    };
}

export function shouldExecuteDirectly(env = process.env, platform = process.platform) {
    if (env.CAMOUFOX_REMOTE_EXEC === '1') return true;
    if (env.CAMOUFOX_FORCE_LOCAL === '1') return true;
    if (env.CI === 'true' || env.CI === '1') return true;
    if (platform !== 'darwin') return true;
    return false;
}

export function getControlPath() {
    const baseTmp = process.platform === 'win32'
        ? os.tmpdir()
        : (os.tmpdir().length > 32 && fs.existsSync('/tmp') ? '/tmp' : os.tmpdir());
    const uid = typeof process.getuid === 'function' ? String(process.getuid()) : 'u';
    const dir = path.join(baseTmp, `cfx-ssh-${uid}`);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(dir, 0o700); } catch { /* ignore */ }
    return path.join(dir, 'c-%C');
}

const _sshGCache = new Map();

export function parseSshGOutput(stdout, { homeDir = os.homedir() } = {}) {
    const identityFiles = [];
    const userKnownHostsFiles = [];
    let hostname = '';
    const expandHome = (rawPath) => {
        const cleaned = String(rawPath || '').trim().replace(/^"(.*)"$/, '$1');
        if (cleaned === '~') return homeDir;
        if (cleaned.startsWith('~/')) return path.join(homeDir, cleaned.slice(2));
        return cleaned;
    };

    for (const rawLine of String(stdout || '').split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line) continue;
        const spaceIdx = line.indexOf(' ');
        if (spaceIdx <= 0) continue;
        const key = line.slice(0, spaceIdx).toLowerCase();
        const val = line.slice(spaceIdx + 1).trim();
        if (!val) continue;
        if (key === 'hostname') {
            hostname = val;
        } else if (key === 'identityfile') {
            identityFiles.push(expandHome(val));
        } else if (key === 'userknownhostsfile') {
            const tokens = val.match(/"[^"]+"|\S+/g) || [];
            for (const tok of tokens) {
                const expanded = expandHome(tok);
                if (expanded && expanded.toLowerCase() !== 'none') {
                    userKnownHostsFiles.push(expanded);
                }
            }
        }
    }
    return { hostname, identityFiles, userKnownHostsFiles };
}

function defaultReadSshConfig(host) {
    const key = String(host || '').trim();
    if (!key) return null;
    if (_sshGCache.has(key)) return _sshGCache.get(key);
    try {
        const out = execFileSync('ssh', ['-G', key], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore'],
            timeout: 3000
        });
        const parsed = parseSshGOutput(out);
        _sshGCache.set(key, parsed);
        return parsed;
    } catch {
        _sshGCache.set(key, null);
        return null;
    }
}

function isTp5SshTarget(host, parsedConfig) {
    const normalized = String(host || '').trim().toLowerCase();
    const bare = normalized.includes('@') ? normalized.slice(normalized.lastIndexOf('@') + 1) : normalized;
    if (bare === 'tp5' || bare === '156.240.236.16') return true;
    const resolvedHostname = String(parsedConfig?.hostname || '').trim().toLowerCase();
    return resolvedHostname === '156.240.236.16';
}

function formatSshOptionValue(val) {
    const str = String(val);
    return /\s/.test(str) ? `"${str}"` : str;
}

export function resolveSshFallback({
    host = DEFAULT_REMOTE_HOST,
    repoRoot = REPO_ROOT,
    env = process.env,
    readSshConfig = defaultReadSshConfig,
    fileExists = (p) => fs.existsSync(p)
} = {}) {
    const explicitIdentity = typeof env?.CAMOUFOX_SSH_IDENTITY_FILE === 'string'
        ? env.CAMOUFOX_SSH_IDENTITY_FILE.trim()
        : '';
    const explicitKnownHosts = typeof env?.CAMOUFOX_SSH_KNOWN_HOSTS_FILE === 'string'
        ? env.CAMOUFOX_SSH_KNOWN_HOSTS_FILE.trim()
        : '';

    let identityFile = explicitIdentity || null;
    let knownHostsFile = explicitKnownHosts || null;
    let identitySource = explicitIdentity ? 'env' : null;
    let knownHostsSource = explicitKnownHosts ? 'env' : null;

    if (identityFile && knownHostsFile) {
        return { identityFile, knownHostsFile, identitySource, knownHostsSource };
    }

    const fallbackIdentity = path.join(repoRoot, '服务器', 'id_ed25519_tp5');
    const fallbackKnownHosts = path.join(repoRoot, '服务器', 'known_hosts_tp5');
    const hasFallbackIdentity = !identityFile && fileExists(fallbackIdentity);
    const hasFallbackKnownHosts = !knownHostsFile && fileExists(fallbackKnownHosts);

    if (!hasFallbackIdentity && !hasFallbackKnownHosts) {
        return { identityFile, knownHostsFile, identitySource, knownHostsSource };
    }

    const parsedConfig = readSshConfig(host);
    if (!isTp5SshTarget(host, parsedConfig)) {
        return { identityFile, knownHostsFile, identitySource, knownHostsSource };
    }

    if (hasFallbackIdentity) {
        const configuredIds = parsedConfig?.identityFiles || [];
        const hasMissingTp5Key = configuredIds.some(
            (p) => path.basename(p) === 'id_ed25519_tp5' && !fileExists(p)
        );
        const allConfiguredMissing = configuredIds.length === 0 || configuredIds.every((p) => !fileExists(p));
        if (hasMissingTp5Key || allConfiguredMissing) {
            identityFile = fallbackIdentity;
            identitySource = 'repo-fallback';
        }
    }

    if (hasFallbackKnownHosts) {
        const configuredHosts = parsedConfig?.userKnownHostsFiles || [];
        const hasMissingTp5Hosts = configuredHosts.some(
            (p) => path.basename(p) === 'known_hosts_tp5' && !fileExists(p)
        );
        const allConfiguredMissing = configuredHosts.length === 0 || configuredHosts.every((p) => !fileExists(p));
        if (hasMissingTp5Hosts || allConfiguredMissing) {
            knownHostsFile = fallbackKnownHosts;
            knownHostsSource = 'repo-fallback';
        }
    }

    return { identityFile, knownHostsFile, identitySource, knownHostsSource };
}

export function buildSshBaseArgs({
    controlPersist = '10m',
    connectTimeout = 15,
    env = process.env,
    host = DEFAULT_REMOTE_HOST,
    repoRoot = REPO_ROOT,
    readSshConfig,
    fileExists
} = {}) {
    const args = [
        '-o', 'ControlMaster=auto',
        '-o', `ControlPersist=${controlPersist}`,
        '-o', `ControlPath=${getControlPath()}`,
        '-o', `ConnectTimeout=${connectTimeout}`,
        '-o', 'ServerAliveInterval=30',
        '-o', 'ServerAliveCountMax=3'
    ];
    const bindIface = typeof env?.CAMOUFOX_SSH_BIND_INTERFACE === 'string'
        ? env.CAMOUFOX_SSH_BIND_INTERFACE.trim()
        : '';
    if (bindIface) {
        args.push('-o', `BindInterface=${bindIface}`);
    }
    const sshFallback = resolveSshFallback({
        host,
        repoRoot,
        env,
        ...(readSshConfig ? { readSshConfig } : {}),
        ...(fileExists ? { fileExists } : {})
    });
    if (sshFallback.identityFile) {
        args.push('-i', sshFallback.identityFile);
    }
    if (sshFallback.knownHostsFile) {
        args.push('-o', `UserKnownHostsFile=${formatSshOptionValue(sshFallback.knownHostsFile)}`);
    }
    return args;
}

export function buildRsyncPushArgs({
    repoRoot = REPO_ROOT,
    host = DEFAULT_REMOTE_HOST,
    remoteDir = DEFAULT_REMOTE_DIR,
    dryRun = false,
    quiet = false,
    verbose = false,
    env = process.env
} = {}) {
    const sshCmd = ['ssh', ...buildSshBaseArgs({ host, repoRoot, env })].map(rsyncRshQuote).join(' ');
    const args = [
        '-az',
        '--no-o',
        '--no-g',
        '--delete',
        '--partial',
        '-e', sshCmd
    ];
    if (dryRun) args.push('--dry-run', '--itemize-changes');
    else if (verbose) args.push('--itemize-changes');
    if (quiet) args.push('--quiet');
    // Keep desktop/dist and desktop/dist-profiles on remote untouched when pushing so incremental builds & reverse pulls don't clobber
    args.push('--exclude', 'fingerprint/desktop/dist/');
    args.push('--exclude', 'fingerprint/desktop/dist-profiles/');
    for (const pattern of RSYNC_EXCLUDES) {
        if (pattern.startsWith('!')) {
            args.push('--include', pattern.slice(1));
        } else {
            args.push('--exclude', pattern);
        }
    }
    const src = repoRoot.endsWith(path.sep) ? repoRoot : `${repoRoot}${path.sep}`;
    const dst = `${host}:${remoteDir.replace(/\/+$/, '')}/`;
    args.push(src, dst);
    return args;
}

export function buildRsyncPullDistArgs({
    repoRoot = REPO_ROOT,
    host = DEFAULT_REMOTE_HOST,
    remoteDir = DEFAULT_REMOTE_DIR,
    product = DEFAULT_PRODUCT_ID,
    useProductOutDir = false,
    outDir = null,
    dryRun = false,
    quiet = false,
    verbose = false,
    env = process.env
} = {}) {
    const outInfo = resolveProductUiOutDir({ product, useProductOutDir, outDir, repoRoot, env });
    const sshCmd = ['ssh', ...buildSshBaseArgs({ host, repoRoot, env })].map(rsyncRshQuote).join(' ');
    const args = [
        '-az',
        '--no-o',
        '--no-g',
        '--delete',
        '--partial',
        '-e', sshCmd
    ];
    if (dryRun) args.push('--dry-run', '--itemize-changes');
    else if (verbose) args.push('--itemize-changes');
    if (quiet) args.push('--quiet');
    const remoteDist = `${host}:${remoteDir.replace(/\/+$/, '')}/${outInfo.repoOutDirRel}/`;
    const localDist = path.join(repoRoot, ...outInfo.repoOutDirRel.split('/')) + path.sep;
    args.push(remoteDist, localDist);
    return args;
}

function runChecked(bin, args, opts = {}) {
    const res = spawnSync(bin, args, {
        stdio: 'inherit',
        ...opts
    });
    if (res.error) throw res.error;
    if (res.status !== 0) {
        const err = new Error(`Command failed (${res.status}): ${bin} ${args.slice(0, 6).join(' ')}`);
        err.exitCode = res.status || 1;
        throw err;
    }
    return res;
}

function sshExec(host, remoteScript, { capture = false, tty = false, repoRoot = REPO_ROOT, env = process.env } = {}) {
    const args = [...buildSshBaseArgs({ host, repoRoot, env })];
    if (tty) args.push('-tt');
    args.push(host, remoteScript);
    if (capture) {
        return execFileSync('ssh', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    }
    runChecked('ssh', args);
    return '';
}

function buildRemotePrelude(remoteDir, cacheDir = DEFAULT_REMOTE_CACHE_DIR) {
    const quotedDir = shellQuote(remoteDir);
    const quotedCache = shellQuote(cacheDir);
    return [
        'set -euo pipefail',
        `export PATH=${shellQuote(DEFAULT_REMOTE_NODE_PATH)}:"$PATH"`,
        'export CAMOUFOX_REMOTE_EXEC=1',
        'export CAMOUFOX_SKIP_XFRPC_LINK=1',
        'export CAMOUFOX_ALLOW_LOCAL_UI=1',
        `export CAMOUFOX_REMOTE_CACHE_DIR=${quotedCache}`,
        `export npm_config_cache="$CAMOUFOX_REMOTE_CACHE_DIR/npm"`,
        'export npm_config_prefer_offline=true',
        'export npm_config_audit=false',
        'export npm_config_fund=false',
        'export npm_config_logs_max=5',
        'export CAMOUFOX_VITE_CACHE_DIR="$CAMOUFOX_REMOTE_CACHE_DIR/vite"',
        'export TMPDIR="$CAMOUFOX_REMOTE_CACHE_DIR/tmp"',
        'mkdir -p "$CAMOUFOX_REMOTE_CACHE_DIR/npm" "$CAMOUFOX_REMOTE_CACHE_DIR/tsc" "$CAMOUFOX_REMOTE_CACHE_DIR/vite" "$CAMOUFOX_REMOTE_CACHE_DIR/state" "$TMPDIR"',
        // Keep shared remote tmp bounded: sweep stale temp artifacts older than 24h without touching active caches
        'find "$TMPDIR" -mindepth 1 -maxdepth 1 -mtime +0 -exec rm -rf -- {} + 2>/dev/null || true',
        `mkdir -p ${quotedDir}`,
        `cd ${quotedDir}`
    ].join('\n');
}

export function buildEnsureDepsSnippet(scope, remoteDir = DEFAULT_REMOTE_DIR) {
    if (!scope || scope === 'none') return '';
    const snippets = [];
    const makeBlock = (label, dir, lockRel) => `
ensure_deps_${label}() {
  local dir=${shellQuote(dir)}
  local pkg="$dir/package.json"
  local lock=${shellQuote(lockRel)}
  local ws_key
  ws_key="$(printf '%s' ${shellQuote(remoteDir)} | sha256sum | awk '{print substr($1,1,12)}')"
  local stamp="$CAMOUFOX_REMOTE_CACHE_DIR/state/lockhash-\${ws_key}-${label}"
  if [ ! -f "$pkg" ]; then return 0; fi
  local cur_hash
  cur_hash="$(sha256sum "$pkg" $([ -f "$lock" ] && printf '%s' "$lock") | sha256sum | awk '{print $1}')"
  local prev_hash=""
  if [ -f "$stamp" ]; then prev_hash="$(cat "$stamp" 2>/dev/null || true)"; fi
  if [ -d "$dir/node_modules" ] && [ "$cur_hash" = "$prev_hash" ]; then
    return 0
  fi
  echo "[remote-ops] Reusing npm cache ($npm_config_cache) to sync ${label} deps on $(hostname)..."
  if [ ! -d "$dir/node_modules" ]; then
    (cd "$dir" && (CAMOUFOX_SKIP_POSTINSTALL=1 npm ci --prefer-offline --no-audit --no-fund --ignore-scripts >/dev/null 2>&1 || CAMOUFOX_SKIP_POSTINSTALL=1 npm install --no-save --no-package-lock --prefer-offline --no-audit --no-fund --ignore-scripts))
  else
    # Incremental in-place update without deleting node_modules or rewriting package-lock.json
    (cd "$dir" && CAMOUFOX_SKIP_POSTINSTALL=1 npm install --no-save --no-package-lock --prefer-offline --no-audit --no-fund --ignore-scripts)
  fi
  printf '%s\\n' "$cur_hash" > "$stamp"
}
ensure_deps_${label}
`.trim();

    if (scope === 'root' || scope === 'both') {
        snippets.push(makeBlock('root', '.', 'package-lock.json'));
    }
    if (scope === 'desktop' || scope === 'both') {
        snippets.push(makeBlock('desktop', 'fingerprint/desktop', 'fingerprint/desktop/package-lock.json'));
    }
    return snippets.join('\n');
}

export function buildUiCachedSnippet({
    remoteDir = DEFAULT_REMOTE_DIR,
    forceBuild = false,
    product = DEFAULT_PRODUCT_ID,
    useProductOutDir = false,
    outDir = null,
    repoRoot = REPO_ROOT,
    env = process.env
} = {}) {
    const outInfo = resolveProductUiOutDir({ product, useProductOutDir, outDir, repoRoot, env });
    const productId = outInfo.productId;
    const desktopOutDirRel = outInfo.desktopOutDirRel;
    const repoOutDirRel = outInfo.repoOutDirRel;
    const viteOutDirFlag = desktopOutDirRel === 'dist' ? '' : ` --outDir ${shellQuote(desktopOutDirRel)}`;
    return `
build_desktop_ui_cached() {
  local ws_key
  ws_key="$(printf '%s' ${shellQuote(remoteDir)} | sha256sum | awk '{print substr($1,1,12)}')"
  local product=${shellQuote(productId)}
  local out_dir=${shellQuote(desktopOutDirRel)}
  local repo_out_dir=${shellQuote(repoOutDirRel)}
  local hash_file="$CAMOUFOX_REMOTE_CACHE_DIR/state/ui-hash-\${ws_key}-\${product}"
  local tsbuildinfo="$CAMOUFOX_REMOTE_CACHE_DIR/tsc/\${ws_key}/\${product}.tsbuildinfo"
  local vite_cache="$CAMOUFOX_REMOTE_CACHE_DIR/vite/\${ws_key}/\${product}"
  mkdir -p "$CAMOUFOX_REMOTE_CACHE_DIR/tsc/\${ws_key}" "$vite_cache" "$CAMOUFOX_REMOTE_CACHE_DIR/state"
  local input_hash
  input_hash="$(
    {
      printf 'CAMOUFOX_PRODUCT=%s\\n' "$product"
      printf 'UI_OUT_DIR=%s\\n' "$out_dir"
      {
        for f in VERSION "products/\${product}/product.manifest.json" products/registry.json fingerprint/desktop/index.html fingerprint/desktop/package.json fingerprint/desktop/package-lock.json fingerprint/desktop/tsconfig.json fingerprint/desktop/vite.config.ts; do
          if [ -f "$f" ]; then printf '%s\\n' "$f"; fi
        done
        if [ -d fingerprint/desktop/src ]; then find fingerprint/desktop/src -type f | LC_ALL=C sort; fi
        if [ -d extensions ]; then find extensions -type f | LC_ALL=C sort; fi
      } | tr '\\n' '\\0' | xargs -0 -r sha256sum
    } | sha256sum | awk '{print $1}'
  )"
  local prev_hash=""
  if [ -f "$hash_file" ]; then prev_hash="$(cat "$hash_file" 2>/dev/null || true)"; fi
  if [ ${forceBuild ? '1' : '0'} -eq 0 ] && [ "$input_hash" = "$prev_hash" ] && [ -f "\${repo_out_dir}/index.html" ]; then
    touch "$hash_file" "$vite_cache" 2>/dev/null || true
    [ -f "$tsbuildinfo" ] && touch "$tsbuildinfo" 2>/dev/null || true
    echo "[remote-ops] UI build cache HIT (product=\${product}, inputs unchanged, sha256=\${input_hash:0:12}); reusing \${repo_out_dir}/"
    return 0
  fi
  echo "[remote-ops] UI build cache MISS (product=\${product}, out=\${repo_out_dir}, sha256=\${input_hash:0:12}); running incremental tsc + vite build..."
  (cd fingerprint/desktop && CAMOUFOX_PRODUCT="$product" CAMOUFOX_VITE_CACHE_DIR="$vite_cache" npx tsc --noEmit --incremental --tsBuildInfoFile "$tsbuildinfo" && CAMOUFOX_PRODUCT="$product" CAMOUFOX_VITE_CACHE_DIR="$vite_cache" npx vite build --emptyOutDir${viteOutDirFlag})
  printf '%s\\n' "$input_hash" > "$hash_file"
}
build_desktop_ui_cached
`.trim();
}

export function syncToRemote({
    repoRoot = REPO_ROOT,
    host = DEFAULT_REMOTE_HOST,
    remoteDir = DEFAULT_REMOTE_DIR,
    ensureDeps = 'none',
    dryRun = false,
    quiet = false
} = {}) {
    if (!quiet) {
        console.log(`[remote-ops] Incremental rsync -> ${host}:${remoteDir}`);
    }
    sshExec(host, `mkdir -p ${shellQuote(remoteDir)}`, { repoRoot });
    const rsyncArgs = buildRsyncPushArgs({ repoRoot, host, remoteDir, dryRun, quiet });
    runChecked('rsync', rsyncArgs, { cwd: repoRoot });

    if (!dryRun && ensureDeps && ensureDeps !== 'none') {
        const script = [
            buildRemotePrelude(remoteDir),
            buildEnsureDepsSnippet(ensureDeps, remoteDir)
        ].join('\n');
        sshExec(host, script, { repoRoot });
    }
}

export function pullDistFromRemote({
    repoRoot = REPO_ROOT,
    host = DEFAULT_REMOTE_HOST,
    remoteDir = DEFAULT_REMOTE_DIR,
    product = DEFAULT_PRODUCT_ID,
    useProductOutDir = false,
    outDir = null,
    dryRun = false,
    quiet = false
} = {}) {
    const outInfo = resolveProductUiOutDir({ product, useProductOutDir, outDir, repoRoot });
    const localDistDir = path.join(repoRoot, ...outInfo.repoOutDirRel.split('/'));
    fs.mkdirSync(localDistDir, { recursive: true });
    const beforeSnapshot = dryRun ? null : snapshotDirectoryChecksums(localDistDir);
    if (!quiet) {
        console.log(`[remote-ops] Pulling built UI dist <- ${host}:${remoteDir}/${outInfo.repoOutDirRel}/`);
    }
    const args = buildRsyncPullDistArgs({
        repoRoot,
        host,
        remoteDir,
        product: outInfo.productId,
        useProductOutDir,
        outDir: outInfo.desktopOutDirRel,
        dryRun,
        quiet
    });
    runChecked('rsync', args, { cwd: repoRoot });
    if (!dryRun && beforeSnapshot && beforeSnapshot.size > 0) {
        const stats = restoreUnchangedFileMtimes(localDistDir, beforeSnapshot);
        if (!quiet) {
            console.log(
                `[remote-ops] UI dist mtime preserve (${outInfo.repoOutDirRel}): ` +
                `${stats.preserved} unchanged, ${stats.updated} updated, ${stats.added} added, ${stats.removed} removed`
            );
        }
        return stats;
    }
    return null;
}

function runLocalShell(cmd, { cwd = REPO_ROOT, extraEnv = {} } = {}) {
    runChecked('bash', ['-lc', cmd], {
        cwd,
        env: {
            ...process.env,
            CAMOUFOX_REMOTE_EXEC: '1',
            ...extraEnv
        }
    });
}

function runRemoteCommand({
    host,
    remoteDir,
    command,
    ensureDeps = 'root',
    skipSync = false,
    quiet = false
}) {
    if (!skipSync) {
        syncToRemote({ host, remoteDir, ensureDeps: 'none', quiet });
    }
    const script = [
        buildRemotePrelude(remoteDir),
        buildEnsureDepsSnippet(ensureDeps, remoteDir),
        command
    ].filter(Boolean).join('\n');
    sshExec(host, script);
}

function handleStatus({ host, remoteDir }) {
    console.log(`[remote-ops] Host: ${host} | Remote workspace: ${remoteDir} | Cache: ${DEFAULT_REMOTE_CACHE_DIR}`);
    const script = `
set -e
export PATH=${shellQuote(DEFAULT_REMOTE_NODE_PATH)}:"$PATH"
echo "hostname: $(hostname)"
echo "kernel:   $(uname -srm)"
echo "cpus:     $(nproc)"
echo "memory:   $(free -h | awk '/^Mem:/ {print $3 \" used / \" $2 \" total (\" $7 \" avail)\"}')"
echo "disk(/):  $(df -h / | awk 'NR==2 {print $3 \" used / \" $2 \" total (\" $4 \" avail)\"}')"
echo "node:     $(which node) ($(node -v))"
echo "npm:      $(which npm) ($(npm -v))"
echo "rsync:    $(rsync --version | head -n 1)"
if [ -d ${shellQuote(remoteDir)} ]; then
  echo "workspace: EXISTS (${remoteDir})"
  du -sh ${shellQuote(remoteDir)} 2>/dev/null || true
  du -sh ${shellQuote(remoteDir + '/node_modules')} ${shellQuote(remoteDir + '/fingerprint/desktop/node_modules')} ${shellQuote(remoteDir + '/fingerprint/desktop/dist')} 2>/dev/null || true
else
  echo "workspace: NOT INITIALIZED YET (${remoteDir})"
fi
if [ -d ${shellQuote(DEFAULT_REMOTE_CACHE_DIR)} ]; then
  echo "--- shared build cache (${DEFAULT_REMOTE_CACHE_DIR}) ---"
  du -sh ${shellQuote(DEFAULT_REMOTE_CACHE_DIR)}/* 2>/dev/null || true
  du -sh ${shellQuote(DEFAULT_REMOTE_CACHE_DIR)} 2>/dev/null || true
fi
echo "--- cloud services ---"
systemctl is-active camoufox-cloud-gateway camoufox-studio-backend camoufox-knockd 2>/dev/null || true
`.trim();
    sshExec(host, script);
}

export function buildPruneSnippet({
    remoteDir = DEFAULT_REMOTE_DIR,
    pruneAll = false,
    product = null,
    staleDays = null,
    repoRoot = REPO_ROOT,
    env = process.env
} = {}) {
    const lines = [
        buildRemotePrelude(remoteDir),
        'rm -rf "$CAMOUFOX_REMOTE_CACHE_DIR/tmp"/* /root/.npm/_logs/* 2>/dev/null || true',
        'rm -f .remote-ops-lockhash-* 2>/dev/null || true'
    ];

    let clearedSpecific = false;
    if (pruneAll) {
        lines.push('rm -rf "$CAMOUFOX_REMOTE_CACHE_DIR/tsc"/* "$CAMOUFOX_REMOTE_CACHE_DIR/vite"/* "$CAMOUFOX_REMOTE_CACHE_DIR/state"/ui-hash-* 2>/dev/null || true');
        clearedSpecific = true;
    } else {
        if (product !== null && product !== undefined && String(product).trim() !== '') {
            const productId = resolveProductId(product, { repoRoot, env });
            const qProd = shellQuote(productId);
            lines.push(`echo "[remote-ops] Pruning tsc/vite/ui-hash caches for product=${productId}..."`);
            lines.push(`rm -rf "$CAMOUFOX_REMOTE_CACHE_DIR/tsc"/*/${qProd}.tsbuildinfo "$CAMOUFOX_REMOTE_CACHE_DIR/vite"/*/${qProd} "$CAMOUFOX_REMOTE_CACHE_DIR/state"/ui-hash-????????????-${qProd} 2>/dev/null || true`);
            clearedSpecific = true;
        }
        if (staleDays !== null && staleDays !== undefined) {
            const days = Number(staleDays);
            if (!Number.isInteger(days) || days < 1) {
                throw new Error(`Invalid --stale-days "${staleDays}" (expected positive integer >= 1).`);
            }
            lines.push(`echo "[remote-ops] Pruning stale workspace caches older than ${days} day(s)..."`);
            lines.push(`find "$CAMOUFOX_REMOTE_CACHE_DIR/tsc" -mindepth 1 -maxdepth 2 -mtime +${days} -exec rm -rf -- {} + 2>/dev/null || true`);
            lines.push(`find "$CAMOUFOX_REMOTE_CACHE_DIR/vite" -mindepth 1 -maxdepth 2 -mtime +${days} -exec rm -rf -- {} + 2>/dev/null || true`);
            lines.push(`find "$CAMOUFOX_REMOTE_CACHE_DIR/state" -mindepth 1 -maxdepth 1 \\( -name 'ui-hash-*' -o -name 'lockhash-*' \\) -mtime +${days} -exec rm -f -- {} + 2>/dev/null || true`);
            lines.push('find "$CAMOUFOX_REMOTE_CACHE_DIR/tsc" "$CAMOUFOX_REMOTE_CACHE_DIR/vite" -mindepth 1 -maxdepth 1 -type d -empty -delete 2>/dev/null || true');
            clearedSpecific = true;
        }
    }

    if (!clearedSpecific) {
        lines.push('echo "[remote-ops] Kept reusable npm/tsc/vite caches (pass --all, --product <id>, or --stale-days <N> to clear tsc/vite build caches)."');
    }

    lines.push('du -sh "$CAMOUFOX_REMOTE_CACHE_DIR"/* 2>/dev/null || true');
    lines.push('du -sh "$CAMOUFOX_REMOTE_CACHE_DIR" 2>/dev/null || true');
    return lines.join('\n');
}

function handlePrune({ host, remoteDir, restArgs, productArg, staleDays }) {
    const pruneAll = restArgs.includes('--all');
    const script = buildPruneSnippet({
        remoteDir,
        pruneAll,
        product: productArg,
        staleDays
    });
    sshExec(host, script);
}

function handleBuildUi({ host, remoteDir, pullDist, skipSync, quiet, forceBuild, product, useProductOutDir }) {
    const outInfo = resolveProductUiOutDir({ product, useProductOutDir });
    if (!outInfo.hasFrontend) {
        throw new Error(`Product "${outInfo.productId}" declares frontend: null and has no UI build target.`);
    }
    if (shouldExecuteDirectly()) {
        const viteOutDirFlag = outInfo.desktopOutDirRel === 'dist' ? '' : ` --outDir ${shellQuote(outInfo.desktopOutDirRel)}`;
        runLocalShell(`npm --prefix fingerprint/desktop exec -- tsc --noEmit && npm --prefix fingerprint/desktop exec -- vite build --emptyOutDir${viteOutDirFlag}`, {
            extraEnv: {
                CAMOUFOX_SKIP_XFRPC_LINK: '1',
                CAMOUFOX_ALLOW_LOCAL_UI: '1',
                CAMOUFOX_PRODUCT: outInfo.productId
            }
        });
        return;
    }
    runRemoteCommand({
        host,
        remoteDir,
        ensureDeps: 'desktop',
        skipSync,
        quiet,
        command: buildUiCachedSnippet({
            remoteDir,
            forceBuild,
            product: outInfo.productId,
            useProductOutDir,
            outDir: outInfo.desktopOutDirRel
        })
    });
    if (pullDist) {
        pullDistFromRemote({
            host,
            remoteDir,
            product: outInfo.productId,
            useProductOutDir,
            outDir: outInfo.desktopOutDirRel,
            quiet
        });
    }
}

export function resolveTestCommand(testArgs) {
    if (!testArgs || testArgs.length === 0) {
        return { cmd: TEST_SUITES.all, ensureDeps: 'root' };
    }
    const [first, ...rest] = testArgs;
    if (Object.prototype.hasOwnProperty.call(TEST_SUITES, first) && rest.length === 0) {
        return { cmd: TEST_SUITES[first], ensureDeps: 'root' };
    }
    if (Object.prototype.hasOwnProperty.call(TEST_SUITES, first) && rest.length > 0) {
        const quotedRest = rest.map(shellQuote).join(' ');
        return { cmd: `${TEST_SUITES[first]} ${quotedRest}`, ensureDeps: 'root' };
    }
    // Treat positional args as node --test targets / flags
    const quoted = testArgs.map(shellQuote).join(' ');
    return { cmd: `node --test ${quoted}`, ensureDeps: 'root' };
}

function handleTest({ host, remoteDir, restArgs, skipSync, quiet }) {
    const { cmd, ensureDeps } = resolveTestCommand(restArgs);
    if (shouldExecuteDirectly()) {
        runLocalShell(cmd);
        return;
    }
    runRemoteCommand({
        host,
        remoteDir,
        ensureDeps,
        skipSync,
        quiet,
        command: cmd
    });
}

function handleVerify({ host, remoteDir, restArgs, skipSync, quiet }) {
    const [kind = 'camoufox', ...extra] = restArgs;
    const base = VERIFY_SUITES[kind];
    if (!base) {
        throw new Error(`Unknown verify target "${kind}". Expected one of: ${Object.keys(VERIFY_SUITES).join(', ')}`);
    }
    const cmd = extra.length > 0 ? `${base} ${extra.map(shellQuote).join(' ')}` : base;
    if (shouldExecuteDirectly()) {
        runLocalShell(cmd);
        return;
    }
    runRemoteCommand({
        host,
        remoteDir,
        ensureDeps: 'root',
        skipSync,
        quiet,
        command: cmd
    });
}

function handleCheck({ host, remoteDir, skipSync, quiet }) {
    const cmd = [
        'node scripts/check-distribution.mjs pack',
        'node --check src/index.js',
        'node --check bin/gmail-account-creator.js',
        'node --check desktop/server.mjs',
        'node --check ops/cloud-server/gateway.mjs',
        'node --check ops/cloud-server/updater.mjs',
        'node --check ops/scripts/remote-ops.mjs',
        'node --check ops/scripts/publish-cloud-release.mjs'
    ].join(' && ');
    if (shouldExecuteDirectly()) {
        runLocalShell(cmd);
        return;
    }
    runRemoteCommand({
        host,
        remoteDir,
        ensureDeps: 'root',
        skipSync,
        quiet,
        command: cmd
    });
}

function handleExec({ host, remoteDir, restArgs, ensureDeps, skipSync, quiet }) {
    if (!restArgs || restArgs.length === 0) {
        throw new Error('Usage: remote-ops.mjs exec -- <command...>');
    }
    const cmd = restArgs.length === 1 ? restArgs[0] : restArgs.map(shellQuote).join(' ');
    if (shouldExecuteDirectly()) {
        runLocalShell(cmd);
        return;
    }
    runRemoteCommand({
        host,
        remoteDir,
        ensureDeps,
        skipSync,
        quiet,
        command: cmd
    });
}

function handleDeployCloud({ host, remoteDir, restArgs, skipSync, quiet, forceBuild }) {
    // 1. Incrementally build UI (reusing cached dist when inputs unchanged) & run preflight syntax checks on TP5
    if (!shouldExecuteDirectly()) {
        runRemoteCommand({
            host,
            remoteDir,
            ensureDeps: 'both',
            skipSync,
            quiet,
            command: [
                buildUiCachedSnippet({ remoteDir, forceBuild }),
                'node --check ops/cloud-server/gateway.mjs',
                'node --check ops/cloud-server/updater.mjs',
                'node --check desktop/server.mjs'
            ].join('\n')
        });
        pullDistFromRemote({ host, remoteDir, quiet });
    }
    // 2. Publish release tarball to Cloud Gateway via publish-cloud-release.mjs
    const publishArgs = ['ops/scripts/publish-cloud-release.mjs', ...restArgs];
    if (shouldExecuteDirectly()) {
        runChecked(process.execPath, publishArgs, { cwd: REPO_ROOT });
        return;
    }
    // Run publish-cloud-release directly on TP5 against local gateway (fast loopback upload) unless --local-upload is passed
    const localUpload = restArgs.includes('--local-upload');
    const filteredArgs = restArgs.filter((a) => a !== '--local-upload');
    if (localUpload) {
        runChecked(process.execPath, ['ops/scripts/publish-cloud-release.mjs', ...filteredArgs], { cwd: REPO_ROOT });
    } else {
        const quoted = filteredArgs.map(shellQuote).join(' ');
        const envExports = [];
        for (const key of ['CLOUD_SERVER_URL', 'CLOUD_ADMIN_USER', 'CLOUD_ADMIN_PASS']) {
            if (process.env[key]) {
                envExports.push(`export ${key}=${shellQuote(process.env[key])}`);
            }
        }
        const cmd = [...envExports, `node ops/scripts/publish-cloud-release.mjs ${quoted}`].join('\n');
        runRemoteCommand({
            host,
            remoteDir,
            ensureDeps: 'none',
            skipSync: true,
            quiet,
            command: cmd
        });
    }
}

export function parseCliArgs(argv = process.argv.slice(2), env = process.env) {
    const envProductRaw = typeof env?.CAMOUFOX_PRODUCT === 'string' && env.CAMOUFOX_PRODUCT.trim()
        ? env.CAMOUFOX_PRODUCT.trim()
        : null;
    const opts = {
        command: '',
        host: DEFAULT_REMOTE_HOST,
        remoteDir: DEFAULT_REMOTE_DIR,
        ensureDeps: 'root',
        product: resolveProductId(envProductRaw || DEFAULT_PRODUCT_ID, { env }),
        productArg: null,
        explicitProduct: Boolean(envProductRaw),
        useProductOutDir: false,
        staleDays: null,
        pullDist: true,
        skipSync: false,
        forceBuild: false,
        dryRun: false,
        quiet: false,
        help: false,
        restArgs: []
    };

    let seenDoubleDash = false;
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (seenDoubleDash) {
            opts.restArgs.push(a);
            continue;
        }
        if (a === '--') {
            seenDoubleDash = true;
            continue;
        }
        if (!opts.command && !a.startsWith('-')) {
            opts.command = a;
            continue;
        }
        if (!opts.command && (a === '--help' || a === '-h')) {
            opts.help = true;
            continue;
        }
        // Only consume remote-ops flags before restArgs for exec/deploy:cloud
        const passthroughCmd = opts.command === 'exec' || opts.command === 'deploy:cloud' || opts.command === 'verify';
        if (a === '--host' && argv[i + 1]) {
            opts.host = argv[++i];
        } else if (a.startsWith('--host=')) {
            opts.host = a.slice('--host='.length);
        } else if (a === '--remote-dir' && argv[i + 1]) {
            opts.remoteDir = argv[++i];
        } else if (a.startsWith('--remote-dir=')) {
            opts.remoteDir = a.slice('--remote-dir='.length);
        } else if (a === '--ensure-deps' && argv[i + 1]) {
            opts.ensureDeps = argv[++i];
        } else if (a.startsWith('--ensure-deps=')) {
            opts.ensureDeps = a.slice('--ensure-deps='.length);
        } else if (!passthroughCmd && a === '--product' && argv[i + 1]) {
            const raw = argv[++i];
            opts.productArg = resolveProductId(raw, { env });
            opts.product = opts.productArg;
            opts.explicitProduct = true;
        } else if (!passthroughCmd && a.startsWith('--product=')) {
            const raw = a.slice('--product='.length);
            opts.productArg = resolveProductId(raw, { env });
            opts.product = opts.productArg;
            opts.explicitProduct = true;
        } else if (!passthroughCmd && a === '--use-product-outdir') {
            opts.useProductOutDir = true;
        } else if (!passthroughCmd && a === '--stale-days' && argv[i + 1]) {
            const rawDays = argv[++i];
            const parsedDays = Number(rawDays);
            if (!Number.isInteger(parsedDays) || parsedDays < 1) {
                throw new Error(`Invalid --stale-days "${rawDays}" (expected positive integer >= 1).`);
            }
            opts.staleDays = parsedDays;
        } else if (!passthroughCmd && a.startsWith('--stale-days=')) {
            const rawDays = a.slice('--stale-days='.length);
            const parsedDays = Number(rawDays);
            if (!Number.isInteger(parsedDays) || parsedDays < 1) {
                throw new Error(`Invalid --stale-days "${rawDays}" (expected positive integer >= 1).`);
            }
            opts.staleDays = parsedDays;
        } else if (a === '--no-pull-dist') {
            opts.pullDist = false;
        } else if (a === '--skip-sync') {
            opts.skipSync = true;
        } else if (a === '--force-build') {
            opts.forceBuild = true;
        } else if (a === '--quiet') {
            opts.quiet = true;
        } else if (!passthroughCmd && a === '--dry-run') {
            opts.dryRun = true;
        } else if (!passthroughCmd && (a === '--help' || a === '-h')) {
            opts.help = true;
        } else {
            opts.restArgs.push(a);
        }
    }

    return opts;
}

function printUsage() {
    console.log(`Usage:
  node ops/scripts/remote-ops.mjs <command> [options] [-- args...]

Commands:
  status                         Check TP5 reachability, resources, cache usage & cloud services
  sync                           Incrementally rsync local workspace to TP5
  build:ui [--product <id>] [--use-product-outdir] [--force-build]
                                 Incremental cached UI build (tsc + vite) on TP5 & pull dist/
  test [suite|files...]          Run tests on TP5 (all|security|pool|farm|isolation|coherence|compat|traffic|version-guard|cloud|remote-ops|<files>)
  check                          Run syntax & distribution preflight checks on TP5
  verify [auto|full|camoufox]    Run verification scripts on TP5
  deploy:cloud [args...]         Cached remote UI build + syntax check + publish-cloud-release.mjs
  prune [--all] [--product <id>] [--stale-days <N>]
                                 Clean remote temp/logs (optionally per-product or stale workspace caches)
  exec -- <cmd...>               Incrementally sync and execute an arbitrary command on TP5

Options:
  --host <ssh-host>              SSH host alias (default: ${DEFAULT_REMOTE_HOST})
  --remote-dir <path>            Remote incremental workspace (default: ${DEFAULT_REMOTE_DIR})
  --ensure-deps <scope>          root | desktop | both | none (default: root for exec)
  --product <id>                 Target product ID or alias (default: ${DEFAULT_PRODUCT_ID}; admin -> platform-studio, client -> operator-client)
  --use-product-outdir           Use manifest frontend.outDir even for default product
  --stale-days <N>               For prune: remove workspace caches older than N days
  --force-build                  Bypass UI input-hash cache and re-run tsc + vite build
  --no-pull-dist                 Do not pull built UI dist back after build:ui
  --skip-sync                    Reuse already-synced remote files without running rsync push
  --dry-run                      Preview rsync changes (for sync)
  --quiet                        Reduce log verbosity

Environment:
  CAMOUFOX_REMOTE_HOST           Override SSH host (default: tp5)
  CAMOUFOX_REMOTE_DIR            Override remote workspace path
  CAMOUFOX_REMOTE_CACHE_DIR      Override single shared remote cache root (default: ${DEFAULT_REMOTE_CACHE_DIR})
  CAMOUFOX_PRODUCT               Default product ID for build:ui
  CAMOUFOX_SSH_IDENTITY_FILE     Explicit SSH IdentityFile override
  CAMOUFOX_SSH_KNOWN_HOSTS_FILE  Explicit SSH UserKnownHostsFile override
  CAMOUFOX_FORCE_LOCAL=1         Emergency local execution bypass on macOS
`);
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
        const opts = parseCliArgs(process.argv.slice(2));
        if (opts.help || !opts.command) {
            printUsage();
            process.exit(opts.help ? 0 : 1);
        }
        switch (opts.command) {
            case 'status':
                handleStatus(opts);
                break;
            case 'sync':
                syncToRemote({
                    host: opts.host,
                    remoteDir: opts.remoteDir,
                    ensureDeps: opts.ensureDeps === 'root' && !process.argv.includes('--ensure-deps') ? 'none' : opts.ensureDeps,
                    dryRun: opts.dryRun,
                    quiet: opts.quiet
                });
                break;
            case 'build:ui':
                handleBuildUi(opts);
                break;
            case 'test':
                handleTest(opts);
                break;
            case 'check':
                handleCheck(opts);
                break;
            case 'verify':
                handleVerify(opts);
                break;
            case 'deploy:cloud':
                handleDeployCloud(opts);
                break;
            case 'prune':
                handlePrune(opts);
                break;
            case 'exec':
                handleExec(opts);
                break;
            default:
                console.error(`[remote-ops] Unknown command: ${opts.command}`);
                printUsage();
                process.exit(1);
        }
    } catch (err) {
        console.error(`[remote-ops] ERROR: ${err?.message || err}`);
        process.exit(err?.exitCode || 1);
    }
}
