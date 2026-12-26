#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
    loadProductManifest,
    readCoreVersion,
    resolveProductId
} from './product-manifest.mjs';
import {
    matchGlob,
    matchesForbiddenArchiveGlob,
    runG1ManifestInterlock,
    runG2FrontendScan,
    runG3ArchiveAudit
} from './product-security-gate.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');
const DEFAULT_REPO_ROOT = (!fs.existsSync(path.join(_oneUp, 'package.json')) && fs.existsSync(path.join(_twoUp, 'package.json')))
    ? _twoUp
    : _oneUp;

function printUsage() {
    console.log(`Usage:
  node scripts/publish-cloud-release.mjs [--product <id>] [--server <url> --user <admin> --pass <pass>] [options]

Options:
  --product <id>      Target product ID or alias (default: platform-studio; e.g. promo-cloud, cloud-baas)
  --manifest <path>   Explicit path to product.manifest.json
  --server <url>      Cloud gateway base URL (e.g. https://156.240.236.16:8443)
  --user <username>   Admin username (or env CLOUD_ADMIN_USER)
  --pass <password>   Admin password (or env CLOUD_ADMIN_PASS)
  --insecure          Skip TLS certificate verification (for self-signed certs)
  --force             Force immediate restart even if active cloud streams exist
  --no-defer          Disable deferred restart when streams are busy (alias for --force)
  --bump [kind]       Bump version before packaging (patch|minor|major|X.Y.Z)
  --remote-build      Run incremental remote UI build on TP5 before packaging
  --skip-gate         Skip automatic L4 product security gate (for test harnesses only)
  --dry-run           Build tarball & print manifest/SHA-256 without uploading
  --out <path>        Save generated tarball to path (works standalone without --server)
  --health-timeout <ms>  Max wait time for /api/health recovery (default: 60000)
  --help              Show this help message
`);
}

export function parseArgs(argv = process.argv.slice(2)) {
    const opts = {
        product: '',
        manifest: '',
        server: process.env.CLOUD_SERVER_URL || '',
        user: process.env.CLOUD_ADMIN_USER || '',
        pass: process.env.CLOUD_ADMIN_PASS || '',
        insecure: false,
        force: false,
        deferWhenBusy: true,
        bump: null,
        remoteBuild: false,
        skipGate: false,
        dryRun: false,
        out: '',
        healthTimeoutMs: 60_000,
        help: false
    };

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            opts.help = true;
        } else if (arg === '--product' && argv[i + 1]) {
            opts.product = argv[++i];
        } else if (arg.startsWith('--product=')) {
            opts.product = arg.slice('--product='.length);
        } else if (arg === '--manifest' && argv[i + 1]) {
            opts.manifest = argv[++i];
        } else if (arg.startsWith('--manifest=')) {
            opts.manifest = arg.slice('--manifest='.length);
        } else if (arg === '--server' && argv[i + 1]) {
            opts.server = argv[++i];
        } else if (arg.startsWith('--server=')) {
            opts.server = arg.slice('--server='.length);
        } else if (arg === '--user' && argv[i + 1]) {
            opts.user = argv[++i];
        } else if (arg.startsWith('--user=')) {
            opts.user = arg.slice('--user='.length);
        } else if (arg === '--pass' && argv[i + 1]) {
            opts.pass = argv[++i];
        } else if (arg.startsWith('--pass=')) {
            opts.pass = arg.slice('--pass='.length);
        } else if (arg === '--insecure' || arg === '-k') {
            opts.insecure = true;
        } else if (arg === '--force') {
            opts.force = true;
            opts.deferWhenBusy = false;
        } else if (arg === '--no-defer') {
            opts.deferWhenBusy = false;
        } else if (arg === '--remote-build' || arg === '--build-ui') {
            opts.remoteBuild = true;
        } else if (arg === '--skip-gate') {
            opts.skipGate = true;
        } else if (arg === '--dry-run') {
            opts.dryRun = true;
        } else if (arg === '--out' && argv[i + 1]) {
            opts.out = argv[++i];
        } else if (arg.startsWith('--out=')) {
            opts.out = arg.slice('--out='.length);
        } else if (arg === '--health-timeout' && argv[i + 1]) {
            opts.healthTimeoutMs = Math.max(5_000, Number(argv[++i]) || 60_000);
        } else if (arg === '--bump') {
            const next = argv[i + 1];
            if (next && !next.startsWith('-')) {
                opts.bump = next;
                i += 1;
            } else {
                opts.bump = 'patch';
            }
        } else if (arg.startsWith('--bump=')) {
            opts.bump = arg.slice('--bump='.length) || 'patch';
        }
    }

    opts.server = String(opts.server || '').replace(/\/+$/, '');
    return opts;
}

const EXCLUDED_DIR_NAMES = new Set([
    'node_modules',
    '.git',
    '__pycache__',
    'dist',
    'target',
    'data',
    '.DS_Store'
]);

function resolveSafeIntraRepoTarget(realRepoRoot, absPath) {
    let realTarget;
    try {
        realTarget = fs.realpathSync(absPath);
    } catch {
        return null;
    }
    if (realTarget !== realRepoRoot && !realTarget.startsWith(realRepoRoot + path.sep)) {
        return null;
    }
    return realTarget;
}

function walkAllowlistedFiles(repoRoot, relDir, { excludeSubdirs = new Set(), allowDist = false, _realRepoRoot = null } = {}) {
    const out = [];
    const realRepoRoot = _realRepoRoot || fs.realpathSync(repoRoot);
    const absDir = path.join(repoRoot, relDir);
    if (!fs.existsSync(absDir)) return out;
    if (!resolveSafeIntraRepoTarget(realRepoRoot, absDir)) return out;

    const entries = fs.readdirSync(absDir, { withFileTypes: true });
    for (const ent of entries) {
        if (ent.name === '.DS_Store' || ent.name.startsWith('._')) continue;
        if (ent.name === '.env' || (ent.name.startsWith('.env.') && ent.name !== '.env.example')) continue;
        const childRel = `${relDir}/${ent.name}`;
        if (excludeSubdirs.has(childRel)) continue;
        const absChild = path.join(absDir, ent.name);
        let lstat;
        try {
            lstat = fs.lstatSync(absChild);
        } catch {
            continue;
        }
        let targetStat = lstat;
        if (lstat.isSymbolicLink()) {
            const safeReal = resolveSafeIntraRepoTarget(realRepoRoot, absChild);
            if (!safeReal) continue;
            try {
                targetStat = fs.statSync(safeReal);
            } catch {
                continue;
            }
        }
        if (targetStat.isDirectory()) {
            if (EXCLUDED_DIR_NAMES.has(ent.name) && !(allowDist && ent.name === 'dist')) continue;
            out.push(...walkAllowlistedFiles(repoRoot, childRel, { excludeSubdirs, allowDist, _realRepoRoot: realRepoRoot }));
        } else if (targetStat.isFile()) {
            out.push(childRel);
        }
    }
    return out;
}

export function collectReleaseFiles(repoRoot = DEFAULT_REPO_ROOT) {
    return collectReleaseEntries(repoRoot).map((entry) => entry.dst).sort();
}

// ---- 摄像头注入模块：唯一口径 ----
// 源码仍写在 camera/inject/（开发/CLI 口径），但发布物里一律映射到 shared/camera-inject/：
//   1. 云端 updater 的白名单只有 cloud-server/ desktop/ src/ shared/ scripts/，
//      任何 camera/** 条目都会在 apply 时被 PATH_NOT_ALLOWLISTED 拒掉；
//   2. shared/ 是所有客户端补丁白名单（desktop/ src/ shared/）的交集，唯一能跨版本无痛热更。
// sources.json 是运行态用户数据（真实人像），永不进发布物。
export const CAMERA_INJECT_SOURCE_DIR = 'camera/inject';
export const CAMERA_INJECT_CANONICAL_DIR = 'shared/camera-inject';
export const CAMERA_INJECT_MODULE_RE = /\.mjs$/i;
export const CAMERA_INJECT_STORE_FILE = 'sources.json';
export const CLOUD_BUNDLED_EXTENSIONS = Object.freeze(['google-antigravity', 'account-vault']);
export const CLOUD_EXTENSIONS_CANONICAL_DIR = 'shared/extensions';

/**
 * 收集发布清单：每条 { src, dst }，src 是仓库内真实可读路径，dst 是 tarball 内路径。
 * 绝大多数文件 src === dst；摄像头注入模块是唯一的重映射（camera/inject → shared/camera-inject）。
 */
export function collectReleaseEntries(repoRoot = DEFAULT_REPO_ROOT) {
    const entries = new Map();
    const add = (src, dst = src) => {
        if (!entries.has(dst)) entries.set(dst, { src, dst });
    };
    const realRepoRoot = fs.realpathSync(repoRoot);

    // 1. cloud-server/ excluding cloud-server/data/
    for (const rel of walkAllowlistedFiles(repoRoot, 'cloud-server', {
        excludeSubdirs: new Set(['cloud-server/data']),
        _realRepoRoot: realRepoRoot
    })) {
        add(rel);
    }

    // 2. desktop/*.mjs, desktop/*.py, desktop/package.json, desktop/vendor/extensions/**, and desktop/dist/ (if present)
    const desktopDir = path.join(repoRoot, 'desktop');
    if (fs.existsSync(desktopDir) && resolveSafeIntraRepoTarget(realRepoRoot, desktopDir)) {
        for (const ent of fs.readdirSync(desktopDir, { withFileTypes: true })) {
            if (!ent.isFile()) continue;
            if (ent.name.startsWith('.') || ent.name.includes('.sync-')) continue;
            if (ent.name.endsWith('.mjs') || ent.name.endsWith('.py') || ent.name === 'package.json') {
                add(`desktop/${ent.name}`);
            }
        }
        for (const rel of walkAllowlistedFiles(repoRoot, 'desktop/core', {
            _realRepoRoot: realRepoRoot
        })) {
            add(rel);
        }
        for (const rel of walkAllowlistedFiles(repoRoot, 'desktop/vendor/extensions', {
            _realRepoRoot: realRepoRoot
        })) {
            add(rel);
        }
        for (const rel of walkAllowlistedFiles(repoRoot, 'desktop/dist', {
            allowDist: true,
            _realRepoRoot: realRepoRoot
        })) {
            add(rel);
        }
    }

    // 3. src/ and shared/ (safely dereferences 1+3 intra-repo symlinks like src/camoufox -> ../fingerprint/src/camoufox
    //    and src/transport -> ../fingerprint/src/transport, plus shared/contracts/)
    for (const rel of walkAllowlistedFiles(repoRoot, 'src', { _realRepoRoot: realRepoRoot })) {
        add(rel);
    }
    for (const rel of walkAllowlistedFiles(repoRoot, 'fingerprint/src/transport', { _realRepoRoot: realRepoRoot })) {
        const suffix = rel.slice('fingerprint/src/transport/'.length);
        if (suffix) add(rel, `src/transport/${suffix}`);
    }
    for (const rel of walkAllowlistedFiles(repoRoot, 'shared', { _realRepoRoot: realRepoRoot })) {
        add(rel);
    }
    for (const rel of walkAllowlistedFiles(repoRoot, 'fingerprint/shared/contracts', { _realRepoRoot: realRepoRoot })) {
        const suffix = rel.slice('fingerprint/shared/contracts/'.length);
        if (suffix) add(rel, `shared/contracts/${suffix}`);
    }

    // 3.4 Bundled extensions for Studio/Gateway parity: map extensions/{google-antigravity,account-vault}/**
    //     into shared/extensions/** so existing updater.mjs ALLOWED_PREFIXES ('shared/') accepts them cleanly.
    for (const extId of CLOUD_BUNDLED_EXTENSIONS) {
        const extRelDir = `extensions/${extId}`;
        for (const rel of walkAllowlistedFiles(repoRoot, extRelDir, { _realRepoRoot: realRepoRoot })) {
            const suffix = rel.slice(extRelDir.length + 1);
            if (!suffix) continue;
            add(rel, `${CLOUD_EXTENSIONS_CANONICAL_DIR}/${extId}/${suffix}`);
        }
    }

    // 3.5 摄像头注入模块：camera/inject/*.mjs → shared/camera-inject/*.mjs（只搬 .mjs，绝不带 sources.json）
    const cameraDir = path.join(repoRoot, CAMERA_INJECT_SOURCE_DIR);
    if (fs.existsSync(cameraDir)) {
        for (const rel of walkAllowlistedFiles(repoRoot, CAMERA_INJECT_SOURCE_DIR, { _realRepoRoot: realRepoRoot })) {
            const base = rel.slice(CAMERA_INJECT_SOURCE_DIR.length + 1);
            if (!base || base.includes('/')) continue;
            if (!CAMERA_INJECT_MODULE_RE.test(base)) continue;
            if (base === CAMERA_INJECT_STORE_FILE) continue;
            add(rel, `${CAMERA_INJECT_CANONICAL_DIR}/${base}`);
        }
    }

    // 3.6 Fingerprint runtime diagnostic/attribution scripts + 16 MiB Zstd streaming sync dictionary trainer
    const runtimeScripts = [
        'audit-adspower-profiles.js',
        'ensure-camoufox-baseline.js',
        'query-traffic-attribution.js',
        'verify-camoufox-coherence.js'
    ];
    for (const scriptName of runtimeScripts) {
        const candFp = path.join('fingerprint', 'scripts', scriptName);
        const candOps = path.join('ops', 'scripts', scriptName);
        const candRoot = path.join('scripts', scriptName);
        if (fs.existsSync(path.join(repoRoot, candFp))) {
            add(candFp, `scripts/${scriptName}`);
        } else if (fs.existsSync(path.join(repoRoot, candOps))) {
            add(candOps, `scripts/${scriptName}`);
        } else if (fs.existsSync(path.join(repoRoot, candRoot))) {
            add(candRoot, `scripts/${scriptName}`);
        }
    }
    const queryAttrSrc = fs.existsSync(path.join(repoRoot, 'fingerprint', 'scripts', 'query-traffic-attribution.js'))
        ? 'fingerprint/scripts/query-traffic-attribution.js'
        : (fs.existsSync(path.join(repoRoot, 'scripts', 'query-traffic-attribution.js')) ? 'scripts/query-traffic-attribution.js' : '');
    if (queryAttrSrc) {
        add(queryAttrSrc, 'shared/query-traffic-attribution.js');
    }

    const trainDictSrc = fs.existsSync(path.join(repoRoot, 'ops', 'scripts', 'train-sync-dict.mjs'))
        ? 'ops/scripts/train-sync-dict.mjs'
        : (fs.existsSync(path.join(repoRoot, 'scripts', 'train-sync-dict.mjs')) ? 'scripts/train-sync-dict.mjs' : '');
    if (trainDictSrc) {
        add(trainDictSrc, 'scripts/train-sync-dict.mjs');
    }

    // 4. Root package.json and package-lock.json
    for (const rootFile of ['package.json', 'package-lock.json']) {
        const abs = path.join(repoRoot, rootFile);
        if (fs.existsSync(abs) && fs.lstatSync(abs).isFile()) {
            add(rootFile);
        }
    }

    return [...entries.values()].sort((a, b) => (a.dst < b.dst ? -1 : a.dst > b.dst ? 1 : 0));
}

export function readReleaseVersion(repoRoot = DEFAULT_REPO_ROOT) {
    for (const candidate of ['desktop/package.json', 'package.json']) {
        const abs = path.join(repoRoot, candidate);
        if (fs.existsSync(abs)) {
            try {
                const pkg = JSON.parse(fs.readFileSync(abs, 'utf8'));
                if (pkg?.version) return String(pkg.version).trim();
            } catch {
                // ignore
            }
        }
    }
    return '0.0.0';
}

// 云端 updater 的真实白名单（ops/cloud-server/updater.mjs ALLOWED_PREFIXES / ALLOWED_EXACT_FILES）。
// 在打包阶段先自检一遍：任何越界条目在这里就抛，而不是等上传后被 apply 拒掉。
const CLOUD_PATCH_PREFIXES = ['cloud-server/', 'desktop/', 'src/', 'shared/', 'scripts/', 'extensions/'];
const CLOUD_PATCH_EXACT_FILES = new Set(['package.json', 'package-lock.json', '.release-meta.json']);

export function isCloudPatchPath(rel) {
    const clean = String(rel || '').replace(/\/+$/, '');
    if (!clean || clean === '.') return false;
    if (clean === '.env' || clean.startsWith('cloud-server/data/') || clean === 'cloud-server/data') return false;
    if (CLOUD_PATCH_EXACT_FILES.has(clean)) return true;
    return CLOUD_PATCH_PREFIXES.some((prefix) => clean === prefix.slice(0, -1) || clean.startsWith(prefix));
}

function readGitShaSafe(repoRoot) {
    try {
        return execFileSync('git', ['rev-parse', 'HEAD'], {
            cwd: repoRoot,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore'],
            timeout: 3000
        }).trim() || null;
    } catch {
        return null;
    }
}

function extractStaticBaseFromGlob(pattern) {
    const clean = String(pattern || '').trim().replace(/\\/g, '/').replace(/^\/+/, '');
    if (!clean) return '';
    const segments = clean.split('/');
    const staticSegs = [];
    for (const seg of segments) {
        if (/[*?[\]]/.test(seg)) break;
        staticSegs.push(seg);
    }
    return staticSegs.join('/');
}

export function mapProductSourcePathToReleaseDst(srcRel, manifest) {
    const clean = String(srcRel || '').trim().replace(/\\/g, '/').replace(/^\/+/, '');
    const frontendOutDir = manifest?.frontend?.outDir
        ? String(manifest.frontend.outDir).replace(/\\/g, '/').replace(/^\/+|\/+$/g, '')
        : '';
    if (frontendOutDir) {
        const frontendPrefix = `fingerprint/desktop/${frontendOutDir}/`;
        if (clean.startsWith(frontendPrefix)) {
            return `cloud-server/public-app/${clean.slice(frontendPrefix.length)}`;
        }
    }
    if (clean.startsWith('ops/cloud-server/')) {
        return `cloud-server/${clean.slice('ops/cloud-server/'.length)}`;
    }
    if (clean.startsWith('fingerprint/src/')) {
        return `src/${clean.slice('fingerprint/src/'.length)}`;
    }
    if (clean.startsWith('fingerprint/shared/')) {
        return `shared/${clean.slice('fingerprint/shared/'.length)}`;
    }
    if (clean.startsWith('fingerprint/desktop/')) {
        return `desktop/${clean.slice('fingerprint/desktop/'.length)}`;
    }
    if (clean.startsWith('extensions/')) {
        return clean;
    }
    return clean;
}

/**
 * Strictly manifest-driven collector for non-default cloud products (e.g. promo-cloud, cloud-baas).
 * Walks ONLY subtrees explicitly declared in manifest.packaging.include — NEVER dereferences root `src/`.
 */
export function collectProductReleaseEntries(repoRoot = DEFAULT_REPO_ROOT, manifest) {
    if (!manifest || typeof manifest !== 'object') {
        throw new Error('collectProductReleaseEntries requires a valid product manifest');
    }
    const includes = Array.isArray(manifest.packaging?.include) ? manifest.packaging.include : [];
    const excludes = Array.isArray(manifest.packaging?.exclude) ? manifest.packaging.exclude : [];
    const forbiddenGlobs = Array.isArray(manifest.securityGate?.forbiddenArchiveGlobs)
        ? manifest.securityGate.forbiddenArchiveGlobs
        : [];

    if (includes.length === 0) {
        throw new Error(`Product "${manifest.id}" manifest has empty packaging.include`);
    }

    const realRepoRoot = fs.realpathSync(repoRoot);
    const candidateFiles = new Set();

    const walkStrictDir = (relDir) => {
        const absDir = path.join(repoRoot, relDir);
        if (!fs.existsSync(absDir)) return;
        const realDir = resolveSafeIntraRepoTarget(realRepoRoot, absDir);
        if (!realDir) return;
        for (const ent of fs.readdirSync(absDir, { withFileTypes: true })) {
            if (ent.name === '.DS_Store' || ent.name.startsWith('._')) continue;
            if (ent.name === '.env' || (ent.name.startsWith('.env.') && ent.name !== '.env.example')) continue;
            if (ent.name === 'node_modules' || ent.name === '.git' || ent.name === '__pycache__' || ent.name === 'target') continue;
            const childRel = relDir ? `${relDir}/${ent.name}` : ent.name;
            if (childRel === 'ops/cloud-server/data' || childRel.startsWith('ops/cloud-server/data/')) continue;
            const absChild = path.join(absDir, ent.name);
            let lstat;
            try {
                lstat = fs.lstatSync(absChild);
            } catch {
                continue;
            }
            let targetStat = lstat;
            if (lstat.isSymbolicLink()) {
                const safeReal = resolveSafeIntraRepoTarget(realRepoRoot, absChild);
                if (!safeReal) continue;
                try {
                    targetStat = fs.statSync(safeReal);
                } catch {
                    continue;
                }
            }
            if (targetStat.isDirectory()) {
                walkStrictDir(childRel);
            } else if (targetStat.isFile()) {
                candidateFiles.add(childRel);
            }
        }
    };

    for (const pattern of includes) {
        const base = extractStaticBaseFromGlob(pattern);
        if (!base) continue;
        // Never allow bare root `src` symlink dereferencing in strict product mode
        if (base === 'src' || base.startsWith('src/')) {
            throw new Error(`Strict product manifest "${manifest.id}" must reference fingerprint/src/... instead of root symlink "${pattern}"`);
        }
        const absBase = path.join(repoRoot, base);
        if (!fs.existsSync(absBase)) continue;
        const safeReal = resolveSafeIntraRepoTarget(realRepoRoot, absBase);
        if (!safeReal) continue;
        const st = fs.statSync(safeReal);
        if (st.isFile()) {
            candidateFiles.add(base);
        } else if (st.isDirectory()) {
            walkStrictDir(base);
        }
    }

    const entries = new Map();
    const add = (src, dst) => {
        if (!entries.has(dst)) entries.set(dst, { src, dst });
    };

    for (const srcRel of [...candidateFiles].sort()) {
        if (!includes.some((glob) => matchGlob(srcRel, glob))) continue;
        if (excludes.some((glob) => matchGlob(srcRel, glob))) continue;
        if (matchesForbiddenArchiveGlob(srcRel, forbiddenGlobs)) continue;
        const dstRel = mapProductSourcePathToReleaseDst(srcRel, manifest);
        if (matchesForbiddenArchiveGlob(dstRel, forbiddenGlobs)) continue;
        add(srcRel, dstRel);
    }

    // Include root package.json so extracted standalone ESM modules resolve `"type": "module"` cleanly
    const rootPkg = path.join(repoRoot, 'package.json');
    if (fs.existsSync(rootPkg) && fs.lstatSync(rootPkg).isFile()) {
        add('package.json', 'package.json');
    }

    return [...entries.values()].sort((a, b) => (a.dst < b.dst ? -1 : a.dst > b.dst ? 1 : 0));
}

// An on-host patch can omit dependencies only when the deployed bytes match
// the checked staging tree. Never turn an unexpected difference into an upload.
function selectPatchFiles(files, stageDir, { liveRoot, include }) {
    if (!Array.isArray(include) || !include.length) throw new Error('Empty cloud patch selection');
    const root = fs.realpathSync(liveRoot);
    const requested = new Set(include);
    const selected = [];
    for (const rel of files) {
        if (requested.delete(rel)) {
            selected.push(rel);
            continue;
        }
        const live = path.join(root, rel);
        if (!fs.existsSync(live) || fs.realpathSync(live) !== live || !fs.statSync(live).isFile()
            || !fs.readFileSync(live).equals(fs.readFileSync(path.join(stageDir, rel)))) {
            throw new Error(`Cloud patch dependency missing or different: ${rel}`);
        }
    }
    if (requested.size) throw new Error(`Cloud patch file not staged: ${[...requested].join(', ')}`);
    return selected;
}

export function buildReleaseTarball(repoRoot = DEFAULT_REPO_ROOT, {
    outPath = '',
    patch = null,
    product = '',
    manifestPath = '',
    skipGate = false
} = {}) {
    const explicitManifest = Boolean(manifestPath && String(manifestPath).trim());
    const explicitProduct = Boolean(product && String(product).trim());

    let loadedManifest = null;
    let productId = 'platform-studio';
    if (explicitManifest) {
        loadedManifest = JSON.parse(fs.readFileSync(path.resolve(manifestPath), 'utf8'));
        productId = String(loadedManifest?.id || 'platform-studio').trim();
    } else if (explicitProduct) {
        productId = resolveProductId(product, { repoRoot });
        loadedManifest = loadProductManifest(productId, { repoRoot });
    } else if (fs.existsSync(path.join(repoRoot, 'products', 'platform-studio', 'product.manifest.json'))) {
        try {
            loadedManifest = JSON.parse(
                fs.readFileSync(path.join(repoRoot, 'products', 'platform-studio', 'product.manifest.json'), 'utf8')
            );
        } catch {
            loadedManifest = null;
        }
    }

    const useStrictManifestMode = Boolean(explicitManifest || (explicitProduct && productId !== 'platform-studio'));
    const entries = useStrictManifestMode
        ? collectProductReleaseEntries(repoRoot, loadedManifest)
        : collectReleaseEntries(repoRoot);

    if (entries.length === 0) {
        throw new Error(`No allowlisted release files found to package for product "${productId}"`);
    }
    for (const entry of entries) {
        if (!isCloudPatchPath(entry.dst)) {
            throw new Error(`Release entry outside cloud updater allowlist: ${entry.dst} (source: ${entry.src})`);
        }
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-publish-release-'));
    const stageDir = path.join(tmpDir, 'stage');
    const listPath = path.join(tmpDir, 'files.txt');
    const tarPath = outPath ? path.resolve(outPath) : path.join(tmpDir, 'cloud-release.tar.gz');

    try {
        // Materialize allowlisted files as regular files (zero symlinks) so 1+3 intra-repo symlinks
        // pack cleanly and satisfy updater.mjs strict SYMLINK_FORBIDDEN verification.
        fs.mkdirSync(stageDir, { recursive: true });
        for (const entry of entries) {
            const srcAbs = fs.realpathSync(path.join(repoRoot, entry.src));
            const dstAbs = path.join(stageDir, entry.dst);
            fs.mkdirSync(path.dirname(dstAbs), { recursive: true });
            fs.copyFileSync(srcAbs, dstAbs);
        }

        // Static relative-import completeness preflight across staged Cloud + Studio runtime modules:
        // prevents ever shipping a cloud release tarball that fails cold-boot in a clean directory!
        const runtimeImportCheckPrefixes = [
            'cloud-server/',
            'desktop/',
            'src/camoufox/',
            'src/transport/',
            'src/utils/',
            'shared/',
            'scripts/',
            'extensions/'
        ];
        const staticImportRe = /(?:^|\n)\s*import\s+(?:[^'"]*?\s+from\s+)?['"](\.[^'"]+)['"]/g;
        const missingImports = [];
        for (const entry of entries) {
            if (!/\.(?:mjs|js)$/i.test(entry.dst)) continue;
            if (!runtimeImportCheckPrefixes.some((p) => entry.dst.startsWith(p))) continue;
            if (
                entry.dst.startsWith('desktop/dist/')
                || entry.dst.startsWith('desktop/dist-profiles/')
                || entry.dst.startsWith('cloud-server/public/')
                || entry.dst.startsWith('cloud-server/public-app/')
            ) {
                continue;
            }
            const fileAbs = path.join(stageDir, entry.dst);
            const srcText = fs.readFileSync(fileAbs, 'utf8');
            let m;
            staticImportRe.lastIndex = 0;
            while ((m = staticImportRe.exec(srcText)) !== null) {
                const spec = m[1];
                const resolved = path.resolve(path.dirname(fileAbs), spec);
                if (!fs.existsSync(resolved)) {
                    const relTarget = path.relative(stageDir, resolved).replace(/\\/g, '/');
                    missingImports.push(`${entry.dst} -> ${spec} (missing ${relTarget})`);
                }
            }
        }
        if (missingImports.length > 0) {
            throw new Error(`Cloud release tarball failed static import completeness preflight:\n  - ${missingImports.join('\n  - ')}`);
        }

        const version = useStrictManifestMode && loadedManifest?.version
            ? String(loadedManifest.version).trim()
            : readReleaseVersion(repoRoot);
        const mappedCloudEntry = loadedManifest?.packaging?.cloudEntry
            ? mapProductSourcePathToReleaseDst(loadedManifest.packaging.cloudEntry, loadedManifest)
            : 'cloud-server/gateway.mjs';
        const releaseMeta = {
            schema: 1,
            product: productId,
            version,
            coreVersion: readCoreVersion(repoRoot) || null,
            gitSha: readGitShaSafe(repoRoot),
            executionPolicy: loadedManifest?.executionPolicy || 'hybrid',
            cloudEntry: mappedCloudEntry,
            sourceCloudEntry: loadedManifest?.packaging?.cloudEntry || 'ops/cloud-server/gateway.mjs',
            builtAt: new Date().toISOString()
        };

        const staged = entries.map((entry) => entry.dst);
        let files;
        if (patch) {
            files = selectPatchFiles(staged, stageDir, patch);
        } else {
            // Default platform-studio compatibility bundles place release metadata under `shared/.release-meta.json`
            // so legacy live updaters (allowlist: cloud-server/, desktop/, src/, shared/, scripts/) accept first-time
            // hot upgrades cleanly without 400 PATH_NOT_ALLOWLISTED. Strict cloud-only products keep root `.release-meta.json`.
            const metaRel = useStrictManifestMode ? '.release-meta.json' : 'shared/.release-meta.json';
            const metaAbs = path.join(stageDir, metaRel);
            fs.mkdirSync(path.dirname(metaAbs), { recursive: true });
            fs.writeFileSync(
                metaAbs,
                `${JSON.stringify(releaseMeta, null, 2)}\n`,
                'utf8'
            );
            files = staged.includes(metaRel) ? staged : [metaRel, ...staged];
        }

        fs.mkdirSync(path.dirname(tarPath), { recursive: true });
        fs.writeFileSync(listPath, `${files.join('\n')}\n`, 'utf8');
        execFileSync(
            'tar',
            ['-czf', tarPath, '-C', stageDir, '-T', listPath],
            {
                env: { ...process.env, COPYFILE_DISABLE: '1' },
                stdio: ['ignore', 'pipe', 'pipe']
            }
        );

        // Run L4 product security gate (G1+G2+G3) by default for manifest-mode or explicit product builds
        let gateReport = null;
        if (!patch && !skipGate && loadedManifest && (useStrictManifestMode || explicitProduct)) {
            const g1 = runG1ManifestInterlock({ product: productId, manifest: loadedManifest, repoRoot });
            const g3 = runG3ArchiveAudit({ manifest: loadedManifest, artifactPath: tarPath });
            const g2 = runG2FrontendScan({
                manifest: loadedManifest,
                extractedArtifactDir: stageDir,
                repoRoot
            });
            const gateList = [g1, g2, g3];
            const gatePassed = gateList.every((g) => g.passed);
            gateReport = {
                layer: 'L4',
                product: productId,
                passed: gatePassed,
                gates: gateList
            };
            if (!gatePassed) {
                if (outPath) {
                    try { fs.rmSync(tarPath, { force: true }); } catch { /* ignore */ }
                }
                const failedSummary = gateList
                    .filter((g) => !g.passed)
                    .map((g) => `${g.gateId}: ${g.culprit?.summary || g.actual}`)
                    .join(' | ');
                throw new Error(`Product security gate blocked release for "${productId}": ${failedSummary}`);
            }
        }

        const buffer = fs.readFileSync(tarPath);
        const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
        return {
            buffer,
            sha256,
            size: buffer.length,
            fileCount: files.length,
            files,
            version,
            product: productId,
            releaseMeta,
            gateReport,
            savedPath: outPath ? tarPath : null
        };
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

export function httpRequest(urlString, {
    method = 'GET',
    headers = {},
    body = null,
    insecure = false,
    timeoutMs = 120_000
} = {}) {
    return new Promise((resolve, reject) => {
        const u = new URL(urlString);
        const isHttps = u.protocol === 'https:';
        const transport = isHttps ? https : http;
        const reqHeaders = { ...headers };
        if (body !== null && reqHeaders['Content-Length'] === undefined && reqHeaders['content-length'] === undefined) {
            reqHeaders['Content-Length'] = Buffer.byteLength(body);
        }

        const req = transport.request({
            protocol: u.protocol,
            hostname: u.hostname,
            port: u.port || (isHttps ? 443 : 80),
            path: `${u.pathname}${u.search}`,
            method,
            headers: reqHeaders,
            rejectUnauthorized: isHttps ? !insecure : undefined,
            timeout: timeoutMs
        }, (res) => {
            const chunks = [];
            res.on('data', (chunk) => chunks.push(chunk));
            res.on('end', () => {
                const rawBuffer = Buffer.concat(chunks);
                const text = rawBuffer.toString('utf8');
                let json = null;
                try {
                    json = text ? JSON.parse(text) : null;
                } catch {
                    json = null;
                }
                resolve({
                    status: res.statusCode || 0,
                    headers: res.headers,
                    text,
                    json
                });
            });
        });

        req.on('timeout', () => {
            req.destroy(new Error(`Request timed out after ${timeoutMs}ms: ${method} ${urlString}`));
        });
        req.on('error', reject);
        if (body !== null) {
            req.write(body);
        }
        req.end();
    });
}

function extractSessionCookie(setCookieHeader) {
    const list = Array.isArray(setCookieHeader)
        ? setCookieHeader
        : (setCookieHeader ? [setCookieHeader] : []);
    for (const raw of list) {
        const pair = String(raw).split(';')[0].trim();
        if (pair.startsWith('cfx_cloud_token=')) {
            return pair;
        }
    }
    return list[0] ? String(list[0]).split(';')[0].trim() : '';
}

async function pollHealth(serverUrl, { expectedVersion, insecure, timeoutMs = 60_000 } = {}) {
    const deadline = Date.now() + timeoutMs;
    let lastError = null;
    let lastBody = null;

    while (Date.now() < deadline) {
        try {
            const res = await httpRequest(`${serverUrl}/api/health`, {
                method: 'GET',
                insecure,
                timeoutMs: 5_000
            });
            if (res.status >= 200 && res.status < 300 && res.json) {
                lastBody = res.json;
                const reportedVersion = res.json.version || res.json.release?.version || null;
                if (!expectedVersion || !reportedVersion || reportedVersion === expectedVersion) {
                    return { ok: true, status: res.status, health: res.json };
                }
            }
        } catch (err) {
            lastError = err?.message || String(err);
        }
        await new Promise((r) => setTimeout(r, 1500));
    }

    return {
        ok: false,
        lastError,
        lastBody
    };
}

export async function publishRelease(opts, repoRoot = DEFAULT_REPO_ROOT) {
    if (opts.patch && !opts.dryRun && !['127.0.0.1', '[::1]'].includes(new URL(opts.server).hostname)) {
        throw new Error('Cloud patches require the local gateway on the deployment host');
    }
    if (opts.remoteBuild) {
        const remoteOps = path.join(repoRoot, 'ops', 'scripts', 'remote-ops.mjs');
        const uiArgs = [remoteOps, 'build:ui'];
        if (opts.product) uiArgs.push('--product', opts.product, '--use-product-outdir');
        console.log('[publish-release] Running incremental remote UI build on TP5...');
        execFileSync(process.execPath, uiArgs, {
            cwd: repoRoot,
            stdio: 'inherit'
        });
    }

    if (opts.bump) {
        const bumpScript = path.join(repoRoot, 'desktop', 'scripts', 'bump-version.mjs');
        if (!fs.existsSync(bumpScript)) {
            throw new Error(`Version bump script not found: ${bumpScript}`);
        }
        const bumpArgs = [bumpScript, opts.bump];
        if (opts.product) bumpArgs.push('--product', opts.product);
        console.log(`[publish-release] Bumping version (${opts.bump})...`);
        execFileSync(process.execPath, bumpArgs, {
            cwd: repoRoot,
            stdio: 'inherit'
        });
    }

    console.log(`[publish-release] Packaging allowlisted release files${opts.product ? ` (product=${opts.product})` : ''}...`);
    const pkg = buildReleaseTarball(repoRoot, {
        outPath: opts.out,
        patch: opts.patch,
        product: opts.product || '',
        manifestPath: opts.manifest || '',
        skipGate: Boolean(opts.skipGate)
    });
    console.log(`[publish-release] Product: ${pkg.product} | Version: ${pkg.version} | Files: ${pkg.fileCount} | Size: ${(pkg.size / 1024).toFixed(1)} KB`);
    console.log(`[publish-release] SHA-256: ${pkg.sha256}`);
    if (pkg.savedPath) {
        console.log(`[publish-release] Saved archive: ${pkg.savedPath}`);
    }

    if (opts.dryRun || (opts.out && !opts.server)) {
        return { ok: true, dryRun: true, package: pkg };
    }

    if (!opts.server) {
        throw new Error('Missing --server <url> (or CLOUD_SERVER_URL)');
    }
    if (!opts.user || !opts.pass) {
        throw new Error('Missing --user and --pass credentials (or CLOUD_ADMIN_USER / CLOUD_ADMIN_PASS)');
    }

    // 1. Login as admin
    console.log(`[publish-release] Authenticating to ${opts.server}/api/auth/login ...`);
    const loginRes = await httpRequest(`${opts.server}/api/auth/login`, {
        method: 'POST',
        insecure: opts.insecure,
        headers: {
            'Content-Type': 'application/json',
            Origin: new URL(opts.server).origin
        },
        body: JSON.stringify({ username: opts.user, password: opts.pass }),
        timeoutMs: 20_000
    });

    if (loginRes.status !== 200) {
        throw new Error(`Login failed (HTTP ${loginRes.status}): ${loginRes.json?.error || loginRes.text}`);
    }

    const cookie = extractSessionCookie(loginRes.headers['set-cookie']);
    const bearer = loginRes.json?.token || '';
    if (!cookie && !bearer) {
        throw new Error('Login succeeded but no session cookie or token was returned');
    }

    const authHeaders = {
        Origin: new URL(opts.server).origin
    };
    if (cookie) authHeaders.Cookie = cookie;
    if (bearer) authHeaders.Authorization = `Bearer ${bearer}`;

    // 2. Upload tarball with SHA-256 & options
    const qs = new URLSearchParams();
    if (opts.force) qs.set('force', '1');
    if (!opts.deferWhenBusy) qs.set('deferWhenBusy', '0');
    const uploadUrl = `${opts.server}/api/admin/update/upload${qs.toString() ? `?${qs.toString()}` : ''}`;

    console.log(`[publish-release] Uploading release tarball to ${uploadUrl} ...`);
    const uploadRes = await httpRequest(uploadUrl, {
        method: 'POST',
        insecure: opts.insecure,
        headers: {
            ...authHeaders,
            'Content-Type': 'application/gzip',
            'X-Release-SHA256': pkg.sha256,
            'X-Release-Version': pkg.version,
            'X-Release-Product': pkg.product || 'platform-studio',
            'X-Release-Force': opts.force ? '1' : '0',
            'X-Release-Defer': opts.deferWhenBusy ? '1' : '0'
        },
        body: pkg.buffer,
        timeoutMs: 300_000
    });

    if (uploadRes.status < 200 || uploadRes.status >= 300) {
        throw new Error(`Release upload failed (HTTP ${uploadRes.status}): ${uploadRes.json?.error || uploadRes.text}`);
    }

    const result = uploadRes.json || {};
    console.log('[publish-release] Server response:', JSON.stringify(result, null, 2));

    if (result.deferred) {
        console.log(`[publish-release] Update staged & applied; restart deferred until ${result.activeStreams || 'active'} stream(s) finish.`);
        return { ok: true, result, health: null };
    }

    if (result.restartRequired) {
        // Give the server a brief moment to initiate restart before polling /api/health
        await new Promise((r) => setTimeout(r, 1200));
    }

    console.log(`[publish-release] Polling ${opts.server}/api/health ...`);
    const health = await pollHealth(opts.server, {
        expectedVersion: result.version || pkg.version,
        insecure: opts.insecure,
        timeoutMs: opts.healthTimeoutMs
    });

    if (!health.ok) {
        throw new Error(`Server health check did not recover in time (last error: ${health.lastError || 'unknown'})`);
    }

    console.log(`[publish-release] Server is healthy! Health payload: ${JSON.stringify(health.health)}`);
    return { ok: true, result, health: health.health };
}

const isMain = Boolean(process.argv[1]) && (() => {
    try {
        return fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);
    } catch {
        return path.resolve(process.argv[1]) === __filename;
    }
})();
if (isMain) {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.help) {
        printUsage();
        process.exit(0);
    }
    publishRelease(opts).catch((err) => {
        console.error(`[publish-release] ERROR: ${err?.message || err}`);
        process.exit(1);
    });
}
