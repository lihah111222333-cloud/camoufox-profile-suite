#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');
const DEFAULT_REPO_ROOT = (!fs.existsSync(path.join(_oneUp, 'package.json')) && fs.existsSync(path.join(_twoUp, 'package.json')))
    ? _twoUp
    : _oneUp;

function printUsage() {
    console.log(`Usage:
  node scripts/publish-cloud-release.mjs --server <url> --user <admin> --pass <pass> [options]

Options:
  --server <url>      Cloud gateway base URL (e.g. https://156.240.236.16:8443)
  --user <username>   Admin username (or env CLOUD_ADMIN_USER)
  --pass <password>   Admin password (or env CLOUD_ADMIN_PASS)
  --insecure          Skip TLS certificate verification (for self-signed certs)
  --force             Force immediate restart even if active cloud streams exist
  --no-defer          Disable deferred restart when streams are busy (alias for --force)
  --bump [kind]       Bump desktop/package.json version before packaging (patch|minor|major|X.Y.Z)
  --remote-build      Run incremental remote UI build on TP5 before packaging
  --dry-run           Build tarball & print manifest/SHA-256 without uploading
  --out <path>        Save generated tarball to path (useful with --dry-run)
  --health-timeout <ms>  Max wait time for /api/health recovery (default: 60000)
  --help              Show this help message
`);
}

export function parseArgs(argv = process.argv.slice(2)) {
    const opts = {
        server: process.env.CLOUD_SERVER_URL || '',
        user: process.env.CLOUD_ADMIN_USER || '',
        pass: process.env.CLOUD_ADMIN_PASS || '',
        insecure: false,
        force: false,
        deferWhenBusy: true,
        bump: null,
        remoteBuild: false,
        dryRun: false,
        out: '',
        healthTimeoutMs: 60_000,
        help: false
    };

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            opts.help = true;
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
    const files = new Set();
    const realRepoRoot = fs.realpathSync(repoRoot);

    // 1. cloud-server/ excluding cloud-server/data/
    for (const rel of walkAllowlistedFiles(repoRoot, 'cloud-server', {
        excludeSubdirs: new Set(['cloud-server/data']),
        _realRepoRoot: realRepoRoot
    })) {
        files.add(rel);
    }

    // 2. desktop/*.mjs, desktop/package.json (top-level backend modules), and desktop/dist/ (if present)
    const desktopDir = path.join(repoRoot, 'desktop');
    if (fs.existsSync(desktopDir) && resolveSafeIntraRepoTarget(realRepoRoot, desktopDir)) {
        for (const ent of fs.readdirSync(desktopDir, { withFileTypes: true })) {
            if (!ent.isFile()) continue;
            if (ent.name.endsWith('.mjs') || ent.name === 'package.json') {
                files.add(`desktop/${ent.name}`);
            }
        }
        for (const rel of walkAllowlistedFiles(repoRoot, 'desktop/dist', {
            allowDist: true,
            _realRepoRoot: realRepoRoot
        })) {
            files.add(rel);
        }
    }

    // 3. src/ and shared/ (safely dereferences 1+3 intra-repo symlinks like src/camoufox -> ../fingerprint/src/camoufox)
    for (const rel of walkAllowlistedFiles(repoRoot, 'src', { _realRepoRoot: realRepoRoot })) {
        files.add(rel);
    }
    for (const rel of walkAllowlistedFiles(repoRoot, 'shared', { _realRepoRoot: realRepoRoot })) {
        files.add(rel);
    }

    // 3.5 camera/inject —— 摄像头接入模块（server.mjs 与 src/camoufox/profile.js 会加载）
    const cameraDir = path.join(repoRoot, 'camera', 'inject');
    if (fs.existsSync(cameraDir)) {
        for (const rel of walkAllowlistedFiles(repoRoot, 'camera/inject', { _realRepoRoot: realRepoRoot })) {
            files.add(rel);
        }
    }

    // 4. Root package.json and package-lock.json
    for (const rootFile of ['package.json', 'package-lock.json']) {
        const abs = path.join(repoRoot, rootFile);
        if (fs.existsSync(abs) && fs.lstatSync(abs).isFile()) {
            files.add(rootFile);
        }
    }

    return [...files].sort();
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

export function buildReleaseTarball(repoRoot = DEFAULT_REPO_ROOT, { outPath = '' } = {}) {
    const files = collectReleaseFiles(repoRoot);
    if (files.length === 0) {
        throw new Error('No allowlisted release files found to package');
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-publish-release-'));
    const stageDir = path.join(tmpDir, 'stage');
    const listPath = path.join(tmpDir, 'files.txt');
    const tarPath = outPath ? path.resolve(outPath) : path.join(tmpDir, 'cloud-release.tar.gz');

    try {
        // Materialize allowlisted files as regular files (zero symlinks) so 1+3 intra-repo symlinks
        // pack cleanly and satisfy updater.mjs strict SYMLINK_FORBIDDEN verification.
        fs.mkdirSync(stageDir, { recursive: true });
        for (const rel of files) {
            const srcAbs = fs.realpathSync(path.join(repoRoot, rel));
            const dstAbs = path.join(stageDir, rel);
            fs.mkdirSync(path.dirname(dstAbs), { recursive: true });
            fs.copyFileSync(srcAbs, dstAbs);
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
        const buffer = fs.readFileSync(tarPath);
        const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
        const version = readReleaseVersion(repoRoot);
        return {
            buffer,
            sha256,
            size: buffer.length,
            fileCount: files.length,
            files,
            version,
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
    if (opts.remoteBuild) {
        const remoteOps = path.join(repoRoot, 'ops', 'scripts', 'remote-ops.mjs');
        console.log('[publish-release] Running incremental remote UI build on TP5...');
        execFileSync(process.execPath, [remoteOps, 'build:ui'], {
            cwd: repoRoot,
            stdio: 'inherit'
        });
    }

    if (opts.bump) {
        const bumpScript = path.join(repoRoot, 'desktop', 'scripts', 'bump-version.mjs');
        if (!fs.existsSync(bumpScript)) {
            throw new Error(`Version bump script not found: ${bumpScript}`);
        }
        console.log(`[publish-release] Bumping version (${opts.bump})...`);
        execFileSync(process.execPath, [bumpScript, opts.bump], {
            cwd: repoRoot,
            stdio: 'inherit'
        });
    }

    console.log('[publish-release] Packaging allowlisted release files...');
    const pkg = buildReleaseTarball(repoRoot, { outPath: opts.out });
    console.log(`[publish-release] Version: ${pkg.version} | Files: ${pkg.fileCount} | Size: ${(pkg.size / 1024).toFixed(1)} KB`);
    console.log(`[publish-release] SHA-256: ${pkg.sha256}`);
    if (pkg.savedPath) {
        console.log(`[publish-release] Saved archive: ${pkg.savedPath}`);
    }

    if (opts.dryRun) {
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
