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
//   node ops/scripts/remote-ops.mjs build:ui [--no-pull-dist]
//   node ops/scripts/remote-ops.mjs test [all|security|pool|farm|isolation|coherence|compat|traffic|version-guard|cloud|<test-file...>]
//   node ops/scripts/remote-ops.mjs check
//   node ops/scripts/remote-ops.mjs verify [auto|full|camoufox] [extra args...]
//   node ops/scripts/remote-ops.mjs deploy:cloud [publish-cloud-release options...]
//   node ops/scripts/remote-ops.mjs exec -- <command...>

import { execFileSync, spawnSync } from 'node:child_process';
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

export function buildSshBaseArgs({ controlPersist = '10m', connectTimeout = 15, env = process.env } = {}) {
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
    return args;
}

export function buildRsyncPushArgs({
    repoRoot = REPO_ROOT,
    host = DEFAULT_REMOTE_HOST,
    remoteDir = DEFAULT_REMOTE_DIR,
    dryRun = false,
    quiet = false,
    verbose = false
} = {}) {
    const sshCmd = ['ssh', ...buildSshBaseArgs()].map(shellQuote).join(' ');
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
    // Keep desktop/dist on remote untouched when pushing so incremental builds & reverse pulls don't clobber
    args.push('--exclude', 'fingerprint/desktop/dist/');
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
    dryRun = false,
    quiet = false,
    verbose = false
} = {}) {
    const sshCmd = ['ssh', ...buildSshBaseArgs()].map(shellQuote).join(' ');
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
    const remoteDist = `${host}:${remoteDir.replace(/\/+$/, '')}/fingerprint/desktop/dist/`;
    const localDist = path.join(repoRoot, 'fingerprint', 'desktop', 'dist') + path.sep;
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

function sshExec(host, remoteScript, { capture = false, tty = false } = {}) {
    const args = [...buildSshBaseArgs()];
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

export function buildUiCachedSnippet({ remoteDir = DEFAULT_REMOTE_DIR, forceBuild = false } = {}) {
    return `
build_desktop_ui_cached() {
  local ws_key
  ws_key="$(printf '%s' ${shellQuote(remoteDir)} | sha256sum | awk '{print substr($1,1,12)}')"
  local hash_file="$CAMOUFOX_REMOTE_CACHE_DIR/state/ui-hash-\${ws_key}"
  local tsbuildinfo="$CAMOUFOX_REMOTE_CACHE_DIR/tsc/desktop-\${ws_key}.tsbuildinfo"
  local input_hash
  input_hash="$(
    cd fingerprint/desktop
    {
      for f in index.html package.json package-lock.json tsconfig.json vite.config.ts; do
        [ -f "$f" ] && printf '%s\\n' "$f"
      done
      [ -d src ] && find src -type f | LC_ALL=C sort
    } | xargs -r sha256sum | sha256sum | awk '{print $1}'
  )"
  local prev_hash=""
  if [ -f "$hash_file" ]; then prev_hash="$(cat "$hash_file" 2>/dev/null || true)"; fi
  if [ ${forceBuild ? '1' : '0'} -eq 0 ] && [ "$input_hash" = "$prev_hash" ] && [ -f "fingerprint/desktop/dist/index.html" ]; then
    echo "[remote-ops] UI build cache HIT (inputs unchanged, sha256=\${input_hash:0:12}); reusing fingerprint/desktop/dist/"
    return 0
  fi
  echo "[remote-ops] UI build cache MISS (sha256=\${input_hash:0:12}); running incremental tsc + vite build..."
  (cd fingerprint/desktop && npx tsc --noEmit --incremental --tsBuildInfoFile "$tsbuildinfo" && npx vite build --emptyOutDir)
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
    sshExec(host, `mkdir -p ${shellQuote(remoteDir)}`);
    const rsyncArgs = buildRsyncPushArgs({ repoRoot, host, remoteDir, dryRun, quiet });
    runChecked('rsync', rsyncArgs, { cwd: repoRoot });

    if (!dryRun && ensureDeps && ensureDeps !== 'none') {
        const script = [
            buildRemotePrelude(remoteDir),
            buildEnsureDepsSnippet(ensureDeps, remoteDir)
        ].join('\n');
        sshExec(host, script);
    }
}

export function pullDistFromRemote({
    repoRoot = REPO_ROOT,
    host = DEFAULT_REMOTE_HOST,
    remoteDir = DEFAULT_REMOTE_DIR,
    dryRun = false,
    quiet = false
} = {}) {
    const localDistDir = path.join(repoRoot, 'fingerprint', 'desktop', 'dist');
    fs.mkdirSync(localDistDir, { recursive: true });
    if (!quiet) {
        console.log(`[remote-ops] Pulling built UI dist <- ${host}:${remoteDir}/fingerprint/desktop/dist/`);
    }
    const args = buildRsyncPullDistArgs({ repoRoot, host, remoteDir, dryRun, quiet });
    runChecked('rsync', args, { cwd: repoRoot });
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

function handlePrune({ host, remoteDir, restArgs }) {
    const pruneAll = restArgs.includes('--all');
    const script = [
        buildRemotePrelude(remoteDir),
        'rm -rf "$CAMOUFOX_REMOTE_CACHE_DIR/tmp"/* /root/.npm/_logs/* 2>/dev/null || true',
        'rm -f .remote-ops-lockhash-* 2>/dev/null || true',
        pruneAll
            ? 'rm -rf "$CAMOUFOX_REMOTE_CACHE_DIR/tsc"/* "$CAMOUFOX_REMOTE_CACHE_DIR/vite"/* "$CAMOUFOX_REMOTE_CACHE_DIR/state"/ui-hash-* 2>/dev/null || true'
            : 'echo "[remote-ops] Kept reusable npm/tsc/vite caches (pass --all to also clear tsc/vite build caches)."',
        'du -sh "$CAMOUFOX_REMOTE_CACHE_DIR"/* 2>/dev/null || true',
        'du -sh "$CAMOUFOX_REMOTE_CACHE_DIR" 2>/dev/null || true'
    ].join('\n');
    sshExec(host, script);
}

function handleBuildUi({ host, remoteDir, pullDist, skipSync, quiet, forceBuild }) {
    if (shouldExecuteDirectly()) {
        runLocalShell('npm --prefix fingerprint/desktop exec -- tsc --noEmit && npm --prefix fingerprint/desktop exec -- vite build --emptyOutDir', {
            extraEnv: { CAMOUFOX_SKIP_XFRPC_LINK: '1', CAMOUFOX_ALLOW_LOCAL_UI: '1' }
        });
        return;
    }
    runRemoteCommand({
        host,
        remoteDir,
        ensureDeps: 'desktop',
        skipSync,
        quiet,
        command: buildUiCachedSnippet({ remoteDir, forceBuild })
    });
    if (pullDist) {
        pullDistFromRemote({ host, remoteDir, quiet });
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

export function parseCliArgs(argv = process.argv.slice(2)) {
    const opts = {
        command: '',
        host: DEFAULT_REMOTE_HOST,
        remoteDir: DEFAULT_REMOTE_DIR,
        ensureDeps: 'root',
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
  build:ui [--force-build]       Incremental cached UI build (tsc + vite) on TP5 & pull dist/
  test [suite|files...]          Run tests on TP5 (all|security|pool|farm|isolation|coherence|compat|traffic|version-guard|cloud|remote-ops|<files>)
  check                          Run syntax & distribution preflight checks on TP5
  verify [auto|full|camoufox]    Run verification scripts on TP5
  deploy:cloud [args...]         Cached remote UI build + syntax check + publish-cloud-release.mjs
  prune [--all]                  Clean remote temp/logs (pass --all to also clear tsc/vite caches)
  exec -- <cmd...>               Incrementally sync and execute an arbitrary command on TP5

Options:
  --host <ssh-host>              SSH host alias (default: ${DEFAULT_REMOTE_HOST})
  --remote-dir <path>            Remote incremental workspace (default: ${DEFAULT_REMOTE_DIR})
  --ensure-deps <scope>          root | desktop | both | none (default: root for exec)
  --force-build                  Bypass UI input-hash cache and re-run tsc + vite build
  --no-pull-dist                 Do not pull fingerprint/desktop/dist/ back after build:ui
  --skip-sync                    Reuse already-synced remote files without running rsync push
  --dry-run                      Preview rsync changes (for sync)
  --quiet                        Reduce log verbosity

Environment:
  CAMOUFOX_REMOTE_HOST           Override SSH host (default: tp5)
  CAMOUFOX_REMOTE_DIR            Override remote workspace path
  CAMOUFOX_REMOTE_CACHE_DIR      Override single shared remote cache root (default: ${DEFAULT_REMOTE_CACHE_DIR})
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
    const opts = parseCliArgs(process.argv.slice(2));
    if (opts.help || !opts.command) {
        printUsage();
        process.exit(opts.help ? 0 : 1);
    }
    try {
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
