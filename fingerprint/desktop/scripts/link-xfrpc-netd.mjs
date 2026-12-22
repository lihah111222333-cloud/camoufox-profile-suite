#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Automatically resolves, compiles (when sources are newer), and links native xfrpc-ios
// (NexusEdge netd + plugins + nexus-doh private encrypted DNS engine) into desktop/vendor/netd/.

import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DESKTOP_DIR = path.resolve(__dirname, '..');
const _parentOfDesktop = path.resolve(DESKTOP_DIR, '..');
const _grandParentOfDesktop = path.resolve(DESKTOP_DIR, '..', '..');
const REPO_ROOT = (!fs.existsSync(path.join(_parentOfDesktop, 'package.json')) && fs.existsSync(path.join(_grandParentOfDesktop, 'package.json')))
    ? _grandParentOfDesktop
    : _parentOfDesktop;
export const VENDOR_NETD_DIR = path.join(DESKTOP_DIR, 'vendor', 'netd');

const PLUGIN_EXT = process.platform === 'darwin' ? 'dylib' : 'so';
export const MACOS_MIN_DEPLOYMENT_TARGET = process.env.MACOSX_DEPLOYMENT_TARGET || '13.5';
export const REQUIRED_PLUGINS = [
    `libnetd_tls.${PLUGIN_EXT}`,
    `libnetd_dot.${PLUGIN_EXT}`,
    `libnetd_router.${PLUGIN_EXT}`,
    `libnetd_fwd_local.${PLUGIN_EXT}`,
    `libnetd_revhttp.${PLUGIN_EXT}`
];

export function resolveXfrpcIosDir(repoRoot = REPO_ROOT) {
    const candidates = [];
    if (process.env.XFRPC_IOS_DIR) {
        candidates.push(path.resolve(process.env.XFRPC_IOS_DIR));
    }
    candidates.push(path.resolve(repoRoot, '..', 'xfrpc-ios'));

    // Support git worktrees where repoRoot is inside a worktree folder
    const dotGit = path.join(repoRoot, '.git');
    try {
        const st = fs.lstatSync(dotGit);
        if (st.isFile()) {
            const raw = fs.readFileSync(dotGit, 'utf8').trim();
            if (raw.startsWith('gitdir:')) {
                const gitdirRaw = raw.slice('gitdir:'.length).trim();
                const gitdir = path.isAbsolute(gitdirRaw) ? gitdirRaw : path.resolve(repoRoot, gitdirRaw);
                const commonFile = path.join(gitdir, 'commondir');
                if (fs.existsSync(commonFile)) {
                    const commonRaw = fs.readFileSync(commonFile, 'utf8').trim();
                    const commonGit = path.resolve(gitdir, commonRaw);
                    if (path.basename(commonGit) === '.git') {
                        candidates.push(path.resolve(commonGit, '..', '..', 'xfrpc-ios'));
                    }
                }
            }
        }
    } catch {
        // ignore worktree probe errors
    }

    for (const candidate of candidates) {
        if (fs.existsSync(path.join(candidate, 'build_host_demo.sh'))) {
            return candidate;
        }
    }
    return null;
}

function newestMtimeMs(targetPath, ignoreDirs = new Set(['.git', 'dist-host', 'dist-android', 'dist-ios', 'build', '__pycache__'])) {
    let newest = 0;
    if (!fs.existsSync(targetPath)) return 0;
    const walk = (p) => {
        let st;
        try {
            st = fs.lstatSync(p);
        } catch {
            return;
        }
        if (st.isSymbolicLink()) return;
        if (st.isFile()) {
            if (st.mtimeMs > newest) newest = st.mtimeMs;
            return;
        }
        if (st.isDirectory()) {
            if (ignoreDirs.has(path.basename(p))) return;
            for (const entry of fs.readdirSync(p)) {
                walk(path.join(p, entry));
            }
        }
    };
    walk(targetPath);
    return newest;
}

function oldestOutputMtimeMs(paths) {
    let oldest = Infinity;
    for (const p of paths) {
        try {
            const st = fs.statSync(p);
            if (!st.isFile()) return 0;
            if (st.mtimeMs < oldest) oldest = st.mtimeMs;
        } catch {
            return 0;
        }
    }
    return oldest === Infinity ? 0 : oldest;
}

function findGoBinary() {
    const candidates = [
        process.env.GO_BIN,
        path.join(os.homedir(), '.super-dolphin', 'toolchains', 'go-current', 'bin', 'go'),
        '/opt/homebrew/bin/go',
        '/usr/local/go/bin/go',
        '/usr/local/bin/go'
    ].filter(Boolean);
    for (const c of candidates) {
        if (fs.existsSync(c)) return c;
    }
    try {
        const resolved = execFileSync('which', ['go'], { encoding: 'utf8' }).trim();
        if (resolved && fs.existsSync(resolved)) return resolved;
    } catch {
        // not in PATH
    }
    return null;
}

function sha256File(filePath) {
    const hash = crypto.createHash('sha256');
    hash.update(fs.readFileSync(filePath));
    return hash.digest('hex');
}

function copyAtomicIfChanged(src, dst, mode = 0o755) {
    const srcBuf = fs.readFileSync(src);
    if (fs.existsSync(dst)) {
        try {
            const dstBuf = fs.readFileSync(dst);
            if (dstBuf.equals(srcBuf)) {
                fs.chmodSync(dst, mode);
                return false;
            }
        } catch {
            // rewrite
        }
    }
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    const tmp = `${dst}.link-${process.pid}-${Date.now()}.tmp`;
    fs.writeFileSync(tmp, srcBuf, { mode });
    fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, dst);
    try {
        const st = fs.statSync(src);
        fs.utimesSync(dst, st.atime, st.mtime);
    } catch {
        // ignore utimes errors
    }
    return true;
}

function getGitHeadCommit(repoDir) {
    try {
        return execFileSync('git', ['-C', repoDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    } catch {
        return null;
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

export function readMachOMinos(filePath) {
    if (process.platform !== 'darwin' || !fs.existsSync('/usr/bin/otool')) return null;
    try {
        const out = execFileSync('/usr/bin/otool', ['-l', filePath], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe']
        });
        let inBuildVersion = false;
        for (const line of out.split('\n')) {
            const trimmed = line.trim();
            if (trimmed.startsWith('cmd LC_BUILD_VERSION')) {
                inBuildVersion = true;
                continue;
            }
            if (inBuildVersion && trimmed.startsWith('cmd ')) {
                inBuildVersion = false;
            }
            if (inBuildVersion) {
                const m = trimmed.match(/^minos\s+(\d+(?:\.\d+)*)$/);
                if (m) return m[1];
            }
            const legacy = trimmed.match(/^version\s+(\d+(?:\.\d+)*)$/);
            if (legacy && out.includes('LC_VERSION_MIN_MACOSX')) {
                return legacy[1];
            }
        }
    } catch {
        // ignore non-Mach-O or otool probe failure
    }
    return null;
}

function anyMachOExceedsMinos(paths, maxMinos = MACOS_MIN_DEPLOYMENT_TARGET) {
    if (process.platform !== 'darwin') return false;
    const maxTuple = parseVersionTuple(maxMinos);
    for (const p of paths) {
        if (!fs.existsSync(p)) return true;
        const minos = readMachOMinos(p);
        if (minos && compareVersionTuples(parseVersionTuple(minos), maxTuple) > 0) {
            return true;
        }
    }
    return false;
}

function buildCoreHostIfNeeded(xfrpcDir, { rebuild = false, quiet = false } = {}) {
    const distHost = path.join(xfrpcDir, 'dist-host');
    const outputs = [
        path.join(distHost, 'netd'),
        path.join(distHost, `libnetd.${PLUGIN_EXT}`),
        ...REQUIRED_PLUGINS.map((p) => path.join(distHost, 'plugins', p))
    ];
    const oldestOut = oldestOutputMtimeMs(outputs);
    const newestSrc = Math.max(
        newestMtimeMs(path.join(xfrpcDir, 'build_host_demo.sh')),
        newestMtimeMs(path.join(xfrpcDir, 'cmake')),
        newestMtimeMs(path.join(xfrpcDir, 'src', 'core')),
        newestMtimeMs(path.join(xfrpcDir, 'src', 'plugins', 'tls')),
        newestMtimeMs(path.join(xfrpcDir, 'src', 'plugins', 'dot')),
        newestMtimeMs(path.join(xfrpcDir, 'src', 'plugins', 'router')),
        newestMtimeMs(path.join(xfrpcDir, 'src', 'plugins', 'fwd_local')),
        newestMtimeMs(path.join(xfrpcDir, 'src', 'plugins', 'revhttp'))
    );

    const minosTooHigh = anyMachOExceedsMinos(outputs, MACOS_MIN_DEPLOYMENT_TARGET);
    if (!rebuild && !minosTooHigh && oldestOut > 0 && oldestOut >= newestSrc) {
        return false;
    }

    if (!quiet) {
        console.log(
            `[xfrpc-link] Building xfrpc-ios host core & plugins from ${xfrpcDir}`
            + (process.platform === 'darwin' ? ` (MACOSX_DEPLOYMENT_TARGET=${MACOS_MIN_DEPLOYMENT_TARGET})` : '')
            + '...'
        );
    }
    const buildEnv = {
        ...process.env,
        OUT_DIR: distHost
    };
    if (!buildEnv.NETD_AMICE_PLUGIN) {
        // Plain ad-hoc host build (signed with `--sign -` below for Studio runtime mirroring):
        // isolate from ambient Amice release-signer guard env vars and opt out of delivery-candidate
        // Apple-anchor enforcement per xfrpc-ios cmake/build_common.sh.
        delete buildEnv.NETD_AMICE_RELEASE_SIGNER_GUARD;
        delete buildEnv.AMICE_SEED_ALLOW_DEGRADED;
        delete buildEnv.AMICE_STRING_SEED;
        delete buildEnv.AMICE_BUILD_SEED;
        delete buildEnv.AMICE_SEED_KEYSTORE_CMD;
        delete buildEnv.NETD_KEYSTORE_CMD_SHA256;
        delete buildEnv.NETD_KEYSTORE_PUBKEY;
        delete buildEnv.NETD_ORDER_SEED;
        delete buildEnv.NETD_ASSET_SEED;
        buildEnv.NETD_DELIVERY_CANDIDATE = process.env.CAMOUFOX_NETD_DELIVERY_CANDIDATE || '0';
    }
    if (process.platform === 'darwin') {
        buildEnv.MACOSX_DEPLOYMENT_TARGET = MACOS_MIN_DEPLOYMENT_TARGET;
        const minFlag = `-mmacosx-version-min=${MACOS_MIN_DEPLOYMENT_TARGET}`;
        buildEnv.CFLAGS = buildEnv.CFLAGS ? `${buildEnv.CFLAGS} ${minFlag}` : minFlag;
        buildEnv.LDFLAGS = buildEnv.LDFLAGS ? `${buildEnv.LDFLAGS} ${minFlag}` : minFlag;
    }
    execFileSync('bash', [path.join(xfrpcDir, 'build_host_demo.sh')], {
        cwd: xfrpcDir,
        env: buildEnv,
        stdio: quiet ? 'pipe' : 'inherit'
    });
    return true;
}

function buildNexusDohIfNeeded(xfrpcDir, { rebuild = false, quiet = false } = {}) {
    const engineDir = path.join(xfrpcDir, 'src', 'adapters', 'doh', 'engine');
    if (!fs.existsSync(path.join(engineDir, 'go.mod'))) {
        return { built: false, present: false, outputPath: null };
    }
    const distHost = path.join(xfrpcDir, 'dist-host');
    const outputPath = path.join(distHost, process.platform === 'win32' ? 'nexus-doh.exe' : 'nexus-doh');
    const oldestOut = oldestOutputMtimeMs([outputPath]);
    const newestSrc = newestMtimeMs(engineDir);
    const minosTooHigh = anyMachOExceedsMinos([outputPath], MACOS_MIN_DEPLOYMENT_TARGET);

    if (!rebuild && !minosTooHigh && oldestOut > 0 && oldestOut >= newestSrc) {
        return { built: false, present: true, outputPath };
    }

    const goBin = findGoBinary();
    if (!goBin) {
        if (!quiet) {
            console.warn('[xfrpc-link] Go toolchain not found; skipping nexus-doh build.');
        }
        return { built: false, present: fs.existsSync(outputPath), outputPath: fs.existsSync(outputPath) ? outputPath : null };
    }

    if (!quiet) {
        console.log(`[xfrpc-link] Building xfrpc-ios nexus-doh private encrypted DNS engine (${goBin})...`);
    }
    fs.mkdirSync(distHost, { recursive: true });
    const goEnv = {
        ...process.env,
        CGO_ENABLED: '0'
    };
    if (process.platform === 'darwin') {
        goEnv.MACOSX_DEPLOYMENT_TARGET = MACOS_MIN_DEPLOYMENT_TARGET;
        const minFlag = `-mmacosx-version-min=${MACOS_MIN_DEPLOYMENT_TARGET}`;
        goEnv.CGO_CFLAGS = goEnv.CGO_CFLAGS ? `${goEnv.CGO_CFLAGS} ${minFlag}` : minFlag;
        goEnv.CGO_LDFLAGS = goEnv.CGO_LDFLAGS ? `${goEnv.CGO_LDFLAGS} ${minFlag}` : minFlag;
    }
    try {
        execFileSync(
            goBin,
            ['build', '-mod=readonly', '-trimpath', '-ldflags=-s -w', '-o', outputPath, '.'],
            { cwd: engineDir, env: goEnv, stdio: quiet ? 'pipe' : 'inherit' }
        );
    } catch {
        // Retry without -mod=readonly if local module cache differs
        execFileSync(
            goBin,
            ['build', '-trimpath', '-ldflags=-s -w', '-o', outputPath, '.'],
            { cwd: engineDir, env: goEnv, stdio: quiet ? 'pipe' : 'inherit' }
        );
    }
    fs.chmodSync(outputPath, 0o755);
    return { built: true, present: true, outputPath };
}

export function linkXfrpcNetd({
    repoRoot = REPO_ROOT,
    vendorDir = VENDOR_NETD_DIR,
    rebuild = false,
    strict = false,
    quiet = false
} = {}) {
    if (process.env.CAMOUFOX_SKIP_XFRPC_LINK === '1') {
        if (!quiet) console.log('[xfrpc-link] Skipped (CAMOUFOX_SKIP_XFRPC_LINK=1).');
        return { linked: false, reason: 'skipped-by-env', vendorDir };
    }
    const xfrpcDir = resolveXfrpcIosDir(repoRoot);
    if (!xfrpcDir) {
        const msg = '[xfrpc-link] Sibling xfrpc-ios project not found (set XFRPC_IOS_DIR to override).';
        if (strict) throw new Error(msg);
        if (!quiet) console.warn(`${msg} Keeping existing ${vendorDir}.`);
        return { linked: false, reason: 'xfrpc-ios-not-found', vendorDir };
    }

    let coreRebuilt = false;
    try {
        coreRebuilt = buildCoreHostIfNeeded(xfrpcDir, { rebuild, quiet });
    } catch (err) {
        if (strict) throw err;
        if (!quiet) console.warn(`[xfrpc-link] Rebuilding xfrpc-ios failed, using existing artifacts: ${err.message}`);
    }
    let dohResult = { built: false, present: false, outputPath: null };
    try {
        dohResult = buildNexusDohIfNeeded(xfrpcDir, { rebuild, quiet });
    } catch (err) {
        if (strict) throw err;
        if (!quiet) console.warn(`[xfrpc-link] Rebuilding nexus-doh failed, using existing artifacts: ${err.message}`);
    }

    const distHost = path.join(xfrpcDir, 'dist-host');
    const dstPluginsDir = path.join(vendorDir, 'plugins');
    fs.mkdirSync(dstPluginsDir, { recursive: true });
    fs.chmodSync(vendorDir, 0o755);
    fs.chmodSync(dstPluginsDir, 0o755);

    const filesToLink = [
        { src: path.join(distHost, 'netd'), dst: path.join(vendorDir, 'netd'), rel: 'netd' },
        { src: path.join(distHost, `libnetd.${PLUGIN_EXT}`), dst: path.join(vendorDir, `libnetd.${PLUGIN_EXT}`), rel: `libnetd.${PLUGIN_EXT}` },
        ...REQUIRED_PLUGINS.map((name) => ({
            src: path.join(distHost, 'plugins', name),
            dst: path.join(dstPluginsDir, name),
            rel: `plugins/${name}`
        }))
    ];
    if (dohResult.present && dohResult.outputPath) {
        const dohName = path.basename(dohResult.outputPath);
        filesToLink.push({
            src: dohResult.outputPath,
            dst: path.join(vendorDir, dohName),
            rel: dohName
        });
    }

    const commit = getGitHeadCommit(xfrpcDir);
    const manifestPath = path.join(vendorDir, 'xfrpc-link.json');
    let prevManifest = null;
    try {
        prevManifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    } catch {
        prevManifest = null;
    }

    const updatedFiles = [];
    const artifacts = {};
    for (const item of filesToLink) {
        if (!fs.existsSync(item.src)) {
            throw new Error(`[xfrpc-link] Missing compiled xfrpc-ios artifact: ${item.src}`);
        }
        const sourceSha256 = sha256File(item.src);
        const prevEntry = prevManifest?.artifacts?.[item.rel];
        const dstExists = fs.existsSync(item.dst);
        const alreadyLinked = !rebuild
            && dstExists
            && prevEntry?.sourceSha256 === sourceSha256
            && prevEntry?.sha256 === sha256File(item.dst);

        if (!alreadyLinked) {
            const changed = copyAtomicIfChanged(item.src, item.dst, 0o755);
            if (changed || !alreadyLinked) updatedFiles.push(item.dst);
        } else {
            fs.chmodSync(item.dst, 0o755);
        }
        const st = fs.statSync(item.dst);
        artifacts[item.rel] = {
            size: st.size,
            sourceSha256,
            sha256: sha256File(item.dst)
        };
    }

    // Preserve valid ad-hoc Mach-O code signatures on macOS so dlopen & launch never fail
    if (process.platform === 'darwin' && updatedFiles.length > 0) {
        if (!fs.existsSync('/usr/bin/codesign')) {
            throw new Error('[xfrpc-link] /usr/bin/codesign not found on macOS; cannot sign linked Mach-O artifacts.');
        }
        try {
            execFileSync('/usr/bin/codesign', ['--force', '--sign', '-', ...updatedFiles], {
                stdio: quiet ? 'pipe' : 'inherit'
            });
            execFileSync('/usr/bin/codesign', ['--verify', '--strict', ...updatedFiles], {
                stdio: quiet ? 'pipe' : 'inherit'
            });
        } catch (err) {
            throw new Error(`[xfrpc-link] codesign failed for linked Mach-O artifacts: ${err?.message || err}`);
        }
        // Recompute hashes after ad-hoc codesign so manifest matches on-disk bytes
        for (const item of filesToLink) {
            const st = fs.statSync(item.dst);
            artifacts[item.rel] = {
                size: st.size,
                sourceSha256: artifacts[item.rel].sourceSha256,
                sha256: sha256File(item.dst)
            };
        }
    }

    // Verify all linked macOS Mach-O binaries respect MACOS_MIN_DEPLOYMENT_TARGET
    if (process.platform === 'darwin') {
        const maxTuple = parseVersionTuple(MACOS_MIN_DEPLOYMENT_TARGET);
        const violations = [];
        for (const item of filesToLink) {
            const minos = readMachOMinos(item.dst);
            if (minos && compareVersionTuples(parseVersionTuple(minos), maxTuple) > 0) {
                violations.push(`${item.rel} (minos ${minos} > ${MACOS_MIN_DEPLOYMENT_TARGET})`);
            }
        }
        if (violations.length > 0) {
            const msg = `[xfrpc-link] Linked Mach-O deployment target violation: ${violations.join(', ')}`;
            if (strict) throw new Error(msg);
            if (!quiet) console.warn(msg);
        }
    }

    const portableSourceRepo = path.relative(repoRoot, xfrpcDir) || '../xfrpc-ios';
    const manifestUnchanged = prevManifest
        && prevManifest.sourceRepo === portableSourceRepo
        && prevManifest.commit === commit
        && JSON.stringify(prevManifest.artifacts) === JSON.stringify(artifacts);

    const manifest = manifestUnchanged
        ? prevManifest
        : {
            schemaVersion: 1,
            sourceRepo: portableSourceRepo,
            commit,
            platform: `${process.platform}-${process.arch}`,
            linkedAt: new Date().toISOString(),
            artifacts
        };

    if (!manifestUnchanged) {
        const tmp = `${manifestPath}.link-${process.pid}-${Date.now()}.tmp`;
        fs.writeFileSync(tmp, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
        fs.renameSync(tmp, manifestPath);
    }

    if (!quiet) {
        console.log(
            `[xfrpc-link] Linked xfrpc-ios (${commit ? commit.slice(0, 10) : 'unknown'}) from ${xfrpcDir} -> ${vendorDir}`
            + ` (coreRebuilt=${coreRebuilt}, dohRebuilt=${dohResult.built}, updated=${updatedFiles.length}/${filesToLink.length})`
        );
    }

    return {
        linked: true,
        sourceRepo: xfrpcDir,
        commit,
        coreRebuilt,
        dohRebuilt: dohResult.built,
        updatedCount: updatedFiles.length,
        artifactCount: filesToLink.length,
        vendorDir,
        manifest
    };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
    const args = new Set(process.argv.slice(2));
    try {
        linkXfrpcNetd({
            rebuild: args.has('--rebuild'),
            strict: args.has('--strict'),
            quiet: args.has('--quiet')
        });
    } catch (err) {
        console.error(err?.message || err);
        process.exit(1);
    }
}
