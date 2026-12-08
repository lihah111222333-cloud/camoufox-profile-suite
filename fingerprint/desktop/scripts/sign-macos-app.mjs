#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Inside-out macOS code-signing & verification for Camoufox Studio.app (and optional DMG creation).
// Ensures all nested Mach-O binaries, dylibs, and nested .app/.framework bundles are signed
// before sealing the outer .app bundle, and fails loudly if `codesign --verify --deep --strict` fails.

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, '..');
const tauriDir = path.join(desktopDir, 'src-tauri');

const MACH_O_MAGICS = new Set([
    0xfeedface, // MH_MAGIC
    0xcefaedfe, // MH_CIGAM
    0xfeedfacf, // MH_MAGIC_64
    0xcffaedfe, // MH_CIGAM_64
    0xcafebabe, // FAT_MAGIC (also Java class, disambiguated below)
    0xbebafeca, // FAT_CIGAM
    0xcafebabf, // FAT_MAGIC_64
    0xbfbafeca  // FAT_CIGAM_64
]);

const NESTED_BUNDLE_EXTS = new Set(['.app', '.framework', '.xpc', '.appex', '.plugin', '.bundle', '.kext']);

export function isMachOFile(filePath) {
    let fd = null;
    try {
        fd = fs.openSync(filePath, 'r');
        const buf = Buffer.alloc(8);
        const bytesRead = fs.readSync(fd, buf, 0, 8, 0);
        if (bytesRead < 4) return false;
        const magic = buf.readUInt32BE(0);
        if (!MACH_O_MAGICS.has(magic)) return false;
        // Disambiguate Java class files (0xCAFEBABE followed by minor/major >= 45) vs Mach-O FAT (nfat_arch < 20)
        if (magic === 0xcafebabe && bytesRead >= 8) {
            const secondWord = buf.readUInt32BE(4);
            if (secondWord === 0 || secondWord > 20) return false;
        }
        return true;
    } catch {
        return false;
    } finally {
        if (fd !== null) {
            try { fs.closeSync(fd); } catch { /* ignore */ }
        }
    }
}

function depthOf(p) {
    return p.split(path.sep).length;
}

function isInsideNestedBundle(targetPath, nestedBundles) {
    for (const bundle of nestedBundles) {
        if (targetPath !== bundle && targetPath.startsWith(bundle + path.sep)) {
            return true;
        }
    }
    return false;
}

function runCodesign(args, { quiet = false } = {}) {
    try {
        execFileSync('/usr/bin/codesign', args, {
            stdio: quiet ? 'pipe' : 'inherit'
        });
    } catch (err) {
        const stderr = err?.stderr ? `\n${String(err.stderr).trim()}` : '';
        throw new Error(`codesign ${args.slice(0, 4).join(' ')} failed: ${err?.message || err}${stderr}`);
    }
}

function buildSignArgs(identity, { entitlements = null, hardenedRuntime = true, deep = false, identifier = null } = {}) {
    const isAdHoc = !identity || identity === '-';
    const args = ['--force', '--sign', isAdHoc ? '-' : identity];
    if (identifier && String(identifier).trim()) {
        args.push('--identifier', String(identifier).trim());
    }
    if (deep) {
        args.push('--deep');
    }
    if (!isAdHoc) {
        args.push('--timestamp');
        if (hardenedRuntime) {
            args.push('--options', 'runtime');
        }
    }
    if (entitlements && fs.existsSync(entitlements)) {
        args.push('--entitlements', entitlements);
    }
    return args;
}

export function readBundlePlistValue(appPath, key) {
    const plistPath = path.join(path.resolve(appPath), 'Contents', 'Info.plist');
    if (!fs.existsSync(plistPath)) return null;
    try {
        const out = execFileSync('/usr/libexec/PlistBuddy', ['-c', `Print :${key}`, plistPath], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe']
        });
        const val = String(out || '').trim();
        return val || null;
    } catch {
        return null;
    }
}

export function readBundleIdentifier(appPath) {
    return readBundlePlistValue(appPath, 'CFBundleIdentifier');
}

export function readSignedIdentifier(appPath) {
    const res = spawnSync('/usr/bin/codesign', ['-dv', path.resolve(appPath)], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe']
    });
    const combined = `${String(res.stdout || '')}\n${String(res.stderr || '')}`;
    const m = /^Identifier=(.+)$/m.exec(combined);
    return m ? m[1].trim() : null;
}

export function resolveCargoTargetDir() {
    const raw = process.env.CARGO_TARGET_DIR;
    if (raw && raw.trim()) {
        return path.isAbsolute(raw.trim())
            ? path.resolve(raw.trim())
            : path.resolve(tauriDir, raw.trim());
    }
    return path.join(tauriDir, 'target');
}

export function discoverAppPath({ productName = null, targetTriple = null } = {}) {
    let resolvedProductName = productName && String(productName).trim() ? String(productName).trim() : null;
    if (!resolvedProductName) {
        const tauriConfPath = path.join(tauriDir, 'tauri.conf.json');
        resolvedProductName = 'Camoufox Studio';
        try {
            const conf = JSON.parse(fs.readFileSync(tauriConfPath, 'utf8'));
            if (conf?.productName) resolvedProductName = conf.productName;
        } catch {
            // fallback to default productName
        }
    }

    const targetRoots = [];
    const envTargetDir = process.env.CARGO_TARGET_DIR?.trim();
    if (envTargetDir) {
        targetRoots.push(path.isAbsolute(envTargetDir) ? path.resolve(envTargetDir) : path.resolve(tauriDir, envTargetDir));
    }
    const defaultTargetDir = path.join(tauriDir, 'target');
    if (!targetRoots.includes(defaultTargetDir)) {
        targetRoots.push(defaultTargetDir);
    }

    const candidates = [];
    const archTriple = process.arch === 'arm64' ? 'aarch64-apple-darwin' : 'x86_64-apple-darwin';
    for (const root of targetRoots) {
        if (targetTriple) {
            candidates.push(path.join(root, targetTriple, 'release', 'bundle', 'macos', `${resolvedProductName}.app`));
        }
        candidates.push(path.join(root, 'release', 'bundle', 'macos', `${resolvedProductName}.app`));
        candidates.push(path.join(root, archTriple, 'release', 'bundle', 'macos', `${resolvedProductName}.app`));
        candidates.push(path.join(root, 'universal-apple-darwin', 'release', 'bundle', 'macos', `${resolvedProductName}.app`));
    }

    // Prefer existing bundle (newest mtime if multiple exist across target roots)
    const existing = candidates
        .filter((c) => fs.existsSync(c))
        .sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
    if (existing.length > 0) return existing[0];
    return candidates[0];
}

export function discoverDefaultAppPath(targetTriple = null) {
    return discoverAppPath({ targetTriple });
}

export function signMacosApp(appPath, {
    identity = process.env.APPLE_SIGNING_IDENTITY || process.env.SIGN_IDENTITY || '-',
    entitlements = process.env.APPLE_ENTITLEMENTS || null,
    quiet = false
} = {}) {
    if (process.platform !== 'darwin') {
        if (!quiet) console.log('[sign-macos-app] Non-macOS platform; skipping codesign.');
        return { skipped: true };
    }
    if (!fs.existsSync('/usr/bin/codesign')) {
        throw new Error('[sign-macos-app] /usr/bin/codesign not found.');
    }
    const resolvedApp = path.resolve(appPath);
    if (!fs.existsSync(resolvedApp) || !fs.statSync(resolvedApp).isDirectory()) {
        throw new Error(`[sign-macos-app] App bundle not found: ${resolvedApp}`);
    }

    // Clear quarantine / FinderInfo xattrs that break codesign resource sealing
    if (fs.existsSync('/usr/bin/xattr')) {
        try {
            execFileSync('/usr/bin/xattr', ['-cr', resolvedApp], { stdio: 'pipe' });
        } catch (err) {
            throw new Error(`[sign-macos-app] xattr -cr failed on ${resolvedApp}: ${err?.message || err}`);
        }
    }

    const nestedBundles = [];
    const looseMachOs = [];
    const mainExecutableDir = path.join(resolvedApp, 'Contents', 'MacOS');

    const walk = (dir) => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            const full = path.join(dir, entry.name);
            if (entry.isSymbolicLink()) continue;
            if (entry.isDirectory()) {
                const ext = path.extname(entry.name).toLowerCase();
                if (NESTED_BUNDLE_EXTS.has(ext)) {
                    nestedBundles.push(full);
                }
                walk(full);
            } else if (entry.isFile()) {
                if (isMachOFile(full)) {
                    looseMachOs.push(full);
                }
            }
        }
    };
    walk(resolvedApp);

    // Sort deepest-first for strict inside-out signing
    nestedBundles.sort((a, b) => depthOf(b) - depthOf(a));
    looseMachOs.sort((a, b) => depthOf(b) - depthOf(a));

    const effectiveIdentity = String(identity || '-').trim() || '-';
    if (!quiet) {
        console.log(
            `[sign-macos-app] Signing ${resolvedApp} inside-out with identity "${effectiveIdentity}"`
            + ` (${looseMachOs.length} Mach-O files, ${nestedBundles.length} nested bundles)...`
        );
    }

    // 1. Sign all Mach-O binaries/dylibs deepest-first (excluding outer bundle's main executable,
    //    which is signed together with the outer .app bundle at the end)
    const machOSignArgs = buildSignArgs(effectiveIdentity, { entitlements: null, hardenedRuntime: true, deep: false });
    for (const bin of looseMachOs) {
        if (path.dirname(bin) === mainExecutableDir) continue;
        runCodesign([...machOSignArgs, bin], { quiet: true });
    }

    // 2. Sign nested bundles deepest-first (without --deep so already-signed inner Mach-Os stay sealed)
    const nestedBundleSignArgs = buildSignArgs(effectiveIdentity, { entitlements: null, hardenedRuntime: true, deep: false });
    for (const bundle of nestedBundles) {
        // Skip bundles that have no Info.plist and no MacOS executable (e.g. non-code .bundle resource folders)
        const hasInfoPlist = fs.existsSync(path.join(bundle, 'Contents', 'Info.plist'))
            || fs.existsSync(path.join(bundle, 'Resources', 'Info.plist'))
            || fs.existsSync(path.join(bundle, 'Info.plist'));
        if (!hasInfoPlist) continue;
        runCodesign([...nestedBundleSignArgs, bundle], { quiet: true });
    }

    // 3. Sign outer .app bundle (binds Info.plist, _CodeSignature/CodeResources, and Contents/MacOS/*)
    //    Explicitly bind CodeDirectory Identifier to CFBundleIdentifier so distinct editions never collide.
    const bundleIdentifier = readBundleIdentifier(resolvedApp);
    const outerSignArgs = buildSignArgs(effectiveIdentity, {
        entitlements,
        hardenedRuntime: true,
        deep: false,
        identifier: bundleIdentifier
    });
    runCodesign([...outerSignArgs, resolvedApp], { quiet });

    // 4. Strictly verify the signed outer bundle (including all nested code & resources)
    runCodesign(['--verify', '--deep', '--strict', '--verbose=2', resolvedApp], { quiet });

    const signedIdentifier = readSignedIdentifier(resolvedApp);
    if (bundleIdentifier && signedIdentifier && signedIdentifier !== bundleIdentifier) {
        throw new Error(
            `[sign-macos-app] Sealed codesign identifier "${signedIdentifier}" does not match Info.plist CFBundleIdentifier "${bundleIdentifier}" for ${resolvedApp}`
        );
    }

    if (!quiet) {
        console.log(`[sign-macos-app] Verified OK: ${resolvedApp} (Identifier=${signedIdentifier || bundleIdentifier || 'unknown'})`);
    }
    return {
        appPath: resolvedApp,
        identity: effectiveIdentity,
        bundleIdentifier: signedIdentifier || bundleIdentifier || null,
        signedMachOs: looseMachOs.length,
        signedNestedBundles: nestedBundles.length
    };
}

export function createMacosDmg(appPath, { dmgPath = null, volName = null, quiet = false } = {}) {
    if (process.platform !== 'darwin') {
        return { skipped: true };
    }
    const resolvedApp = path.resolve(appPath);
    const tauriConfPath = path.join(tauriDir, 'tauri.conf.json');
    let productName = path.basename(resolvedApp, '.app');
    let version = '1.1.0';
    try {
        const conf = JSON.parse(fs.readFileSync(tauriConfPath, 'utf8'));
        if (conf?.version) version = conf.version;
    } catch {
        // ignore
    }

    const archLabel = process.arch === 'arm64' ? 'aarch64' : process.arch;
    const bundleDir = path.dirname(path.dirname(resolvedApp)); // .../bundle
    const dmgDir = path.join(bundleDir, 'dmg');
    fs.mkdirSync(dmgDir, { recursive: true });
    const outDmg = dmgPath
        ? path.resolve(dmgPath)
        : path.join(dmgDir, `${productName}_${version}_${archLabel}.dmg`);

    const stagingDir = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-dmg-'));
    try {
        const stagedApp = path.join(stagingDir, path.basename(resolvedApp));
        // Use ditto to preserve code signatures, symlinks, and APFS metadata cleanly
        execFileSync('/usr/bin/ditto', [resolvedApp, stagedApp], { stdio: quiet ? 'pipe' : 'inherit' });
        fs.symlinkSync('/Applications', path.join(stagingDir, 'Applications'));

        try { fs.rmSync(outDmg, { force: true }); } catch { /* ignore */ }
        // Prune older versioned DMGs for the same product inside Cargo's bundle/dmg dir so builds don't accumulate bloat
        const sameProductPrefix = `${productName}_`;
        try {
            for (const entry of fs.readdirSync(dmgDir)) {
                if (entry.endsWith('.dmg') && entry.startsWith(sameProductPrefix)) {
                    const candidate = path.join(dmgDir, entry);
                    if (path.resolve(candidate) !== outDmg) {
                        fs.rmSync(candidate, { force: true });
                    }
                }
            }
        } catch { /* best-effort cleanup */ }
        if (!quiet) {
            console.log(`[sign-macos-app] Packaging signed DMG -> ${outDmg}...`);
        }
        const effectiveVolName = volName && String(volName).trim() ? String(volName).trim() : productName;
        execFileSync(
            '/usr/bin/hdiutil',
            [
                'create',
                '-volname', effectiveVolName,
                '-srcfolder', stagingDir,
                '-ov',
                '-format', 'UDZO',
                outDmg
            ],
            { stdio: quiet ? 'pipe' : 'inherit' }
        );
        if (!quiet) {
            console.log(`[sign-macos-app] DMG created: ${outDmg}`);
        }
        return { dmgPath: outDmg };
    } finally {
        try { fs.rmSync(stagingDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
}

function parseCliArgs(argv) {
    const opts = {
        appPath: null,
        target: null,
        identity: process.env.APPLE_SIGNING_IDENTITY || process.env.SIGN_IDENTITY || '-',
        entitlements: process.env.APPLE_ENTITLEMENTS || null,
        createDmg: false,
        dmgOut: null,
        quiet: false
    };
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (a === '--app' && argv[i + 1]) {
            opts.appPath = argv[++i];
        } else if (a === '--target' && argv[i + 1]) {
            opts.target = argv[++i];
        } else if (a === '--identity' && argv[i + 1]) {
            opts.identity = argv[++i];
        } else if (a === '--entitlements' && argv[i + 1]) {
            opts.entitlements = argv[++i];
        } else if (a === '--dmg') {
            opts.createDmg = true;
        } else if (a === '--dmg-out' && argv[i + 1]) {
            opts.createDmg = true;
            opts.dmgOut = argv[++i];
        } else if (a === '--quiet') {
            opts.quiet = true;
        }
    }
    return opts;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
    const opts = parseCliArgs(process.argv.slice(2));
    try {
        const appPath = opts.appPath || discoverDefaultAppPath(opts.target);
        signMacosApp(appPath, {
            identity: opts.identity,
            entitlements: opts.entitlements,
            quiet: opts.quiet
        });
        if (opts.createDmg) {
            createMacosDmg(appPath, {
                dmgPath: opts.dmgOut,
                quiet: opts.quiet
            });
        }
    } catch (err) {
        console.error(err?.message || err);
        process.exit(1);
    }
}
