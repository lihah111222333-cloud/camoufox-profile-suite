#!/usr/bin/env node
/**
 * Idempotent installer for Camoufox kernel-level virtual camera injection.
 *
 * Installs:
 *   - Contents/Resources/defaults/pref/autoconfig.js
 *   - Contents/Resources/camera-inject/{bootstrap.sys.mjs,child.sys.mjs}
 *   - Contents/Resources/camoufox.cfg (replaces/appends marked snippet block idempotently)
 *
 * Targets (when not overridden via --target):
 *   1. /Applications/Camoufox Studio.app/Contents/Resources/resources/suite/runtime/camoufox/browsers/official/<ver>/Camoufox.app
 *   2. /Users/Shared/.CamoufoxStudio-<uid>.noindex/.base-camoufox-<ts>.app
 *   3. /Users/Shared/.CamoufoxStudio-<uid>.noindex/camoufox-<id>/Browser-<n>.app
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { withStudioPopupConfig } from '../../fingerprint/desktop/browser-popup.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const MARKER_START = '// ---- CAMOUFOX KERNEL CAMERA INJECTION START ----';
const MARKER_END = '// ---- CAMOUFOX KERNEL CAMERA INJECTION END ----';

function copyFileIfChanged(src, dst, mode = null) {
    const srcBuf = fs.readFileSync(src);
    if (fs.existsSync(dst)) {
        try {
            if (fs.readFileSync(dst).equals(srcBuf)) {
                if (mode !== null) fs.chmodSync(dst, mode);
                return false;
            }
        } catch {
            // overwrite
        }
    }
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    const tmp = `${dst}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tmp, srcBuf);
    if (mode !== null) fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, dst);
    return true;
}

function patchCamoufoxCfgIdempotent(cfgPath, snippetText) {
    const trimmedSnippet = snippetText.trim();
    let existing = '';
    if (fs.existsSync(cfgPath)) {
        existing = fs.readFileSync(cfgPath, 'utf8');
    } else {
        existing = '// Camoufox autoconfig\n';
    }

    // Ensure line 1 always begins with '//' (Mozilla autoconfig requirement)
    if (!existing.startsWith('//')) {
        existing = `// Camoufox autoconfig\n${existing}`;
    }

    const startIdx = existing.indexOf(MARKER_START);
    const endIdx = existing.indexOf(MARKER_END);
    let next;
    if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
        const before = existing.slice(0, startIdx).trimEnd();
        const after = existing.slice(endIdx + MARKER_END.length).trimStart();
        next = after
            ? `${before}\n\n${trimmedSnippet}\n\n${after}`
            : `${before}\n\n${trimmedSnippet}\n`;
    } else {
        next = `${existing.trimEnd()}\n\n${trimmedSnippet}\n`;
    }

    // Studio's popup observer shares the packaged AutoConfig entry point, but
    // runs independently of the camera and only on opted-in desktop launches.
    next = withStudioPopupConfig(next);
    if (fs.existsSync(cfgPath) && fs.readFileSync(cfgPath, 'utf8') === next) {
        return false;
    }
    const tmp = `${cfgPath}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tmp, next, { mode: 0o755 });
    fs.renameSync(tmp, cfgPath);
    return true;
}

export function discoverTargetApps(opts = {}) {
    const found = new Set();
    const addIfValid = (appPath) => {
        if (!appPath) return;
        const resDir = path.join(appPath, 'Contents', 'Resources');
        if (fs.existsSync(resDir) && fs.statSync(resDir).isDirectory()) {
            found.add(path.resolve(appPath));
        }
    };

    if (Array.isArray(opts.targets) && opts.targets.length > 0) {
        for (const t of opts.targets) addIfValid(t);
        return [...found];
    }

    // 1. Official bundled Camoufox.app inside Camoufox Studio.app
    const suiteRoot = opts.suiteRoot
        || process.env.CAMOUFOX_STUDIO_APP_SUITE
        || '/Applications/Camoufox Studio.app/Contents/Resources/resources/suite';
    const officialRoot = path.join(suiteRoot, 'runtime', 'camoufox', 'browsers', 'official');
    if (fs.existsSync(officialRoot)) {
        for (const ver of fs.readdirSync(officialRoot)) {
            addIfValid(path.join(officialRoot, ver, 'Camoufox.app'));
        }
    }

    // 2 & 3. Runtime copies under /Users/Shared/.CamoufoxStudio-*.noindex
    const sharedRoot = opts.sharedRoot || '/Users/Shared';
    if (fs.existsSync(sharedRoot)) {
        for (const entry of fs.readdirSync(sharedRoot)) {
            if (!/^\.CamoufoxStudio-.*\.noindex$/.test(entry)) continue;
            const noindexDir = path.join(sharedRoot, entry);
            let subEntries = [];
            try {
                subEntries = fs.readdirSync(noindexDir, { withFileTypes: true });
            } catch {
                continue;
            }
            for (const sub of subEntries) {
                if (!sub.isDirectory()) continue;
                if (/^\.base-camoufox-.*\.app$/.test(sub.name)) {
                    addIfValid(path.join(noindexDir, sub.name));
                } else if (/^camoufox-/.test(sub.name)) {
                    const profDir = path.join(noindexDir, sub.name);
                    try {
                        for (const item of fs.readdirSync(profDir)) {
                            if (/^Browser-.*\.app$/.test(item)) {
                                addIfValid(path.join(profDir, item));
                            }
                        }
                    } catch {
                        // ignore unreadable profile wrapper dir
                    }
                }
            }
        }
    }

    return [...found];
}

export function resolveBrowserResourcesDir(appPath) {
    if (!appPath) return null;
    const macRes = path.join(appPath, 'Contents', 'Resources');
    if (fs.existsSync(macRes) && fs.statSync(macRes).isDirectory()) {
        return macRes;
    }
    if (fs.existsSync(appPath) && fs.statSync(appPath).isDirectory()) {
        const flatMarkers = ['camoufox.exe', 'camoufox-bin', 'omni.ja', 'application.ini'];
        if (flatMarkers.some((m) => fs.existsSync(path.join(appPath, m)))) {
            return appPath;
        }
    }
    return null;
}

export function installIntoApp(appPath, kernelDir = __dirname) {
    const resDir = resolveBrowserResourcesDir(appPath);
    if (!resDir) {
        throw new Error(`Camoufox Resources directory not found under: ${appPath}`);
    }
    const autoconfigSrc = path.join(kernelDir, 'autoconfig.js');
    const snippetSrc = path.join(kernelDir, 'camoufox-cfg-snippet.js');
    const bootstrapSrc = path.join(kernelDir, 'bootstrap.sys.mjs');
    const childSrc = path.join(kernelDir, 'child.sys.mjs');

    for (const required of [autoconfigSrc, snippetSrc, bootstrapSrc, childSrc]) {
        if (!fs.existsSync(required)) {
            throw new Error(`Missing kernel camera source file: ${required}`);
        }
    }

    let changed = 0;
    const autoconfigDst = path.join(resDir, 'defaults', 'pref', 'autoconfig.js');
    if (copyFileIfChanged(autoconfigSrc, autoconfigDst, 0o644)) changed += 1;

    const injectDir = path.join(resDir, 'camera-inject');
    if (copyFileIfChanged(bootstrapSrc, path.join(injectDir, 'bootstrap.sys.mjs'), 0o644)) changed += 1;
    if (copyFileIfChanged(childSrc, path.join(injectDir, 'child.sys.mjs'), 0o644)) changed += 1;

    const snippetText = fs.readFileSync(snippetSrc, 'utf8');
    const cfgDst = path.join(resDir, 'camoufox.cfg');
    if (patchCamoufoxCfgIdempotent(cfgDst, snippetText)) changed += 1;

    return {
        appPath,
        changed,
        files: [
            autoconfigDst,
            path.join(injectDir, 'bootstrap.sys.mjs'),
            path.join(injectDir, 'child.sys.mjs'),
            cfgDst
        ]
    };
}

export function installKernelCamera(opts = {}) {
    const kernelDir = opts.kernelDir || __dirname;
    const targets = discoverTargetApps(opts);
    const results = [];
    for (const appPath of targets) {
        results.push(installIntoApp(appPath, kernelDir));
    }
    return {
        targetsCount: targets.length,
        changedCount: results.reduce((sum, r) => sum + r.changed, 0),
        results
    };
}

const isMain = Boolean(process.argv[1]) && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isMain) {
    const targets = [];
    let showTccHint = false;
    for (let i = 2; i < process.argv.length; i += 1) {
        const arg = process.argv[i];
        if (arg === '--target' && process.argv[i + 1]) {
            targets.push(process.argv[++i]);
        } else if (arg === '--tcc-hint') {
            showTccHint = true;
        }
    }
    const summary = installKernelCamera({ targets: targets.length ? targets : undefined });
    for (const r of summary.results) {
        console.log(`[camera/kernel/install] ${r.appPath} (changed=${r.changed})`);
    }
    if (summary.targetsCount === 0) {
        console.warn('[camera/kernel/install] No target Camoufox.app found.');
    } else {
        console.log(`[camera/kernel/install] Done: ${summary.targetsCount} app(s), ${summary.changedCount} file(s) updated.`);
    }
    if (showTccHint) {
        console.log('[camera/kernel/install] TCC hint: run `tccutil reset Camera dev.camoufox.studio` to re-test macOS Camera prompt.');
    }
}
