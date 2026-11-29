#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { linkXfrpcNetd } from '../desktop/scripts/link-xfrpc-netd.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const APP_SUITE_ROOT = process.env.CAMOUFOX_STUDIO_APP_SUITE
    || '/Applications/Camoufox Studio.app/Contents/Resources/resources/suite';

const SYNC_DIRS = [
    { dir: 'desktop', extRe: /\.mjs$/i },
    { dir: 'src/camoufox', extRe: /\.js$/i },
    { dir: 'src/utils', extRe: /\.js$/i }
];
const SYNC_EXTRA_FILES = [
    'scripts/query-traffic-attribution.js'
];

function collectSyncRelPaths() {
    const set = new Set();
    for (const { dir, extRe } of SYNC_DIRS) {
        const absDir = path.join(REPO_ROOT, dir);
        if (!fs.existsSync(absDir)) continue;
        for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
            if (!entry.isFile()) continue;
            if (entry.name.startsWith('.') || entry.name.includes('.sync-')) continue;
            if (!extRe.test(entry.name)) continue;
            set.add(`${dir}/${entry.name}`);
        }
    }
    for (const rel of SYNC_EXTRA_FILES) {
        if (fs.existsSync(path.join(REPO_ROOT, rel))) {
            set.add(rel);
        }
    }
    return [...set].sort();
}

function syncFileAtomic(src, dst, mode = null) {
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
    const tmp = `${dst}.sync-${process.pid}-${Date.now()}.tmp`;
    fs.writeFileSync(tmp, srcBuf, mode !== null ? { mode } : undefined);
    if (mode !== null) fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, dst);
    return true;
}

function syncTreeRecursive(srcDir, dstDir, relPrefix, { execMode = false } = {}) {
    if (!fs.existsSync(srcDir)) return 0;
    let updated = 0;
    fs.mkdirSync(dstDir, { recursive: true });
    const srcNames = new Set();
    for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
        if (entry.name === '.DS_Store' || entry.name.includes('.sync-') || entry.name.includes('.link-')) continue;
        srcNames.add(entry.name);
        const s = path.join(srcDir, entry.name);
        const d = path.join(dstDir, entry.name);
        const rel = `${relPrefix}/${entry.name}`;
        if (entry.isDirectory()) {
            updated += syncTreeRecursive(s, d, rel, { execMode });
        } else if (entry.isFile()) {
            const isBin = execMode && (
                entry.name === 'netd'
                || entry.name === 'nexus-doh'
                || entry.name.endsWith('.dylib')
                || entry.name.endsWith('.so')
            );
            if (syncFileAtomic(s, d, isBin ? 0o755 : null)) {
                updated += 1;
                console.log(`Synced: ${rel}`);
            }
        }
    }
    // Remove stale hashed assets in desktop/dist/assets when frontend rebuilds
    if (relPrefix.startsWith('desktop/dist') && fs.existsSync(dstDir)) {
        for (const existing of fs.readdirSync(dstDir)) {
            if (!srcNames.has(existing)) {
                try {
                    fs.rmSync(path.join(dstDir, existing), { recursive: true, force: true });
                } catch {
                    // ignore
                }
            }
        }
    }
    return updated;
}

if (!fs.existsSync(APP_SUITE_ROOT)) {
    console.error(`Target Camoufox Studio suite directory not found: ${APP_SUITE_ROOT}`);
    process.exit(1);
}

// 0. Automatically link & compile fresh xfrpc-ios native artifacts before syncing
linkXfrpcNetd({ repoRoot: REPO_ROOT });

const syncFiles = collectSyncRelPaths();

// 1. Validate syntax in source workspace first so broken code never gets synced
for (const rel of syncFiles) {
    const src = path.join(REPO_ROOT, rel);
    execFileSync(process.execPath, ['--check', src], { stdio: 'inherit' });
}

// 2. Sync native xfrpc-ios vendor artifacts & built frontend dist first (before triggering JS watcher)
let assetCopiedCount = 0;
assetCopiedCount += syncTreeRecursive(
    path.join(REPO_ROOT, 'desktop', 'vendor', 'netd'),
    path.join(APP_SUITE_ROOT, 'desktop', 'vendor', 'netd'),
    'desktop/vendor/netd',
    { execMode: true }
);
assetCopiedCount += syncTreeRecursive(
    path.join(REPO_ROOT, 'desktop', 'dist'),
    path.join(APP_SUITE_ROOT, 'desktop', 'dist'),
    'desktop/dist'
);

// 3. Copy backend JS/MJS atomically via temp file + rename so watchers trigger clean restart
let copiedCount = 0;
for (const rel of syncFiles) {
    const src = path.join(REPO_ROOT, rel);
    const dst = path.join(APP_SUITE_ROOT, rel);
    if (syncFileAtomic(src, dst)) {
        copiedCount += 1;
        console.log(`Synced: ${rel}`);
    }
}

console.log(
    `Sync complete (${copiedCount}/${syncFiles.length} backend file(s), ${assetCopiedCount} native/dist asset(s) updated in ${APP_SUITE_ROOT}).`
);
