#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Desktop UI build wrapper:
//   - On local macOS: delegates TypeScript type-check & Vite bundling to TP5 incremental build
//     via ops/scripts/remote-ops.mjs build:ui (pulling desktop/dist/ back), keeping local Mac RAM free.
//   - On Linux / TP5 / CI / CAMOUFOX_ALLOW_LOCAL_UI=1: runs tsc --noEmit && vite build directly.
//   - When CAMOUFOX_SKIP_UI_BUILD=1 (used during local macOS DMG build after remote UI sync):
//     verifies dist/index.html is present and skips running tsc/vite locally.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { linkXfrpcNetd } from './link-xfrpc-netd.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const desktopDir = path.resolve(__dirname, '..');
const _parentOfDesktop = path.resolve(desktopDir, '..');
const _grandParentOfDesktop = path.resolve(desktopDir, '..', '..');
const repoRoot = (!fs.existsSync(path.join(_parentOfDesktop, 'package.json')) && fs.existsSync(path.join(_grandParentOfDesktop, 'package.json')))
    ? _grandParentOfDesktop
    : _parentOfDesktop;

function runChecked(cmd, args, opts = {}) {
    const res = spawnSync(cmd, args, { stdio: 'inherit', ...opts });
    if (res.error) throw res.error;
    if (res.status !== 0) process.exit(res.status || 1);
}

function shouldRunLocally() {
    if (process.env.CAMOUFOX_REMOTE_EXEC === '1') return true;
    if (process.env.CAMOUFOX_ALLOW_LOCAL_UI === '1') return true;
    if (process.env.CAMOUFOX_FORCE_LOCAL === '1') return true;
    if (process.env.CI === 'true' || process.env.CI === '1') return true;
    if (process.platform !== 'darwin') return true;
    return false;
}

function main() {
    // 1. Link macOS native xfrpc-ios netd artifacts when not explicitly skipped (e.g. DMG builds on macOS)
    if (process.env.CAMOUFOX_SKIP_XFRPC_LINK !== '1') {
        linkXfrpcNetd({ repoRoot, vendorDir: path.join(desktopDir, 'vendor', 'netd') });
    }

    // 2. Skip UI compilation if remote build:ui already synced dist/ for this DMG build
    if (process.env.CAMOUFOX_SKIP_UI_BUILD === '1') {
        const indexHtml = path.join(desktopDir, 'dist', 'index.html');
        if (!fs.existsSync(indexHtml)) {
            console.error(`[build-ui] CAMOUFOX_SKIP_UI_BUILD=1 was set, but ${indexHtml} is missing. Run "npm run ui:build" first.`);
            process.exit(1);
        }
        console.log(`[build-ui] Reusing pre-built UI dist (${indexHtml}).`);
        return;
    }

    // 3. Delegate UI build to TP5 incremental runner when invoked on local macOS
    if (!shouldRunLocally()) {
        const remoteOps = path.join(repoRoot, 'ops', 'scripts', 'remote-ops.mjs');
        if (!fs.existsSync(remoteOps)) {
            console.error(`[build-ui] Missing remote ops script: ${remoteOps}`);
            process.exit(1);
        }
        console.log('[build-ui] Delegating UI build (tsc + vite) to remote incremental builder (TP5)...');
        runChecked(process.execPath, [remoteOps, 'build:ui'], { cwd: repoRoot });
        return;
    }

    // 4. Direct build (running on TP5 Linux, CI, or explicit CAMOUFOX_ALLOW_LOCAL_UI=1)
    runChecked('npx', ['tsc', '--noEmit'], { cwd: desktopDir });
    runChecked('npx', ['vite', 'build'], { cwd: desktopDir });
}

main();
