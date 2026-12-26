// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 0 P0.4 unit tests:
//   - ops/scripts/remote-ops.mjs (--product, per-(ws_key, product) cache, frontend.outDir,
//     SHA-256 mtime preservation, prune --product / --stale-days, SSH env & repo fallback)
//   - fingerprint/desktop/scripts/sign-macos-app.mjs (cross-target DMG prefix & pruning)
//   - ops/scripts/version-guard.mjs (product:<id> & ext:<id> scope classification + commit trailer)
//   - fingerprint/desktop/scripts/bump-version.mjs (--product atomic sync & rollback)
//   - ops/scripts/check-distribution.mjs (core-v*, <product>-v*, legacy v*, blocked v1.0.0)

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
    DEFAULT_PRODUCT_ID,
    buildPruneSnippet,
    buildRsyncPullDistArgs,
    buildRsyncPushArgs,
    buildSshBaseArgs,
    buildUiCachedSnippet,
    computeProductCachePaths,
    computeWorkspaceKey,
    parseCliArgs,
    parseSshGOutput,
    resolveProductId,
    resolveProductUiOutDir,
    resolveSshFallback,
    restoreUnchangedFileMtimes,
    snapshotDirectoryChecksums,
    syncDirPreservingMtimes
} from '../ops/scripts/remote-ops.mjs';

import {
    computeStaleDmgPrefix,
    isStaleDmgCandidate,
    pruneStaleDmgs
} from '../fingerprint/desktop/scripts/sign-macos-app.mjs';

import {
    classifyChangedScopes
} from '../ops/scripts/version-guard.mjs';

import {
    bumpProductVersion,
    parseBumpCliArgs,
    readCurrentProductVersion,
    writeProductVersion
} from '../fingerprint/desktop/scripts/bump-version.mjs';

import {
    BLOCKED_RELEASE_TAG,
    parseReleaseTag,
    validateReleaseTagMetadata
} from '../ops/scripts/check-distribution.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function makeTmpDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeJson(filePath, obj) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, JSON.stringify(obj, null, 2) + '\n', 'utf8');
}

// ===========================================================================
// 1. ops/scripts/remote-ops.mjs
// ===========================================================================

test('remote-ops resolves product IDs, aliases, and CLI flags (--product, --use-product-outdir, --stale-days)', () => {
    const tmpRepo = makeTmpDir('cfx-remote-ops-alias-');
    try {
        writeJson(path.join(tmpRepo, 'products', 'registry.json'), {
            schema: 1,
            aliases: {
                admin: 'platform-studio',
                client: 'operator-client',
                taizi: 'cloud-baas'
            }
        });

        assert.equal(resolveProductId(undefined, { repoRoot: tmpRepo, env: {} }), DEFAULT_PRODUCT_ID);
        assert.equal(resolveProductId('admin', { repoRoot: tmpRepo, env: {} }), 'platform-studio');
        assert.equal(resolveProductId('client', { repoRoot: tmpRepo, env: {} }), 'operator-client');
        assert.equal(resolveProductId('taizi', { repoRoot: tmpRepo, env: {} }), 'cloud-baas');
        assert.equal(resolveProductId(undefined, { repoRoot: tmpRepo, env: { CAMOUFOX_PRODUCT: 'promo-cloud' } }), 'promo-cloud');
        assert.throws(() => resolveProductId('../escape', { repoRoot: tmpRepo, env: {} }), /Invalid product id/);

        const uiOpts = parseCliArgs(['build:ui', '--product', 'admin', '--use-product-outdir', '--force-build'], {});
        assert.equal(uiOpts.command, 'build:ui');
        assert.equal(uiOpts.product, 'platform-studio');
        assert.equal(uiOpts.productArg, 'platform-studio');
        assert.equal(uiOpts.explicitProduct, true);
        assert.equal(uiOpts.useProductOutDir, true);
        assert.equal(uiOpts.forceBuild, true);

        const envOpts = parseCliArgs(['build:ui'], { CAMOUFOX_PRODUCT: 'client' });
        assert.equal(envOpts.product, 'operator-client');
        assert.equal(envOpts.productArg, null);
        assert.equal(envOpts.explicitProduct, true);

        const pruneOpts = parseCliArgs(['prune', '--product=promo-cloud', '--stale-days', '14'], {});
        assert.equal(pruneOpts.command, 'prune');
        assert.equal(pruneOpts.productArg, 'promo-cloud');
        assert.equal(pruneOpts.staleDays, 14);

        const defaultPrune = parseCliArgs(['prune'], {});
        assert.equal(defaultPrune.productArg, null);
        assert.equal(defaultPrune.staleDays, null);

        assert.throws(() => parseCliArgs(['prune', '--stale-days', '0'], {}), /Invalid --stale-days/);
        assert.throws(() => parseCliArgs(['prune', '--stale-days=abc'], {}), /Invalid --stale-days/);
    } finally {
        fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
});

test('remote-ops isolates UI cache paths per (ws_key, product) and resolves manifest frontend.outDir safely', () => {
    const tmpRepo = makeTmpDir('cfx-remote-ops-cache-');
    try {
        writeJson(path.join(tmpRepo, 'products', 'platform-studio', 'product.manifest.json'), {
            id: 'platform-studio',
            version: '1.1.95',
            frontend: { outDir: 'dist-profiles/platform-studio' }
        });
        writeJson(path.join(tmpRepo, 'products', 'promo-cloud', 'product.manifest.json'), {
            id: 'promo-cloud',
            version: '1.0.0',
            frontend: { outDir: 'dist-profiles/promo-cloud' }
        });
        writeJson(path.join(tmpRepo, 'products', 'sdk-pool-platform', 'product.manifest.json'), {
            id: 'sdk-pool-platform',
            version: '1.0.0',
            targets: ['npm-sdk'],
            frontend: null
        });
        writeJson(path.join(tmpRepo, 'products', 'sdk-promo', 'product.manifest.json'), {
            id: 'sdk-promo',
            version: '1.0.0',
            targets: ['npm-sdk'],
            frontend: null
        });
        writeJson(path.join(tmpRepo, 'products', 'bad-out', 'product.manifest.json'), {
            id: 'bad-out',
            version: '1.0.0',
            frontend: { outDir: '../outside' }
        });

        // Default platform-studio without --use-product-outdir keeps legacy fingerprint/desktop/dist
        const studioDefault = resolveProductUiOutDir({ product: 'platform-studio', repoRoot: tmpRepo, env: {} });
        assert.equal(studioDefault.desktopOutDirRel, 'dist');
        assert.equal(studioDefault.repoOutDirRel, 'fingerprint/desktop/dist');
        assert.equal(studioDefault.usesCustomOutDir, false);

        // Explicit --use-product-outdir switches platform-studio to dist-profiles/platform-studio
        const studioCustom = resolveProductUiOutDir({
            product: 'platform-studio',
            useProductOutDir: true,
            repoRoot: tmpRepo,
            env: {}
        });
        assert.equal(studioCustom.desktopOutDirRel, 'dist-profiles/platform-studio');
        assert.equal(studioCustom.repoOutDirRel, 'fingerprint/desktop/dist-profiles/platform-studio');

        // Non-default product automatically uses its manifest frontend.outDir
        const promoOut = resolveProductUiOutDir({ product: 'promo-cloud', repoRoot: tmpRepo, env: {} });
        assert.equal(promoOut.desktopOutDirRel, 'dist-profiles/promo-cloud');
        assert.equal(promoOut.repoOutDirRel, 'fingerprint/desktop/dist-profiles/promo-cloud');
        assert.equal(promoOut.hasFrontend, true);

        // Pure npm-sdk products report hasFrontend: false
        const poolSdkOut = resolveProductUiOutDir({ product: 'sdk-pool-platform', repoRoot: tmpRepo, env: {} });
        assert.equal(poolSdkOut.hasFrontend, false);
        const promoSdkOut = resolveProductUiOutDir({ product: 'sdk-promo', repoRoot: tmpRepo, env: {} });
        assert.equal(promoSdkOut.hasFrontend, false);

        // Path traversal outDir is rejected
        assert.throws(
            () => resolveProductUiOutDir({ product: 'bad-out', repoRoot: tmpRepo, env: {} }),
            /Invalid frontend outDir/
        );

        // Cache paths isolated across products and workspaces
        const ws1 = '/root/build-workspaces/camoufox-profile-suite';
        const ws2 = '/root/build-workspaces/camoufox-profile-suite-alt';
        const key1 = computeWorkspaceKey(ws1);
        const key2 = computeWorkspaceKey(ws2);
        assert.notEqual(key1, key2);

        const cStudio = computeProductCachePaths({ remoteDir: ws1, product: 'platform-studio', repoRoot: tmpRepo, env: {} });
        const cPromo = computeProductCachePaths({ remoteDir: ws1, product: 'promo-cloud', repoRoot: tmpRepo, env: {} });
        const cPromoWs2 = computeProductCachePaths({ remoteDir: ws2, product: 'promo-cloud', repoRoot: tmpRepo, env: {} });

        assert.equal(cStudio.tsBuildInfoFile, `/root/.cache/camoufox-remote-build/tsc/${key1}/platform-studio.tsbuildinfo`);
        assert.equal(cStudio.viteCacheDir, `/root/.cache/camoufox-remote-build/vite/${key1}/platform-studio`);
        assert.equal(cStudio.uiHashFile, `/root/.cache/camoufox-remote-build/state/ui-hash-${key1}-platform-studio`);

        assert.notEqual(cStudio.tsBuildInfoFile, cPromo.tsBuildInfoFile);
        assert.notEqual(cStudio.viteCacheDir, cPromo.viteCacheDir);
        assert.notEqual(cStudio.uiHashFile, cPromo.uiHashFile);
        assert.notEqual(cPromo.tsBuildInfoFile, cPromoWs2.tsBuildInfoFile);

        // Generated build snippet includes isolated paths, hash inputs, and --outDir when non-default
        const promoSnippet = buildUiCachedSnippet({ remoteDir: ws1, product: 'promo-cloud', repoRoot: tmpRepo, env: {} });
        assert.match(promoSnippet, /tsc\/\$\{ws_key\}\/\$\{product\}\.tsbuildinfo/);
        assert.match(promoSnippet, /vite\/\$\{ws_key\}\/\$\{product\}/);
        assert.match(promoSnippet, /state\/ui-hash-\$\{ws_key\}-\$\{product\}/);
        assert.match(promoSnippet, /products\/\$\{product\}\/product\.manifest\.json/);
        assert.match(promoSnippet, /VERSION/);
        assert.match(promoSnippet, /CAMOUFOX_PRODUCT=/);
        assert.match(promoSnippet, /fingerprint\/desktop\/vite\.config\.ts/);
        assert.match(promoSnippet, /if \[ -d extensions \]/);
        assert.match(promoSnippet, /vite build --emptyOutDir --outDir dist-profiles\/promo-cloud/);

        // Bash syntax validation on generated UI and prune snippets
        const checkBashSyntax = (snippet) => {
            const res = spawnSync('bash', ['-n'], { input: snippet, encoding: 'utf8' });
            assert.equal(res.status, 0, `bash -n failed: ${res.stderr}`);
        };
        checkBashSyntax(promoSnippet);

        // Rsync push excludes dist-profiles/ and pull targets product outDir
        const pushArgs = buildRsyncPushArgs({ repoRoot: tmpRepo, host: 'tp5', remoteDir: ws1, env: {} });
        assert.ok(pushArgs.includes('fingerprint/desktop/dist/'));
        assert.ok(pushArgs.includes('fingerprint/desktop/dist-profiles/'));

        const pullPromoArgs = buildRsyncPullDistArgs({
            repoRoot: tmpRepo,
            host: 'tp5',
            remoteDir: ws1,
            product: 'promo-cloud',
            env: {}
        });
        assert.equal(pullPromoArgs[pullPromoArgs.length - 2], `tp5:${ws1}/fingerprint/desktop/dist-profiles/promo-cloud/`);
        assert.equal(pullPromoArgs[pullPromoArgs.length - 1], path.join(tmpRepo, 'fingerprint', 'desktop', 'dist-profiles', 'promo-cloud') + path.sep);

        // Prune snippet targets only requested product or stale days
        const pruneProd = buildPruneSnippet({ remoteDir: ws1, product: 'client', repoRoot: tmpRepo, env: {} });
        checkBashSyntax(pruneProd);
        assert.match(pruneProd, /tsc"\/\*\/operator-client\.tsbuildinfo/);
        assert.match(pruneProd, /vite"\/\*\/operator-client/);
        assert.match(pruneProd, /state"\/ui-hash-\?\?\?\?\?\?\?\?\?\?\?\?-operator-client/);
        assert.doesNotMatch(pruneProd, /tsc"\/\*\s+"\$CAMOUFOX_REMOTE_CACHE_DIR\/vite"\/\*/);

        const pruneStale = buildPruneSnippet({ remoteDir: ws1, staleDays: 7, repoRoot: tmpRepo, env: {} });
        checkBashSyntax(pruneStale);
        assert.match(pruneStale, /-mtime \+7/);
    } finally {
        fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
});

test('remote-ops SHA-256 mtime preservation keeps unchanged file timestamps and updates changed files', () => {
    const tmpBase = makeTmpDir('cfx-mtime-preserve-');
    try {
        const distDir = path.join(tmpBase, 'dist');
        const srcDir = path.join(tmpBase, 'incoming');
        fs.mkdirSync(path.join(distDir, 'assets'), { recursive: true });
        fs.mkdirSync(path.join(srcDir, 'assets'), { recursive: true });

        const unchangedFile = path.join(distDir, 'assets', 'vendor.js');
        const changedFile = path.join(distDir, 'index.html');
        const removedFile = path.join(distDir, 'assets', 'obsolete.js');

        fs.writeFileSync(unchangedFile, 'console.log("vendor-v1");\n', 'utf8');
        fs.writeFileSync(changedFile, '<html>v1</html>\n', 'utf8');
        fs.writeFileSync(removedFile, 'old chunk\n', 'utf8');

        const oldDate = new Date('2024-03-15T12:00:00.000Z');
        fs.utimesSync(unchangedFile, oldDate, oldDate);
        fs.utimesSync(changedFile, oldDate, oldDate);

        // 1. Test snapshot + overwrite + restoreUnchangedFileMtimes (simulating rsync pull)
        const snap = snapshotDirectoryChecksums(distDir);
        const newDate = new Date('2026-06-01T08:30:00.000Z');

        // Overwrite vendor.js with identical content and newer mtime
        fs.writeFileSync(unchangedFile, 'console.log("vendor-v1");\n', 'utf8');
        fs.utimesSync(unchangedFile, newDate, newDate);

        // Overwrite index.html with different content and newer mtime
        fs.writeFileSync(changedFile, '<html>v2</html>\n', 'utf8');
        fs.utimesSync(changedFile, newDate, newDate);

        // Remove obsolete.js and add new.js
        fs.rmSync(removedFile);
        const addedFile = path.join(distDir, 'assets', 'new.js');
        fs.writeFileSync(addedFile, 'console.log("new");\n', 'utf8');

        const stats = restoreUnchangedFileMtimes(distDir, snap);
        assert.deepEqual(stats, { preserved: 1, updated: 1, added: 1, removed: 1, total: 3 });

        assert.equal(Math.trunc(fs.statSync(unchangedFile).mtimeMs), Math.trunc(oldDate.getTime()));
        assert.equal(Math.trunc(fs.statSync(changedFile).mtimeMs), Math.trunc(newDate.getTime()));

        // 2. Test syncDirPreservingMtimes directly
        fs.writeFileSync(path.join(srcDir, 'assets', 'vendor.js'), 'console.log("vendor-v1");\n', 'utf8');
        fs.writeFileSync(path.join(srcDir, 'index.html'), '<html>v3</html>\n', 'utf8');
        fs.utimesSync(path.join(srcDir, 'assets', 'vendor.js'), newDate, newDate);

        const syncStats = syncDirPreservingMtimes(srcDir, distDir);
        assert.equal(syncStats.preserved, 1);
        assert.equal(syncStats.updated, 1);
        assert.equal(syncStats.removed, 1);
        assert.equal(Math.trunc(fs.statSync(unchangedFile).mtimeMs), Math.trunc(oldDate.getTime()));
        assert.equal(fs.readFileSync(changedFile, 'utf8'), '<html>v3</html>\n');
        assert.equal(fs.existsSync(addedFile), false);
    } finally {
        fs.rmSync(tmpBase, { recursive: true, force: true });
    }
});

test('remote-ops buildSshBaseArgs supports explicit SSH env overrides and auto-fallback for moved tp5 repo keys', () => {
    const tmpRepo = makeTmpDir('cfx-ssh-fallback-');
    try {
        const keyDir = path.join(tmpRepo, '服务器');
        fs.mkdirSync(keyDir, { recursive: true });
        const repoKey = path.join(keyDir, 'id_ed25519_tp5');
        const repoKnownHosts = path.join(keyDir, 'known_hosts_tp5');
        fs.writeFileSync(repoKey, 'FAKE-KEY\n', { mode: 0o600 });
        fs.writeFileSync(repoKnownHosts, '156.240.236.16 ssh-ed25519 AAAA\n', { mode: 0o644 });

        // parseSshGOutput parses hostname, identityfile, and userknownhostsfile
        const staleSshG = [
            'user root',
            'hostname 156.240.236.16',
            'port 22',
            'identityfile /old/deleted/repo/服务器/id_ed25519_tp5',
            'userknownhostsfile /old/deleted/repo/服务器/known_hosts_tp5'
        ].join('\n');
        const parsed = parseSshGOutput(staleSshG, { homeDir: '/Users/tester' });
        assert.equal(parsed.hostname, '156.240.236.16');
        assert.deepEqual(parsed.identityFiles, ['/old/deleted/repo/服务器/id_ed25519_tp5']);
        assert.deepEqual(parsed.userKnownHostsFiles, ['/old/deleted/repo/服务器/known_hosts_tp5']);

        // Case 1: Explicit env vars always take precedence
        const envArgs = buildSshBaseArgs({
            host: 'tp5',
            repoRoot: tmpRepo,
            env: {
                CAMOUFOX_SSH_IDENTITY_FILE: '/custom/id_key',
                CAMOUFOX_SSH_KNOWN_HOSTS_FILE: '/custom/known_hosts'
            },
            readSshConfig: () => { throw new Error('should not call ssh -G when both env overrides are set'); }
        });
        assert.equal(envArgs[envArgs.indexOf('-i') + 1], '/custom/id_key');
        assert.ok(envArgs.includes('UserKnownHostsFile=/custom/known_hosts'));

        // Case 2: Stale ~/.ssh/config paths auto-fallback to current repo's 服务器/{id_ed25519_tp5,known_hosts_tp5}
        const fallbackRes = resolveSshFallback({
            host: 'tp5',
            repoRoot: tmpRepo,
            env: {},
            readSshConfig: () => parsed
        });
        assert.equal(fallbackRes.identityFile, repoKey);
        assert.equal(fallbackRes.identitySource, 'repo-fallback');
        assert.equal(fallbackRes.knownHostsFile, repoKnownHosts);
        assert.equal(fallbackRes.knownHostsSource, 'repo-fallback');

        const fallbackArgs = buildSshBaseArgs({
            host: 'tp5',
            repoRoot: tmpRepo,
            env: {},
            readSshConfig: () => parsed
        });
        assert.equal(fallbackArgs[fallbackArgs.indexOf('-i') + 1], repoKey);
        assert.ok(fallbackArgs.includes(`UserKnownHostsFile=${repoKnownHosts}`));

        // Case 3: When configured paths already exist, do NOT inject extra fallback flags
        const validConfig = {
            hostname: '156.240.236.16',
            identityFiles: [repoKey],
            userKnownHostsFiles: [repoKnownHosts]
        };
        const noOverrideRes = resolveSshFallback({
            host: 'tp5',
            repoRoot: tmpRepo,
            env: {},
            readSshConfig: () => validConfig
        });
        assert.equal(noOverrideRes.identityFile, null);
        assert.equal(noOverrideRes.knownHostsFile, null);

        // Case 4: Unrelated host (vpn1) does NOT receive tp5 fallback key
        const otherHostRes = resolveSshFallback({
            host: 'vpn1',
            repoRoot: tmpRepo,
            env: {},
            readSshConfig: () => ({
                hostname: '156.238.245.223',
                identityFiles: ['/nonexistent/vpn1_key'],
                userKnownHostsFiles: ['/nonexistent/vpn1_hosts']
            })
        });
        assert.equal(otherHostRes.identityFile, null);
        assert.equal(otherHostRes.knownHostsFile, null);
    } finally {
        fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
});

// ===========================================================================
// 2. fingerprint/desktop/scripts/sign-macos-app.mjs
// ===========================================================================

test('sign-macos-app computeStaleDmgPrefix and pruneStaleDmgs keep other targets and variants intact', () => {
    assert.equal(
        computeStaleDmgPrefix('Camoufox Studio_tp5_1.1.94_aarch64.dmg', 'Camoufox Studio', '1.1.94'),
        'Camoufox Studio_tp5_'
    );
    assert.equal(
        computeStaleDmgPrefix('Camoufox Studio-tp5_1.1.94_aarch64.dmg', 'Camoufox Studio', '1.1.94'),
        'Camoufox Studio-tp5_'
    );
    assert.equal(
        computeStaleDmgPrefix('Camoufox Studio_vpn1_1.1.94_aarch64.dmg', 'Camoufox Studio', '1.1.94'),
        'Camoufox Studio_vpn1_'
    );
    assert.equal(
        computeStaleDmgPrefix('Camoufox Studio_1.1.94_aarch64.dmg', 'Camoufox Studio', '1.1.94'),
        'Camoufox Studio_'
    );
    // Semver fallback when version argument differs from filename
    assert.equal(
        computeStaleDmgPrefix('Camoufox Studio_vpn1_2.0.1_aarch64.dmg', 'Camoufox Studio', '1.1.94'),
        'Camoufox Studio_vpn1_'
    );

    assert.equal(
        isStaleDmgCandidate('Camoufox Studio_tp5_1.1.93_aarch64.dmg', 'Camoufox Studio_tp5_1.1.94_aarch64.dmg', {
            productName: 'Camoufox Studio',
            version: '1.1.94'
        }),
        true
    );
    assert.equal(
        isStaleDmgCandidate('Camoufox Studio_vpn1_1.1.93_aarch64.dmg', 'Camoufox Studio_tp5_1.1.94_aarch64.dmg', {
            productName: 'Camoufox Studio',
            version: '1.1.94'
        }),
        false
    );
    // Untagged build MUST NOT match tagged DMG
    assert.equal(
        isStaleDmgCandidate('Camoufox Studio_tp5_1.1.93_aarch64.dmg', 'Camoufox Studio_1.1.94_aarch64.dmg', {
            productName: 'Camoufox Studio',
            version: '1.1.94'
        }),
        false
    );

    const dmgDir = makeTmpDir('cfx-dmg-prune-');
    try {
        const files = [
            'Camoufox Studio_tp5_1.1.93_aarch64.dmg',
            'Camoufox Studio_tp5_1.1.94_aarch64.dmg',
            'Camoufox Studio_vpn1_1.1.93_aarch64.dmg',
            'Camoufox Studio-tp5_1.1.93_aarch64.dmg',
            'Camoufox Studio_1.1.93_aarch64.dmg',
            'Camoufox Cloud_tp5_1.1.93_aarch64.dmg'
        ];
        for (const f of files) {
            fs.writeFileSync(path.join(dmgDir, f), f, 'utf8');
        }

        // Building tp5 1.1.94 removes ONLY tp5 1.1.93
        const removedTp5 = pruneStaleDmgs(dmgDir, path.join(dmgDir, 'Camoufox Studio_tp5_1.1.94_aarch64.dmg'), {
            productName: 'Camoufox Studio',
            version: '1.1.94'
        });
        assert.deepEqual(removedTp5, ['Camoufox Studio_tp5_1.1.93_aarch64.dmg']);
        assert.deepEqual(fs.readdirSync(dmgDir).sort(), [
            'Camoufox Cloud_tp5_1.1.93_aarch64.dmg',
            'Camoufox Studio-tp5_1.1.93_aarch64.dmg',
            'Camoufox Studio_1.1.93_aarch64.dmg',
            'Camoufox Studio_tp5_1.1.94_aarch64.dmg',
            'Camoufox Studio_vpn1_1.1.93_aarch64.dmg'
        ]);

        // Building untagged 1.1.94 removes ONLY untagged 1.1.93, preserving tp5, vpn1, -tp5, Cloud
        const untaggedOut = path.join(dmgDir, 'Camoufox Studio_1.1.94_aarch64.dmg');
        fs.writeFileSync(untaggedOut, 'new untagged', 'utf8');
        const removedUntagged = pruneStaleDmgs(dmgDir, untaggedOut, {
            productName: 'Camoufox Studio',
            version: '1.1.94'
        });
        assert.deepEqual(removedUntagged, ['Camoufox Studio_1.1.93_aarch64.dmg']);
        assert.ok(fs.existsSync(path.join(dmgDir, 'Camoufox Studio_tp5_1.1.94_aarch64.dmg')));
        assert.ok(fs.existsSync(path.join(dmgDir, 'Camoufox Studio_vpn1_1.1.93_aarch64.dmg')));
        assert.ok(fs.existsSync(path.join(dmgDir, 'Camoufox Studio-tp5_1.1.93_aarch64.dmg')));

        // Building hyphen-tagged -tp5 1.1.94 removes ONLY -tp5 1.1.93
        const hyphenOut = path.join(dmgDir, 'Camoufox Studio-tp5_1.1.94_aarch64.dmg');
        fs.writeFileSync(hyphenOut, 'new hyphen', 'utf8');
        const removedHyphen = pruneStaleDmgs(dmgDir, hyphenOut, {
            productName: 'Camoufox Studio',
            version: '1.1.94'
        });
        assert.deepEqual(removedHyphen, ['Camoufox Studio-tp5_1.1.93_aarch64.dmg']);
        assert.ok(fs.existsSync(path.join(dmgDir, 'Camoufox Studio_tp5_1.1.94_aarch64.dmg')));
    } finally {
        fs.rmSync(dmgDir, { recursive: true, force: true });
    }
});

// ===========================================================================
// 3. ops/scripts/version-guard.mjs
// ===========================================================================

test('version-guard classifies product:<id> and ext:<id> scopes and writes them to Sub-Scopes trailer', () => {
    assert.deepEqual(
        classifyChangedScopes(['products/promo-cloud/product.manifest.json']),
        ['product:promo-cloud']
    );
    assert.deepEqual(
        classifyChangedScopes(['extensions/google-antigravity/index.mjs']),
        ['ext:google-antigravity']
    );
    assert.deepEqual(
        classifyChangedScopes([
            'products/cloud-baas/product.manifest.json',
            'extensions/promo-channel/routes.mjs',
            'ops/scripts/remote-ops.mjs',
            'fingerprint/src/camoufox/client.js'
        ]),
        ['ext:promo-channel', 'fingerprint', 'ops', 'product:cloud-baas']
    );
    // Registry at products root stays main without crashing
    assert.deepEqual(classifyChangedScopes(['products/registry.json']), ['main']);

    // End-to-end hook check in isolated temp git repo
    const tmp = makeTmpDir('cfx-vg-product-scope-');
    try {
        const git = (args) => execFileSync('git', args, {
            cwd: tmp,
            encoding: 'utf8',
            env: {
                ...process.env,
                GIT_AUTHOR_NAME: 'Test',
                GIT_AUTHOR_EMAIL: 'test@example.com',
                GIT_COMMITTER_NAME: 'Test',
                GIT_COMMITTER_EMAIL: 'test@example.com'
            }
        });

        git(['init', '-b', 'main']);
        fs.mkdirSync(path.join(tmp, 'ops', 'scripts'), { recursive: true });
        fs.mkdirSync(path.join(tmp, '.githooks'), { recursive: true });
        fs.copyFileSync(path.join(REPO_ROOT, 'ops/scripts/version-guard.mjs'), path.join(tmp, 'ops/scripts/version-guard.mjs'));
        fs.copyFileSync(path.join(REPO_ROOT, '.githooks/pre-commit'), path.join(tmp, '.githooks/pre-commit'));
        fs.copyFileSync(path.join(REPO_ROOT, '.githooks/commit-msg'), path.join(tmp, '.githooks/commit-msg'));
        fs.chmodSync(path.join(tmp, '.githooks/pre-commit'), 0o755);
        fs.chmodSync(path.join(tmp, '.githooks/commit-msg'), 0o755);

        writeJson(path.join(tmp, 'package.json'), { name: 'test-main', version: '1.0.1' });
        writeJson(path.join(tmp, 'repo-manifest.json'), { version: '1.0.01' });
        fs.writeFileSync(path.join(tmp, 'VERSION'), '1.0.01\n', 'utf8');
        git(['config', 'core.hooksPath', '.githooks']);

        git(['add', '.']);
        git(['commit', '-m', 'chore: init']);

        writeJson(path.join(tmp, 'products', 'promo-cloud', 'product.manifest.json'), { id: 'promo-cloud', version: '1.0.0' });
        fs.mkdirSync(path.join(tmp, 'extensions', 'promo-channel'), { recursive: true });
        fs.writeFileSync(path.join(tmp, 'extensions', 'promo-channel', 'index.mjs'), 'export const promo = true;\n', 'utf8');
        git(['add', 'products/promo-cloud/product.manifest.json', 'extensions/promo-channel/index.mjs']);
        git(['commit', '-m', 'feat: add promo product and ext']);

        const msg = git(['log', '-1', '--pretty=%B']);
        assert.match(msg, /^\[v1\.0\.02\] feat: add promo product and ext/);
        assert.match(msg, /Sub-Scopes: ext:promo-channel,product:promo-cloud/);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

// ===========================================================================
// 4. fingerprint/desktop/scripts/bump-version.mjs
// ===========================================================================

test('bump-version supports --product atomic updates, overlays, platform-studio desktop sync, and pre-write rollback', () => {
    const tmpRepo = makeTmpDir('cfx-bump-product-');
    try {
        const baseDesktopDir = path.join(tmpRepo, 'fingerprint', 'desktop');
        const tauriDir = path.join(baseDesktopDir, 'src-tauri');
        fs.mkdirSync(tauriDir, { recursive: true });

        writeJson(path.join(tmpRepo, 'products', 'registry.json'), {
            schema: 1,
            aliases: { admin: 'platform-studio', client: 'operator-client' }
        });

        // Desktop core files for platform-studio
        writeJson(path.join(baseDesktopDir, 'package.json'), { name: 'camoufox-studio-ui', version: '1.1.95' });
        writeJson(path.join(tauriDir, 'tauri.conf.json'), { productName: 'Camoufox Studio', version: '1.1.95' });
        fs.writeFileSync(
            path.join(tauriDir, 'Cargo.toml'),
            '[package]\nname = "camoufox-studio"\nversion = "1.1.95"\nedition = "2021"\n\n[dependencies]\nserde = { version = "1.0.0" }\n',
            'utf8'
        );
        // tauri.client.conf.json WITH version -> must update on platform-studio bump
        writeJson(path.join(tauriDir, 'tauri.client.conf.json'), { productName: 'Camoufox Cloud', version: '1.1.95' });
        // tauri.windows.conf.json WITHOUT version -> must remain untouched (no version key injected)
        writeJson(path.join(tauriDir, 'tauri.windows.conf.json'), { bundle: { targets: ['nsis'] } });

        // Product 1: platform-studio
        writeJson(path.join(tmpRepo, 'products', 'platform-studio', 'product.manifest.json'), {
            id: 'platform-studio',
            version: '1.1.95',
            desktop: {
                tauriOverlay: 'products/platform-studio/tauri.overlay.json',
                tauriWindowsOverlay: 'products/platform-studio/tauri.windows.overlay.json'
            }
        });
        writeJson(path.join(tmpRepo, 'products', 'platform-studio', 'tauri.overlay.json'), {
            productName: 'Camoufox Studio',
            version: '1.1.95'
        });
        writeJson(path.join(tmpRepo, 'products', 'platform-studio', 'tauri.windows.overlay.json'), {
            version: '1.1.95',
            bundle: { targets: ['nsis'] }
        });

        // Product 2: operator-client
        writeJson(path.join(tmpRepo, 'products', 'operator-client', 'product.manifest.json'), {
            id: 'operator-client',
            version: '1.0.0',
            desktop: {
                tauriOverlay: 'products/operator-client/tauri.overlay.json',
                tauriWindowsOverlay: 'products/operator-client/tauri.windows.overlay.json'
            }
        });
        writeJson(path.join(tmpRepo, 'products', 'operator-client', 'tauri.overlay.json'), {
            productName: 'Camoufox Operator',
            version: '1.0.0'
        });
        writeJson(path.join(tmpRepo, 'products', 'operator-client', 'tauri.windows.overlay.json'), {
            version: '1.0.0'
        });

        // Product 3: promo-cloud (cloud-only, desktop: null)
        writeJson(path.join(tmpRepo, 'products', 'promo-cloud', 'product.manifest.json'), {
            id: 'promo-cloud',
            version: '1.0.0',
            desktop: null
        });

        // Parse CLI args test
        const cli = parseBumpCliArgs(['minor', '--product', 'client', '--repo-root', tmpRepo, '--dry-run'], {});
        assert.equal(cli.bump, 'minor');
        assert.equal(cli.product, 'client');
        assert.equal(cli.repoRoot, tmpRepo);
        assert.equal(cli.dryRun, true);

        // 1. Bump promo-cloud (cloud-only) -> ONLY promo-cloud manifest changes
        const promoRes = bumpProductVersion({ product: 'promo-cloud', bump: 'patch', repoRoot: tmpRepo, quiet: true });
        assert.equal(promoRes.previous, '1.0.0');
        assert.equal(promoRes.next, '1.0.1');
        assert.equal(
            JSON.parse(fs.readFileSync(path.join(tmpRepo, 'products/promo-cloud/product.manifest.json'), 'utf8')).version,
            '1.0.1'
        );
        // Desktop files untouched
        assert.equal(JSON.parse(fs.readFileSync(path.join(baseDesktopDir, 'package.json'), 'utf8')).version, '1.1.95');

        // 2. Bump operator-client via alias 'client' -> updates manifest + overlays, leaves desktop/package.json untouched
        const opRes = bumpProductVersion({ product: 'client', bump: '1.2.0', repoRoot: tmpRepo, quiet: true });
        assert.equal(opRes.product, 'operator-client');
        assert.equal(opRes.next, '1.2.0');
        assert.equal(readCurrentProductVersion({ product: 'operator-client', repoRoot: tmpRepo }), '1.2.0');
        assert.equal(
            JSON.parse(fs.readFileSync(path.join(tmpRepo, 'products/operator-client/tauri.overlay.json'), 'utf8')).version,
            '1.2.0'
        );
        assert.equal(
            JSON.parse(fs.readFileSync(path.join(tmpRepo, 'products/operator-client/tauri.windows.overlay.json'), 'utf8')).version,
            '1.2.0'
        );
        assert.equal(JSON.parse(fs.readFileSync(path.join(baseDesktopDir, 'package.json'), 'utf8')).version, '1.1.95');

        // 3. Dry-run leaves disk untouched
        const dryRes = bumpProductVersion({ product: 'platform-studio', bump: 'patch', repoRoot: tmpRepo, dryRun: true, quiet: true });
        assert.equal(dryRes.next, '1.1.96');
        assert.equal(JSON.parse(fs.readFileSync(path.join(baseDesktopDir, 'package.json'), 'utf8')).version, '1.1.95');

        // 4. Bump platform-studio via CLI subprocess with --repo-root and --base-dir (isolated from real repo!)
        const sub = spawnSync(
            process.execPath,
            [
                path.join(REPO_ROOT, 'fingerprint/desktop/scripts/bump-version.mjs'),
                'patch',
                '--product', 'platform-studio',
                '--repo-root', tmpRepo,
                '--base-dir', baseDesktopDir,
                '--quiet'
            ],
            { encoding: 'utf8' }
        );
        assert.equal(sub.status, 0, sub.stderr);

        assert.equal(
            JSON.parse(fs.readFileSync(path.join(tmpRepo, 'products/platform-studio/product.manifest.json'), 'utf8')).version,
            '1.1.96'
        );
        assert.equal(
            JSON.parse(fs.readFileSync(path.join(tmpRepo, 'products/platform-studio/tauri.overlay.json'), 'utf8')).version,
            '1.1.96'
        );
        assert.equal(
            JSON.parse(fs.readFileSync(path.join(tmpRepo, 'products/platform-studio/tauri.windows.overlay.json'), 'utf8')).version,
            '1.1.96'
        );
        assert.equal(JSON.parse(fs.readFileSync(path.join(baseDesktopDir, 'package.json'), 'utf8')).version, '1.1.96');
        assert.equal(JSON.parse(fs.readFileSync(path.join(tauriDir, 'tauri.conf.json'), 'utf8')).version, '1.1.96');
        const cargoAfter = fs.readFileSync(path.join(tauriDir, 'Cargo.toml'), 'utf8');
        assert.match(cargoAfter, /\[package\][\s\S]*version = "1\.1\.96"/);
        assert.match(cargoAfter, /serde = \{ version = "1\.0\.0" \}/);
        assert.equal(JSON.parse(fs.readFileSync(path.join(tauriDir, 'tauri.client.conf.json'), 'utf8')).version, '1.1.96');
        assert.equal(
            Object.prototype.hasOwnProperty.call(
                JSON.parse(fs.readFileSync(path.join(tauriDir, 'tauri.windows.conf.json'), 'utf8')),
                'version'
            ),
            false
        );

        // 5. Atomic pre-validation: corrupt Cargo.toml prevents partial writes to manifest or package.json
        fs.writeFileSync(path.join(tauriDir, 'Cargo.toml'), '[package]\nname = "broken"\n', 'utf8');
        assert.throws(
            () => writeProductVersion('1.1.97', { product: 'platform-studio', repoRoot: tmpRepo, baseDesktopDir }),
            /Could not locate \[package\] version/
        );
        assert.equal(
            JSON.parse(fs.readFileSync(path.join(tmpRepo, 'products/platform-studio/product.manifest.json'), 'utf8')).version,
            '1.1.96'
        );
        assert.equal(JSON.parse(fs.readFileSync(path.join(baseDesktopDir, 'package.json'), 'utf8')).version, '1.1.96');
    } finally {
        fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
});

// ===========================================================================
// 5. ops/scripts/check-distribution.mjs
// ===========================================================================

test('check-distribution validates core-v*, <product>-v*, legacy v*, and blocks v1.0.0', () => {
    // Pure parser checks
    assert.deepEqual(parseReleaseTag(BLOCKED_RELEASE_TAG), { kind: 'blocked', tag: 'v1.0.0' });
    assert.deepEqual(parseReleaseTag('core-v1.0.192'), { kind: 'core', tag: 'core-v1.0.192', version: '1.0.192' });
    assert.deepEqual(parseReleaseTag('core-v1.0.1'), { kind: 'invalid-core', tag: 'core-v1.0.1' });
    assert.deepEqual(parseReleaseTag('promo-cloud-v1.0.0'), {
        kind: 'product',
        tag: 'promo-cloud-v1.0.0',
        productId: 'promo-cloud',
        version: '1.0.0'
    });
    assert.deepEqual(parseReleaseTag('v1.0.192'), { kind: 'legacy', tag: 'v1.0.192' });

    const files = new Map([
        ['VERSION', '1.0.192\n'],
        ['package.json', JSON.stringify({ name: 'test', version: '1.0.192' })],
        ['products/promo-cloud/product.manifest.json', JSON.stringify({ id: 'promo-cloud', version: '1.0.0' })],
        ['products/platform-studio/product.manifest.json', JSON.stringify({ id: 'platform-studio', version: '1.1.95' })]
    ]);
    const readFile = (rel) => files.get(rel) ?? null;

    // Valid tags
    assert.deepEqual(validateReleaseTagMetadata('core-v1.0.192', { readFile }), {
        kind: 'core',
        tag: 'core-v1.0.192',
        version: '1.0.192'
    });
    assert.deepEqual(validateReleaseTagMetadata('promo-cloud-v1.0.0', { readFile }), {
        kind: 'product',
        tag: 'promo-cloud-v1.0.0',
        productId: 'promo-cloud',
        version: '1.0.0'
    });
    assert.deepEqual(validateReleaseTagMetadata('platform-studio-v1.1.95', { readFile }), {
        kind: 'product',
        tag: 'platform-studio-v1.1.95',
        productId: 'platform-studio',
        version: '1.1.95'
    });
    assert.deepEqual(validateReleaseTagMetadata('v1.0.192', { readFile }), {
        kind: 'legacy',
        tag: 'v1.0.192',
        version: '1.0.192'
    });

    // Invalid / blocked tags
    assert.throws(() => validateReleaseTagMetadata('v1.0.0', { readFile }), /v1\.0\.0 retains historical OpenAPI/);
    assert.throws(() => validateReleaseTagMetadata('core-v1.0.193', { readFile }), /Core release tag must be core-v1\.0\.192/);
    assert.throws(() => validateReleaseTagMetadata('core-v1.0.1', { readFile }), /Invalid core release tag/);
    assert.throws(() => validateReleaseTagMetadata('promo-cloud-v1.0.1', { readFile }), /Product release tag must be promo-cloud-v1\.0\.0/);
    assert.throws(() => validateReleaseTagMetadata('nonexistent-v1.0.0', { readFile }), /Missing product manifest products\/nonexistent\/product\.manifest\.json/);
    assert.throws(() => validateReleaseTagMetadata('v1.0.192-bad', { readFile }), /Release tag must be v1\.0\.192\./);

    // End-to-end git repo CLI check via real ops/scripts/check-distribution.mjs
    const tmpBase = makeTmpDir('cfx-check-dist-tag-');
    try {
        const repoDir = path.join(tmpBase, 'repo');
        const stateDir = path.join(tmpBase, 'state');
        fs.mkdirSync(repoDir, { recursive: true });
        fs.mkdirSync(stateDir, { recursive: true });

        const env = {
            ...process.env,
            GMAIL_CREATOR_STATE_DIR: stateDir,
            GIT_AUTHOR_NAME: 'Test',
            GIT_AUTHOR_EMAIL: 'test@example.com',
            GIT_COMMITTER_NAME: 'Test',
            GIT_COMMITTER_EMAIL: 'test@example.com'
        };
        const git = (...args) => execFileSync('git', args, { cwd: repoDir, env, encoding: 'utf8' }).trim();

        git('init', '-q');
        fs.writeFileSync(path.join(repoDir, 'VERSION'), '1.0.192\n', 'utf8');
        writeJson(path.join(repoDir, 'package.json'), { name: 'test-dist', version: '1.0.192' });
        writeJson(path.join(repoDir, 'products', 'promo-cloud', 'product.manifest.json'), {
            id: 'promo-cloud',
            version: '1.0.0'
        });
        git('add', '.');
        git('commit', '-m', 'chore: release fixture');
        const head = git('rev-parse', 'HEAD');

        git('tag', 'core-v1.0.192', head);
        git('tag', 'core-v1.0.193', head);
        git('tag', 'promo-cloud-v1.0.0', head);
        git('tag', 'promo-cloud-v1.0.2', head);
        git('tag', 'ghost-product-v1.0.0', head);
        git('tag', 'v1.0.192', head);

        const runCheckTag = (tag) => spawnSync(
            process.execPath,
            [path.join(REPO_ROOT, 'ops/scripts/check-distribution.mjs'), 'tag', tag, head],
            { cwd: repoDir, env, encoding: 'utf8' }
        );

        assert.equal(runCheckTag('core-v1.0.192').status, 0);
        assert.equal(runCheckTag('promo-cloud-v1.0.0').status, 0);
        assert.equal(runCheckTag('v1.0.192').status, 0);

        const blocked = runCheckTag('v1.0.0');
        assert.equal(blocked.status, 1);
        assert.match(blocked.stderr, /v1\.0\.0 retains historical OpenAPI/);

        const wrongCore = runCheckTag('core-v1.0.193');
        assert.equal(wrongCore.status, 1);
        assert.match(wrongCore.stderr, /Core release tag must be core-v1\.0\.192/);

        const wrongProduct = runCheckTag('promo-cloud-v1.0.2');
        assert.equal(wrongProduct.status, 1);
        assert.match(wrongProduct.stderr, /Product release tag must be promo-cloud-v1\.0\.0/);

        const missingManifest = runCheckTag('ghost-product-v1.0.0');
        assert.equal(missingManifest.status, 1);
        assert.match(missingManifest.stderr, /Missing product manifest/);
    } finally {
        fs.rmSync(tmpBase, { recursive: true, force: true });
    }
});
