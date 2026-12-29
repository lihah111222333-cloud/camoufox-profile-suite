// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 3 P3.3 unit & integration tests:
//   - ops/scripts/pack-sdk.mjs (isolated zero-dep .tgz packaging for sdk-pool-platform & sdk-promo)
//   - ops/scripts/product-security-gate.mjs (SDK G1/G3/G4 isolated 0-node_modules import() probe & 5-case --self-test)
//   - ops/scripts/product-build.mjs (unified orchestrator --dry-run routing for all 6 products & illegal platform rejection)

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
    buildSdkPackageJson,
    packSdkProduct,
    parsePackSdkArgs,
    rewriteSdkCoreImportPaths,
    sanitizeNpmTarballName
} from '../ops/scripts/pack-sdk.mjs';

import {
    deriveDefaultPlatform,
    executeProductBuild,
    formatProductBuildPlan,
    getSupportedPlatformsForManifest,
    parseProductBuildArgs,
    planProductBuild
} from '../ops/scripts/product-build.mjs';

import {
    buildWindowsProductBuildSpec,
    collectWindowsSuiteCopyPlan,
    deepMergeJson,
    parseArgs as parseBuildWindowsArgs,
    resolveWindowsProductManifest
} from '../fingerprint/desktop/scripts/build-windows.mjs';

import {
    isNpmSdkProduct,
    runG1ManifestInterlock,
    runG3ArchiveAudit,
    runG4SdkImportProbe,
    runProductSecurityGate,
    runProductSecurityGateSelfTest
} from '../ops/scripts/product-security-gate.mjs';

import { loadProductManifest } from '../ops/scripts/product-manifest.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function makeTmpDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFile(filePath, content) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, content, 'utf8');
}

function createTarGz(filesMap, outTarPath) {
    const tmp = makeTmpDir('cfx-sdk-tar-');
    try {
        const rels = Object.keys(filesMap).sort();
        for (const rel of rels) {
            writeFile(path.join(tmp, rel), filesMap[rel]);
        }
        const listPath = path.join(tmp, '.list.txt');
        fs.writeFileSync(listPath, `${rels.join('\n')}\n`, 'utf8');
        execFileSync('tar', ['-czf', outTarPath, '-C', tmp, '-T', listPath], {
            env: { ...process.env, COPYFILE_DISABLE: '1' },
            stdio: ['ignore', 'pipe', 'pipe']
        });
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
}

// ===========================================================================
// 1. pack-sdk.mjs pure helpers
// ===========================================================================

test('pack-sdk pure helpers: CLI parsing, tarball naming, import rewriting, and zero-dep package.json', () => {
    const cli = parsePackSdkArgs(['--product', 'sdk-pool-platform', '--out', '/tmp/sdk-out', '--skip-gate', '--json']);
    assert.equal(cli.product, 'sdk-pool-platform');
    assert.equal(cli.outPath, '/tmp/sdk-out');
    assert.equal(cli.skipGate, true);
    assert.equal(cli.json, true);

    assert.equal(
        sanitizeNpmTarballName('@camoufox-suite/sdk-pool-platform', '1.0.0'),
        'camoufox-suite-sdk-pool-platform-1.0.0.tgz'
    );
    assert.equal(
        sanitizeNpmTarballName('@camoufox-suite/sdk-promo', '1.2.3'),
        'camoufox-suite-sdk-promo-1.2.3.tgz'
    );

    const src = [
        `import { a } from '../../../fingerprint/shared/sdk-core/index.mjs';`,
        `export { b } from '../../../fingerprint/shared/sdk-core/client.mjs';`,
        `const mod = await import('../../../shared/sdk-core/embed.mjs');`,
        `import { local } from './helper.mjs';`
    ].join('\n');

    const rewrittenTop = rewriteSdkCoreImportPaths(src, 'ext/index.mjs');
    assert.match(rewrittenTop, /from '\.\.\/sdk-core\/index\.mjs'/);
    assert.match(rewrittenTop, /from '\.\.\/sdk-core\/client\.mjs'/);
    assert.match(rewrittenTop, /import\('\.\.\/sdk-core\/embed\.mjs'\)/);
    assert.match(rewrittenTop, /from '\.\/helper\.mjs'/);

    const rewrittenNested = rewriteSdkCoreImportPaths(src, 'ext/sub/deep.mjs');
    assert.match(rewrittenNested, /from '\.\.\/\.\.\/sdk-core\/index\.mjs'/);
    assert.match(rewrittenNested, /from '\.\.\/\.\.\/sdk-core\/client\.mjs'/);

    const manifest = loadProductManifest('sdk-pool-platform', { repoRoot: REPO_ROOT });
    const pkgJson = buildSdkPackageJson(manifest, { coreVersion: '1.0.196' });
    assert.equal(pkgJson.name, '@camoufox-suite/sdk-pool-platform');
    assert.equal(pkgJson.version, manifest.version);
    assert.equal(pkgJson.type, 'module');
    assert.deepEqual(pkgJson.dependencies, {});
    assert.equal(pkgJson.exports['.'], './index.mjs');
    assert.equal(pkgJson.exports['./core'], './sdk-core/index.mjs');
    assert.equal(pkgJson.exports['./embed'], './sdk-core/embed.mjs');
});

// ===========================================================================
// 2. Real pack-sdk.mjs packaging + L4 G1-G4 isolated import() probe
// ===========================================================================

test('pack-sdk packages real sdk-pool-platform and sdk-promo .tgz tarballs passing L4 G1-G4 isolated import probe', async () => {
    const outDir = makeTmpDir('cfx-pack-sdk-real-');
    try {
        // 1. sdk-pool-platform
        const poolRes = await packSdkProduct({
            product: 'sdk-pool-platform',
            outPath: outDir,
            repoRoot: REPO_ROOT
        });
        assert.equal(poolRes.ok, true);
        assert.equal(poolRes.product, 'sdk-pool-platform');
        assert.equal(poolRes.npmPackageName, '@camoufox-suite/sdk-pool-platform');
        assert.equal(poolRes.filename, `camoufox-suite-sdk-pool-platform-${poolRes.version}.tgz`);
        assert.ok(fs.existsSync(poolRes.tarballPath));
        assert.match(poolRes.sha256, /^[0-9a-f]{64}$/);
        assert.match(poolRes.sha512, /^[0-9a-f]{128}$/);
        assert.match(poolRes.integrity, /^sha512-/);

        assert.ok(poolRes.files.includes('package/package.json'));
        assert.ok(poolRes.files.includes('package/.sdk-meta.json'));
        assert.ok(poolRes.files.includes('package/index.mjs'));
        assert.ok(poolRes.files.includes('package/ext/index.mjs'));
        assert.ok(poolRes.files.includes('package/sdk-core/index.mjs'));
        assert.ok(poolRes.files.includes('package/sdk-core/client.mjs'));
        assert.ok(poolRes.files.includes('package/sdk-core/embed.mjs'));

        assert.equal(poolRes.gateReport?.passed, true, JSON.stringify(poolRes.gateReport, null, 2));
        const poolG4 = poolRes.gateReport.gates.find((g) => g.gateId === 'g4_cold_start_probe');
        assert.equal(poolG4?.passed, true, JSON.stringify(poolG4, null, 2));
        assert.ok(poolG4.culprit.exportedKeys.includes('SDK_PRODUCT_ID'));
        assert.ok(poolG4.culprit.exportedKeys.includes('createPoolPlatformBrowserSdk'));
        assert.ok(poolG4.culprit.exportedKeys.includes('mountOAuthOnboardingModal'));
        assert.ok(poolG4.culprit.exportedKeys.includes('openOAuthOnboardingTab'));
        assert.ok(
            poolG4.culprit.factorySmoke.some((s) => s.factory === 'createPoolPlatformBrowserSdk' && s.methods.includes('openOAuthOnboarding'))
        );

        // 2. sdk-promo
        const promoRes = await packSdkProduct({
            product: 'sdk-promo',
            outPath: outDir,
            repoRoot: REPO_ROOT
        });
        assert.equal(promoRes.ok, true);
        assert.equal(promoRes.product, 'sdk-promo');
        assert.equal(promoRes.npmPackageName, '@camoufox-suite/sdk-promo');
        assert.equal(promoRes.filename, `camoufox-suite-sdk-promo-${promoRes.version}.tgz`);
        assert.ok(fs.existsSync(promoRes.tarballPath));

        assert.equal(promoRes.gateReport?.passed, true, JSON.stringify(promoRes.gateReport, null, 2));
        const promoG4 = promoRes.gateReport.gates.find((g) => g.gateId === 'g4_cold_start_probe');
        assert.equal(promoG4?.passed, true, JSON.stringify(promoG4, null, 2));
        assert.ok(promoG4.culprit.exportedKeys.includes('SDK_PRODUCT_ID'));
        assert.ok(promoG4.culprit.exportedKeys.includes('createPromoBrowserSdk'));
        assert.ok(promoG4.culprit.exportedKeys.includes('mountPromoBrowserModal'));
        assert.ok(
            promoG4.culprit.factorySmoke.some((s) => s.factory === 'createPromoBrowserSdk' && s.methods.includes('openPromoBrowser'))
        );

        // 3. Non-SDK product is rejected cleanly
        await assert.rejects(
            () => packSdkProduct({ product: 'promo-cloud', outPath: outDir, repoRoot: REPO_ROOT }),
            /does not declare target "npm-sdk"/
        );
    } finally {
        fs.rmSync(outDir, { recursive: true, force: true });
    }
});

// ===========================================================================
// 3. L4 SDK Security Gate negative mutations & cross-project leak prevention
// ===========================================================================

test('product-security-gate blocks SDK cross-project leaks, missing exports, G1 interlock breaches, and passes 5/5 --self-test', async () => {
    const tmp = makeTmpDir('cfx-sdk-gate-neg-');
    try {
        const poolManifest = loadProductManifest('sdk-pool-platform', { repoRoot: REPO_ROOT });
        const promoManifest = loadProductManifest('sdk-promo', { repoRoot: REPO_ROOT });
        assert.equal(isNpmSdkProduct(poolManifest), true);
        assert.equal(isNpmSdkProduct(promoManifest), true);

        // 1. G1 interlock: npm-sdk with non-null cloud or multiple extensions MUST fail
        const badG1Manifest = structuredClone(poolManifest);
        badG1Manifest.cloud = { mode: 'public_baas' };
        badG1Manifest.extensions = ['pool-platform', 'promo-channel'];
        const g1Res = runG1ManifestInterlock({ product: 'sdk-pool-platform', manifest: badG1Manifest, repoRoot: REPO_ROOT });
        assert.equal(g1Res.passed, false);
        assert.ok(g1Res.culprit.violations.some((v) => v.includes('cloud must be null')));
        assert.ok(g1Res.culprit.violations.some((v) => v.includes('exactly 1 project extension')));

        // 2. G3 cross-project leak: sdk-pool-platform tarball containing promo-channel / createPromoBrowserSdk MUST fail
        const leakedPoolTar = path.join(tmp, 'leaked-pool.tgz');
        createTarGz({
            'package/package.json': JSON.stringify({
                name: '@camoufox-suite/sdk-pool-platform',
                version: '1.0.0',
                type: 'module',
                dependencies: {}
            }),
            'package/.sdk-meta.json': JSON.stringify({
                schema: 1,
                product: 'sdk-pool-platform',
                npmPackageName: '@camoufox-suite/sdk-pool-platform',
                version: '1.0.0'
            }),
            'package/index.mjs': 'export const leaked = "promo-channel"; export function createPromoBrowserSdk() {}\n'
        }, leakedPoolTar);

        const g3Leak = runG3ArchiveAudit({ manifest: poolManifest, artifactPath: leakedPoolTar });
        assert.equal(g3Leak.passed, false);
        assert.ok(g3Leak.culprit.violations.some((v) => v.includes('promo-channel')));
        assert.ok(g3Leak.culprit.violations.some((v) => v.includes('createPromoBrowserSdk')));

        // 3. G3 external dependencies check: non-empty dependencies in package.json MUST fail
        const heavyDepsTar = path.join(tmp, 'heavy-deps.tgz');
        createTarGz({
            'package/package.json': JSON.stringify({
                name: '@camoufox-suite/sdk-promo',
                version: '1.0.0',
                type: 'module',
                dependencies: { react: '^19.0.0' }
            }),
            'package/.sdk-meta.json': JSON.stringify({
                schema: 1,
                product: 'sdk-promo',
                npmPackageName: '@camoufox-suite/sdk-promo',
                version: '1.0.0'
            }),
            'package/index.mjs': 'export const SDK_PRODUCT_ID = "sdk-promo";\n'
        }, heavyDepsTar);
        const g3Deps = runG3ArchiveAudit({ manifest: promoManifest, artifactPath: heavyDepsTar });
        assert.equal(g3Deps.passed, false);
        assert.ok(g3Deps.culprit.violations.some((v) => v.includes('0 external dependencies')));

        // 4. G4 isolated import probe: missing expectedExports MUST fail
        const missingExportTar = path.join(tmp, 'missing-exports.tgz');
        createTarGz({
            'package/package.json': JSON.stringify({
                name: '@camoufox-suite/sdk-promo',
                version: '1.0.0',
                type: 'module',
                dependencies: {}
            }),
            'package/.sdk-meta.json': JSON.stringify({
                schema: 1,
                product: 'sdk-promo',
                npmPackageName: '@camoufox-suite/sdk-promo',
                version: '1.0.0'
            }),
            'package/index.mjs': 'export const SDK_PRODUCT_ID = "sdk-promo";\n'
        }, missingExportTar);
        const g4Missing = await runG4SdkImportProbe({ manifest: promoManifest, artifactPath: missingExportTar });
        assert.equal(g4Missing.passed, false);
        assert.ok(g4Missing.culprit.violations.some((v) => v.includes('createPromoBrowserSdk')));

        // 5. packSdkProduct fail-closed: tainted fixture repo deletes tarball on gate block
        const taintedRepo = path.join(tmp, 'tainted-repo');
        writeFile(path.join(taintedRepo, 'VERSION'), '1.0.196\n');
        writeFile(path.join(taintedRepo, 'package.json'), JSON.stringify({ name: 'fixture', version: '1.0.196', type: 'module' }));
        writeFile(path.join(taintedRepo, 'products', 'registry.json'), JSON.stringify({
            schema: 1,
            defaultProduct: 'sdk-promo',
            aliases: {},
            products: {
                'sdk-promo': { id: 'sdk-promo', manifest: 'products/sdk-promo/product.manifest.json' }
            }
        }));
        writeFile(path.join(taintedRepo, 'products', 'sdk-promo', 'product.manifest.json'), JSON.stringify(promoManifest, null, 2));
        writeFile(path.join(taintedRepo, 'fingerprint', 'shared', 'sdk-core', 'index.mjs'), 'export const coreOk = true;\n');
        writeFile(
            path.join(taintedRepo, 'extensions', 'promo-channel', 'sdk', 'index.mjs'),
            `import { coreOk } from '../../../fingerprint/shared/sdk-core/index.mjs';\nexport const SDK_PRODUCT_ID = 'sdk-promo';\nexport function createPromoBrowserSdk() { return { coreOk, bad: 'openOAuthOnboarding' }; }\nexport function mountPromoBrowserModal() {}\n`
        );
        const blockedTgz = path.join(tmp, 'blocked-sdk-promo.tgz');
        await assert.rejects(
            () => packSdkProduct({ product: 'sdk-promo', outPath: blockedTgz, repoRoot: taintedRepo }),
            /Product security gate blocked SDK tarball for "sdk-promo".*g3_archive_audit/
        );
        assert.equal(fs.existsSync(blockedTgz), false, 'blocked SDK tarball must be deleted from disk');

        // 6. Full 5-case negative self-test (4 core + Case 5 SDK cross-project leak)
        const selfTest5 = await runProductSecurityGateSelfTest({ repoRoot: REPO_ROOT, includeSdk: true });
        assert.equal(selfTest5.passed, true, JSON.stringify(selfTest5, null, 2));
        assert.equal(selfTest5.detectedCount, 5);
        assert.equal(selfTest5.totalCount, 5);
        assert.equal(selfTest5.cases[4].name, 'l4_g3_sdk_cross_project_leak');
        assert.equal(selfTest5.cases[4].detected, true);

        // 7. Direct runProductSecurityGate on freshly packed sdk-promo passes all 4 gates
        const cleanOut = path.join(tmp, 'clean-promo.tgz');
        await packSdkProduct({ product: 'sdk-promo', outPath: cleanOut, skipGate: true, repoRoot: REPO_ROOT });
        const gateRes = await runProductSecurityGate({
            product: 'sdk-promo',
            artifactPath: cleanOut,
            probe: true,
            repoRoot: REPO_ROOT
        });
        assert.equal(gateRes.passed, true, JSON.stringify(gateRes, null, 2));
        assert.equal(gateRes.totalCount, 4);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

// ===========================================================================
// 4. product-build.mjs unified orchestrator (all 6 products + rejections)
// ===========================================================================

test('product-build routes all 6 canonical products cleanly under --dry-run and rejects illegal product/platform pairs', () => {
    const parsed = parseProductBuildArgs([
        '--product', 'admin',
        '--target', 'staging',
        '--platform', 'macos',
        '--bump', 'patch',
        '--dry-run',
        '--json'
    ]);
    assert.equal(parsed.product, 'admin');
    assert.equal(parsed.target, 'staging');
    assert.equal(parsed.platform, 'macos');
    assert.equal(parsed.bump, 'patch');
    assert.equal(parsed.dryRun, true);
    assert.equal(parsed.json, true);

    // 1. sdk-pool-platform (default -> sdk)
    const poolPlan = planProductBuild({ product: 'sdk-pool-platform', repoRoot: REPO_ROOT });
    assert.equal(poolPlan.platform, 'sdk');
    assert.deepEqual(poolPlan.supportedPlatforms, ['sdk']);
    assert.deepEqual(poolPlan.steps.map((s) => s.id), ['pack-sdk', 'security-gate']);
    assert.ok(poolPlan.steps.every((s) => s.host === 'tp5'));
    assert.match(poolPlan.steps[0].commandLine, /remote-ops\.mjs exec -- node ops\/scripts\/pack-sdk\.mjs --product sdk-pool-platform/);
    assert.match(poolPlan.steps[1].commandLine, /product-security-gate\.mjs --product sdk-pool-platform .* --probe/);

    // 2. sdk-promo with --bump & --out (P1-6: Step 1 --out and Step 2 --artifact MUST match bumped nextVersion!)
    const promoSdkPlan = planProductBuild({
        product: 'sdk-promo',
        bump: 'patch',
        out: '/tmp/sdk-out',
        repoRoot: REPO_ROOT
    });
    assert.equal(promoSdkPlan.platform, 'sdk');
    assert.equal(promoSdkPlan.nextVersion, '1.0.1');
    assert.equal(promoSdkPlan.effectiveVersion, '1.0.1');
    assert.deepEqual(promoSdkPlan.steps.map((s) => s.id), ['bump-version', 'pack-sdk', 'security-gate']);
    assert.match(promoSdkPlan.steps[0].commandLine, /bump-version\.mjs patch --product sdk-promo/);
    assert.equal(promoSdkPlan.outputPath, '/tmp/sdk-out/camoufox-suite-sdk-promo-1.0.1.tgz');
    assert.ok(
        promoSdkPlan.steps[1].args.includes(promoSdkPlan.outputPath),
        `pack-sdk step must receive exact bumped outputPath: ${promoSdkPlan.steps[1].commandLine}`
    );
    assert.ok(
        promoSdkPlan.steps[2].args.includes(promoSdkPlan.outputPath),
        `security-gate step must receive exact bumped outputPath: ${promoSdkPlan.steps[2].commandLine}`
    );

    // 2b. promo-cloud with --bump minor also aligns publish-cloud-release and security-gate output paths
    const promoCloudBump = planProductBuild({
        product: 'promo-cloud',
        bump: 'minor',
        repoRoot: REPO_ROOT
    });
    assert.equal(promoCloudBump.nextVersion, '1.1.0');
    assert.equal(promoCloudBump.outputPath, 'dist/cloud/promo-cloud-1.1.0.tar.gz');
    assert.ok(promoCloudBump.steps.find((s) => s.id === 'publish-cloud-release').args.includes('dist/cloud/promo-cloud-1.1.0.tar.gz'));
    assert.ok(promoCloudBump.steps.find((s) => s.id === 'security-gate').args.includes('dist/cloud/promo-cloud-1.1.0.tar.gz'));

    // 3. promo-cloud (default -> cloud, all steps on tp5)
    const promoCloudPlan = planProductBuild({ product: 'promo-cloud', repoRoot: REPO_ROOT });
    assert.equal(promoCloudPlan.platform, 'cloud');
    assert.deepEqual(promoCloudPlan.steps.map((s) => s.id), ['build-ui', 'publish-cloud-release', 'security-gate']);
    assert.ok(promoCloudPlan.steps.every((s) => s.host === 'tp5'));
    assert.match(promoCloudPlan.steps[0].commandLine, /remote-ops\.mjs build:ui --product promo-cloud --use-product-outdir --no-pull-dist/);
    assert.match(promoCloudPlan.steps[1].commandLine, /publish-cloud-release\.mjs --product promo-cloud/);
    assert.match(promoCloudPlan.steps[2].commandLine, /product-security-gate\.mjs --product promo-cloud .* --probe/);

    // 4. cloud-baas (default -> cloud)
    const baasPlan = planProductBuild({ product: 'cloud-baas', repoRoot: REPO_ROOT });
    assert.equal(baasPlan.platform, 'cloud');
    assert.deepEqual(baasPlan.steps.map((s) => s.id), ['build-ui', 'publish-cloud-release', 'security-gate']);

    // 5. platform-studio (via alias 'admin') across macos, cloud, windows
    const studioMac = planProductBuild({ product: 'admin', target: 'tp5', repoRoot: REPO_ROOT });
    assert.equal(studioMac.product, 'platform-studio');
    assert.equal(studioMac.platform, 'macos');
    assert.deepEqual(studioMac.steps.map((s) => s.id), ['build-ui', 'stage-resources', 'tauri-build', 'security-gate']);
    assert.equal(studioMac.steps[0].host, 'tp5');
    assert.equal(studioMac.steps[1].host, 'local-macos');
    assert.equal(studioMac.steps[2].host, 'local-macos');
    assert.equal(studioMac.steps[2].env.CAMOUFOX_SKIP_UI_BUILD, '1');
    assert.equal(studioMac.steps[3].host, 'tp5');

    const studioCloud = planProductBuild({ product: 'platform-studio', platform: 'cloud', repoRoot: REPO_ROOT });
    assert.equal(studioCloud.platform, 'cloud');
    assert.deepEqual(studioCloud.steps.map((s) => s.id), ['build-ui', 'publish-cloud-release', 'security-gate']);

    assert.throws(() => planProductBuild({ product: 'platform-studio', platform: 'windows',
        target: 'vpn1', repoRoot: REPO_ROOT }), /Invalid --target/);
    const studioWin = planProductBuild({ product: 'platform-studio', platform: 'windows', target: 'tp5', repoRoot: REPO_ROOT });
    assert.equal(studioWin.platform, 'windows');
    assert.deepEqual(studioWin.steps.map((s) => s.id), ['build-ui', 'windows-build', 'security-gate']);
    assert.ok(studioWin.steps.every((s) => s.host === 'tp5'));
    assert.match(studioWin.steps[1].commandLine, /build-windows\.mjs --product platform-studio --tag tp5/);

    // 6. operator-client (via alias 'client') across macos & windows (P0-5: explicit cwd + absolute --config + TAURI_CONFIG + --product)
    const opMac = planProductBuild({ product: 'client', target: 'tp5', repoRoot: REPO_ROOT });
    assert.equal(opMac.product, 'operator-client');
    assert.equal(opMac.platform, 'macos');
    assert.deepEqual(opMac.steps.map((s) => s.id), ['build-ui', 'stage-resources', 'tauri-build', 'security-gate']);
    assert.match(opMac.steps[0].commandLine, /build:ui --product operator-client --use-product-outdir/);
    assert.match(opMac.steps[1].commandLine, /stage-resources\.mjs --product operator-client --use-product-dir/);
    const expectedOverlayAbs = path.resolve(REPO_ROOT, 'products/operator-client/tauri.overlay.json');
    assert.equal(opMac.steps[2].cwd, path.join(REPO_ROOT, 'fingerprint', 'desktop'));
    assert.equal(opMac.steps[2].cmd, 'npx');
    assert.equal(opMac.steps[2].args[0], 'tauri');
    assert.equal(opMac.steps[2].args[1], 'build');
    assert.ok(opMac.steps[2].args.includes(expectedOverlayAbs));
    assert.match(opMac.steps[2].commandLine, /--no-default-features --features core-shell,product-operator-client/);
    assert.equal(opMac.steps[2].env.CAMOUFOX_SKIP_UI_BUILD, '1');
    assert.equal(JSON.parse(opMac.steps[2].env.TAURI_CONFIG).identifier, 'dev.camoufox.operator');

    const opWin = planProductBuild({ product: 'operator-client', platform: 'windows', repoRoot: REPO_ROOT });
    assert.equal(opWin.platform, 'windows');
    assert.match(opWin.steps[1].commandLine, /build-windows\.mjs --product operator-client --tag tp5/);
    assert.doesNotMatch(opWin.steps[1].commandLine, /--edition client/);

    // Verify helper exports directly
    const promoManifest = loadProductManifest('promo-cloud', { repoRoot: REPO_ROOT });
    assert.deepEqual(getSupportedPlatformsForManifest(promoManifest), ['cloud']);
    assert.equal(deriveDefaultPlatform(promoManifest), 'cloud');

    // Formatted text preview includes steps & commands
    const preview = formatProductBuildPlan(opMac, { dryRun: true });
    assert.match(preview, /DRY-RUN/);
    assert.match(preview, /operator-client/);

    // Illegal (product, platform) combinations MUST throw
    assert.throws(() => planProductBuild({ product: 'promo-cloud', platform: 'macos', repoRoot: REPO_ROOT }), /does not support platform "macos"/);
    assert.throws(() => planProductBuild({ product: 'promo-cloud', platform: 'sdk', repoRoot: REPO_ROOT }), /does not support platform "sdk"/);
    assert.throws(() => planProductBuild({ product: 'cloud-baas', platform: 'windows', repoRoot: REPO_ROOT }), /does not support platform "windows"/);
    assert.throws(() => planProductBuild({ product: 'sdk-pool-platform', platform: 'cloud', repoRoot: REPO_ROOT }), /does not support platform "cloud"/);
    assert.throws(() => planProductBuild({ product: 'sdk-promo', platform: 'macos', repoRoot: REPO_ROOT }), /does not support platform "macos"/);
    assert.throws(() => planProductBuild({ product: 'operator-client', platform: 'cloud', repoRoot: REPO_ROOT }), /does not support platform "cloud"/);
    assert.throws(() => planProductBuild({ product: 'platform-studio', platform: 'sdk', repoRoot: REPO_ROOT }), /does not support platform "sdk"/);
    assert.throws(() => planProductBuild({ product: 'promo-cloud', platform: 'ios', repoRoot: REPO_ROOT }), /Invalid --platform/);
    assert.throws(() => planProductBuild({ product: 'promo-cloud', bump: 'invalid', repoRoot: REPO_ROOT }), /Invalid --bump/);

    // executeProductBuild invokes steps sequentially via mock spawnFn (forwarding step.cwd) and aborts on failure
    const executed = [];
    const execOk = executeProductBuild(promoCloudPlan, {
        repoRoot: REPO_ROOT,
        spawnFn: (cmd, args, opts) => {
            executed.push({ line: [cmd, ...args].join(' '), cwd: opts.cwd });
            return { status: 0 };
        }
    });
    assert.equal(execOk.ok, true);
    assert.equal(executed.length, 3);
    assert.equal(executed[0].cwd, REPO_ROOT);

    // Step-level custom cwd (used for non-default macOS tauri build) is forwarded to spawnFn
    const customCwdSeen = [];
    executeProductBuild({
        product: 'operator-client',
        platform: 'macos',
        outputPath: '/tmp/out',
        steps: [{ ...opMac.steps[2], host: 'local' }]
    }, {
        repoRoot: REPO_ROOT,
        spawnFn: (_cmd, _args, opts) => {
            customCwdSeen.push(opts.cwd);
            return { status: 0 };
        }
    });
    assert.deepEqual(customCwdSeen, [path.join(REPO_ROOT, 'fingerprint', 'desktop')]);

    assert.throws(() => executeProductBuild(promoCloudPlan, {
        repoRoot: REPO_ROOT,
        spawnFn: (_cmd, args) => ({ status: args.some((a) => String(a).includes('publish-cloud-release.mjs')) ? 2 : 0 })
    }), /Build step "publish-cloud-release" failed/);

    // CLI subprocess check (--dry-run --json)
    const cliOk = spawnSync(
        process.execPath,
        [path.join(REPO_ROOT, 'ops', 'scripts', 'product-build.mjs'), '--product', 'promo-cloud', '--dry-run', '--json'],
        { encoding: 'utf8' }
    );
    assert.equal(cliOk.status, 0, cliOk.stderr);
    const parsedOut = JSON.parse(cliOk.stdout);
    assert.equal(parsedOut.dryRun, true);
    assert.equal(parsedOut.product, 'promo-cloud');
    assert.equal(parsedOut.platform, 'cloud');

    const cliReject = spawnSync(
        process.execPath,
        [path.join(REPO_ROOT, 'ops', 'scripts', 'product-build.mjs'), '--product', 'promo-cloud', '--platform', 'macos', '--dry-run'],
        { encoding: 'utf8' }
    );
    assert.equal(cliReject.status, 1);
    assert.match(cliReject.stderr, /does not support platform "macos"/);
});

// ===========================================================================
// 5. build-windows.mjs P0-5 staging completeness & --product support
// ===========================================================================

test('build-windows stages Phase 1 desktop/core, src/transport, shared/contracts, extensions/* and supports --product overlays', () => {
    const parsed = parseBuildWindowsArgs(['--product', 'operator-client', '--tag', 'tp5', '--dry-run']);
    assert.equal(parsed.product, 'operator-client');
    assert.equal(parsed.profileTag, 'tp5');
    assert.equal(parsed.dryRun, true);

    assert.deepEqual(
        deepMergeJson({ a: 1, nested: { x: 1, y: 2 } }, { nested: { y: 3, z: 4 }, b: 2 }),
        { a: 1, nested: { x: 1, y: 3, z: 4 }, b: 2 }
    );

    // 1. Default platform-studio Windows suite copy plan covers all Phase 1 L0/plugin modules
    const studioPlan = collectWindowsSuiteCopyPlan({ repoRoot: REPO_ROOT });
    assert.equal(studioPlan.mode, 'studio-full');
    const dirMap = new Map(studioPlan.directories.map((d) => [d.dstRel, d]));
    for (const requiredRel of [
        'desktop/core',
        'src/transport',
        'src/camoufox',
        'src/utils',
        'shared',
        'shared/contracts',
        'extensions/google-antigravity',
        'extensions/account-vault'
    ]) {
        assert.ok(dirMap.has(requiredRel), `missing Windows staged directory: ${requiredRel}`);
        assert.equal(dirMap.get(requiredRel).exists, true, `source missing on disk for ${requiredRel}`);
    }

    // 2. --product operator-client resolves manifest, allowlist staging plan, cargo features, and merged overlays
    const opResolved = resolveWindowsProductManifest('client', { repoRoot: REPO_ROOT });
    assert.equal(opResolved.productId, 'operator-client');
    const opPlan = collectWindowsSuiteCopyPlan({
        repoRoot: REPO_ROOT,
        productId: opResolved.productId,
        manifest: opResolved.manifest
    });
    assert.equal(opPlan.mode, 'product-allowlist');
    assert.ok(opPlan.targetStageRoot.endsWith(path.join('resources', 'suites', 'operator-client')));
    assert.ok(opPlan.frontendIndexAbs.endsWith(path.join('dist-profiles', 'operator-client', 'index.html')));
    const stagedDsts = opPlan.files.map((f) => f.dstRel);
    assert.ok(stagedDsts.includes('desktop/client-entry.mjs'));
    assert.ok(stagedDsts.includes('desktop/cloud-client-server.mjs'));
    assert.ok(stagedDsts.some((f) => f.startsWith('desktop/core/')));
    assert.ok(stagedDsts.some((f) => f.startsWith('src/transport/')));
    assert.ok(!stagedDsts.includes('desktop/server.mjs'));
    assert.ok(!stagedDsts.includes('desktop/account-manager-store.mjs'));
    assert.ok(!stagedDsts.some((f) => f.startsWith('farm/') || f.startsWith('biz/')));

    const opSpec = buildWindowsProductBuildSpec({
        productId: opResolved.productId,
        manifest: opResolved.manifest,
        repoRoot: REPO_ROOT
    });
    assert.equal(opSpec.productId, 'operator-client');
    assert.equal(opSpec.productName, 'Camoufox Operator');
    assert.equal(opSpec.mainBinaryName, 'camoufox-operator');
    assert.ok(opSpec.cargoFeatures.includes('core-shell'));
    assert.ok(opSpec.cargoFeatures.includes('product-operator-client'));
    assert.ok(!opSpec.cargoFeatures.includes('product-platform-studio'));
    assert.equal(opSpec.mergedOverlay.identifier, 'dev.camoufox.operator');

    // 2b. --product platform-studio mergedOverlay aligns with studio-full staging layout (../dist & resources/suite/***)
    const studioResolved = resolveWindowsProductManifest('platform-studio', { repoRoot: REPO_ROOT });
    const studioSpec = buildWindowsProductBuildSpec({
        productId: studioResolved.productId,
        manifest: studioResolved.manifest,
        repoRoot: REPO_ROOT
    });
    assert.equal(studioSpec.productId, 'platform-studio');
    assert.equal(studioSpec.mergedOverlay.build.frontendDist, '../dist');
    assert.ok(
        Array.isArray(studioSpec.mergedOverlay.bundle.resources)
        && studioSpec.mergedOverlay.bundle.resources.includes('resources/suite/**/*')
    );
    assert.ok(studioSpec.frontendIndexAbs.endsWith(path.join('desktop', 'dist', 'index.html')));

    // 3. Cloud-only product is rejected for Windows builds
    assert.throws(
        () => resolveWindowsProductManifest('promo-cloud', { repoRoot: REPO_ROOT }),
        /does not support Windows NSIS target/
    );
});
