// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 0 P0.2 + P0.3 unit tests:
//   1. Single-source account-vault-contract.mjs & thin shims (repo, desktop staging, flat cloud layout)
//   2. Product registry, 5 product manifests, alias resolution & schema/security validation
//   3. Source-level dependency boundary guard (baseline mode, strict mode, negative injection tests)

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import * as canonicalContract from '../fingerprint/shared/contracts/account-vault-contract.mjs';
import * as desktopContract from '../fingerprint/desktop/account-vault-contract.mjs';
import * as cloudContract from '../ops/cloud-server/account-vault-contract.mjs';
import {
    loadProductManifest,
    loadProductRegistry,
    resolveProductId,
    validateAllProducts,
    validateProductManifest
} from '../ops/scripts/product-manifest.mjs';
import {
    DEFAULT_BASELINE_REL_PATH,
    RULES,
    evaluateDepBoundaries,
    scanDepBoundaries,
    writeBaselineFile
} from '../ops/scripts/dep-boundary-guard.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');

function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFileEnsureDir(filePath, content) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, content, 'utf8');
}

function assertDeepFrozen(value, label = 'root', visited = new WeakSet()) {
    if (!value || typeof value !== 'object') return;
    if (visited.has(value)) return;
    visited.add(value);
    assert.equal(Object.isFrozen(value), true, `Expected ${label} to be frozen`);
    for (const [k, v] of Object.entries(value)) {
        assertDeepFrozen(v, `${label}.${k}`, visited);
    }
}

// ============================================================================
// 1. P0.2: Single-Source account-vault-contract.mjs & Thin Shims
// ============================================================================

test('P0.2: canonical, desktop shim, and cloud-server shim export 100% identical keys and equivalent values/functions', () => {
    const canonicalKeys = Object.keys(canonicalContract).sort();
    const desktopKeys = Object.keys(desktopContract).sort();
    const cloudKeys = Object.keys(cloudContract).sort();

    assert.ok(canonicalKeys.length >= 34, `expected at least 34 exports, got ${canonicalKeys.length}`);
    assert.deepEqual(desktopKeys, canonicalKeys, 'desktop shim export keys drifted from canonical contract');
    assert.deepEqual(cloudKeys, canonicalKeys, 'cloud-server shim export keys drifted from canonical contract');

    for (const key of canonicalKeys) {
        const cVal = canonicalContract[key];
        const dVal = desktopContract[key];
        const sVal = cloudContract[key];

        assert.equal(typeof dVal, typeof cVal, `desktop shim type mismatch on ${key}`);
        assert.equal(typeof sVal, typeof cVal, `cloud-server shim type mismatch on ${key}`);

        // Single-source resolution via realpath ensures exact reference equality across all 3 entry points
        assert.equal(dVal, cVal, `desktop shim export ${key} should reference canonical contract symbol`);
        assert.equal(sVal, cVal, `cloud-server shim export ${key} should reference canonical contract symbol`);

        if (typeof cVal !== 'function') {
            assert.deepEqual(dVal, cVal);
            assert.deepEqual(sVal, cVal);
            assertDeepFrozen(cVal, `canonicalContract.${key}`);
        }
    }

    // Functional equivalence checks
    const aadVec = { table: 'accounts', entityId: 'acc-1', recordId: 'rec-2', kekVersion: 3 };
    assert.equal(
        Buffer.compare(canonicalContract.buildVaultAad(aadVec), desktopContract.buildVaultAad(aadVec)),
        0
    );
    assert.equal(
        Buffer.compare(canonicalContract.buildVaultAad(aadVec), cloudContract.buildVaultAad(aadVec)),
        0
    );

    const sampleSpec = {
        schemaVersion: 2,
        immutable: {
            targetOs: 'macos',
            presetId: 'macbook-pro-14-m3',
            screen: { width: 1512, height: 982 },
            window: [1440, 900]
        }
    };
    const shaCanonical = canonicalContract.computeProfileIdentitySha256(sampleSpec);
    assert.match(shaCanonical, /^[0-9a-f]{64}$/);
    assert.equal(desktopContract.computeProfileIdentitySha256(sampleSpec), shaCanonical);
    assert.equal(cloudContract.computeProfileIdentitySha256(sampleSpec), shaCanonical);

    const proxyOut = canonicalContract.normalizeAndValidateProxyOverride({
        type: 'socks5',
        host: '203.0.113.42',
        port: 1080
    });
    assert.deepEqual(
        desktopContract.normalizeAndValidateProxyOverride({ type: 'socks5', host: '203.0.113.42', port: 1080 }),
        proxyOut
    );
    assert.deepEqual(
        cloudContract.normalizeAndValidateProxyOverride({ type: 'socks5', host: '203.0.113.42', port: 1080 }),
        proxyOut
    );
});

test('P0.2: thin shims resolve in flat /opt/camoufox-cloud layout and desktop staging layout without static parent imports', async (t) => {
    // Static import hygiene: neither shim may use static relative imports that fail flat preflight or Chaos 1.2
    const desktopShimSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'account-vault-contract.mjs'), 'utf8');
    const cloudShimSrc = fs.readFileSync(path.join(REPO_ROOT, 'ops', 'cloud-server', 'account-vault-contract.mjs'), 'utf8');

    assert.doesNotMatch(desktopShimSrc, /from\s+['"]\.\.\/\.\.\//, 'desktop shim must never have static ../../ imports');
    assert.doesNotMatch(desktopShimSrc, /(?:^|\n)\s*(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]\.[^'"]+['"]/, 'desktop shim must avoid static relative imports');
    assert.doesNotMatch(cloudShimSrc, /(?:^|\n)\s*(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]\.[^'"]+['"]/, 'cloud shim must avoid static relative imports');

    // Simulate flat cloud deployment (/opt/camoufox-cloud/{cloud-server,desktop,shared/contracts})
    const tmpRoot = makeTempDir('cfx-contract-flat-');
    t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

    const flatShared = path.join(tmpRoot, 'shared', 'contracts', 'account-vault-contract.mjs');
    const flatCloud = path.join(tmpRoot, 'cloud-server', 'account-vault-contract.mjs');
    const flatDesktop = path.join(tmpRoot, 'desktop', 'account-vault-contract.mjs');
    fs.mkdirSync(path.dirname(flatShared), { recursive: true });
    fs.mkdirSync(path.dirname(flatCloud), { recursive: true });
    fs.mkdirSync(path.dirname(flatDesktop), { recursive: true });

    fs.copyFileSync(path.join(REPO_ROOT, 'fingerprint', 'shared', 'contracts', 'account-vault-contract.mjs'), flatShared);
    fs.copyFileSync(path.join(REPO_ROOT, 'ops', 'cloud-server', 'account-vault-contract.mjs'), flatCloud);
    fs.copyFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'account-vault-contract.mjs'), flatDesktop);

    const bust = `?flat=${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    const [modCloud, modDesktop] = await Promise.all([
        import(pathToFileURL(flatCloud).href + bust),
        import(pathToFileURL(flatDesktop).href + bust)
    ]);

    const expectedKeys = Object.keys(canonicalContract).sort();
    assert.deepEqual(Object.keys(modCloud).sort(), expectedKeys);
    assert.deepEqual(Object.keys(modDesktop).sort(), expectedKeys);
    assert.equal(modCloud.VAULT_API_PREFIX, '/api/v1');
    assert.equal(modDesktop.PROFILE_SPEC_SCHEMA_VERSION, 2);
    // Both flat shims must resolve to the SAME local flat shared/contracts module (not repo copy)
    assert.equal(modCloud.VAULT_SCOPES, modDesktop.VAULT_SCOPES);
    assert.notEqual(modCloud.VAULT_SCOPES, canonicalContract.VAULT_SCOPES, 'flat deployment should resolve its own sibling ../shared/contracts module first');
});

// ============================================================================
// 2. P0.3a: Product Registry, Manifests & Schema Validation
// ============================================================================

test('P0.3a: validateAllProducts passes for repository and alias resolution works accurately', () => {
    const registry = loadProductRegistry({ repoRoot: REPO_ROOT });
    assert.equal(registry.schema, 1);
    assert.equal(registry.defaultProduct, 'platform-studio');
    assert.deepEqual(
        Object.keys(registry.products).sort(),
        ['cloud-baas', 'operator-client', 'platform-studio', 'promo-cloud', 'sdk-pool-platform', 'sdk-promo']
    );
    assert.equal(registry.aliases.admin, 'platform-studio');
    assert.equal(registry.aliases.client, 'operator-client');

    // Alias & default resolution
    assert.equal(resolveProductId(undefined, { repoRoot: REPO_ROOT }), 'platform-studio');
    assert.equal(resolveProductId('', { repoRoot: REPO_ROOT }), 'platform-studio');
    assert.equal(resolveProductId('admin', { repoRoot: REPO_ROOT }), 'platform-studio');
    assert.equal(resolveProductId('ADMIN', { repoRoot: REPO_ROOT }), 'platform-studio');
    assert.equal(resolveProductId('client', { repoRoot: REPO_ROOT }), 'operator-client');
    assert.equal(resolveProductId('promo-cloud', { repoRoot: REPO_ROOT }), 'promo-cloud');
    assert.throws(
        () => resolveProductId('does-not-exist', { repoRoot: REPO_ROOT }),
        (err) => err?.code === 'UNKNOWN_PRODUCT_ID'
    );

    // Full validation across all 5 products
    const all = validateAllProducts({ repoRoot: REPO_ROOT });
    assert.equal(all.ok, true, `validateAllProducts failed: ${all.errors.join('; ')}`);
    assert.deepEqual(all.errors, []);

    // Verify expected versions and minCoreVersion (platform-studio matches fingerprint/desktop/package.json)
    const desktopPkgVersion = JSON.parse(
        fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'package.json'), 'utf8')
    ).version;
    assert.equal(all.products['platform-studio'].version, desktopPkgVersion);
    for (const id of ['cloud-baas', 'promo-cloud', 'operator-client', 'sdk-pool-platform', 'sdk-promo']) {
        assert.equal(all.products[id].version, '1.0.0', `${id} must start at 1.0.0`);
    }
    for (const [id, manifest] of Object.entries(all.products)) {
        assert.equal(manifest.minCoreVersion, '1.0.192', `${id} minCoreVersion must be 1.0.192`);
    }

    // Verify retired pool-worker is removed and dedicated project SDKs carry npmPackageName & sdkEntry
    assert.equal(fs.existsSync(path.join(REPO_ROOT, 'products', 'pool-worker', 'product.manifest.json')), false);
    assert.equal(all.products['sdk-pool-platform'].npmPackageName, '@camoufox-suite/sdk-pool-platform');
    assert.equal(all.products['sdk-pool-platform'].packaging.sdkEntry, 'extensions/pool-platform/sdk/index.mjs');
    assert.equal(all.products['sdk-pool-platform'].securityGate.forbiddenSdkMarkers.includes('fetchPromoPolicy'), false);
    assert.equal(all.products['sdk-promo'].npmPackageName, '@camoufox-suite/sdk-promo');
    assert.equal(all.products['sdk-promo'].packaging.sdkEntry, 'extensions/promo-channel/sdk/index.mjs');

    // Verify public cloud manifests keep clean base schema without unrequested watermark/clipboard policy fields
    for (const id of ['promo-cloud', 'cloud-baas']) {
        assert.equal('forceWatermark' in all.products[id].cloud, false, `${id} cloud manifest must not contain forceWatermark`);
        assert.equal('defaultClipboardMode' in all.products[id].cloud, false, `${id} cloud manifest must not contain defaultClipboardMode`);
    }

    // Verify P0-5 operator-client desktop packaging completeness & strict admin/farm exclusion
    const opClient = all.products['operator-client'];
    assert.equal(opClient.desktop.tauriWindowsOverlay, 'products/operator-client/tauri.windows.overlay.json');
    for (const reqInc of [
        'fingerprint/desktop/client-entry.mjs',
        'fingerprint/desktop/cloud-client-server.mjs',
        'fingerprint/desktop/core/**',
        'fingerprint/src/transport/**',
        'fingerprint/src/camoufox/**',
        'fingerprint/src/utils/**',
        'fingerprint/shared/**',
        'fingerprint/desktop/dist-profiles/operator-client/**'
    ]) {
        assert.ok(opClient.packaging.include.includes(reqInc), `operator-client packaging.include missing ${reqInc}`);
    }
    for (const reqExc of [
        'fingerprint/desktop/server.mjs',
        'fingerprint/desktop/account-manager-store.mjs',
        'fingerprint/desktop/account-ops-runner.mjs',
        'ops/cloud-server/**',
        'farm/**',
        'biz/**'
    ]) {
        assert.ok(opClient.packaging.exclude.includes(reqExc), `operator-client packaging.exclude missing ${reqExc}`);
    }

    // Loading by alias returns the canonical manifest
    const adminManifest = loadProductManifest('admin', { repoRoot: REPO_ROOT });
    assert.equal(adminManifest.id, 'platform-studio');
    const clientManifest = loadProductManifest('client', { repoRoot: REPO_ROOT });
    assert.equal(clientManifest.id, 'operator-client');
});

test('P0.3a: validateProductManifest & validateAllProducts reject malformed or policy-violating manifests', (t) => {
    const promo = structuredClone(loadProductManifest('promo-cloud', { repoRoot: REPO_ROOT }));
    assert.equal(validateProductManifest(promo, { expectedId: 'promo-cloud', coreVersion: '1.0.192' }).ok, true);

    // 1. Incompatible minCoreVersion
    const futureCore = structuredClone(promo);
    futureCore.minCoreVersion = '9.9.99';
    const resFuture = validateProductManifest(futureCore, { coreVersion: '1.0.192' });
    assert.equal(resFuture.ok, false);
    assert.ok(resFuture.errors.some((e) => e.includes('minCoreVersion')));

    // 2. cloud_only product attempting to enable adminConsole / desktop / mountAdminRoutes / rawSecretReveal
    const badCloudOnly = structuredClone(promo);
    badCloudOnly.features.adminConsole = true;
    badCloudOnly.cloud.mountAdminRoutes = true;
    badCloudOnly.cloud.allowRawSecretReveal = true;
    badCloudOnly.desktop = { productName: 'Evil', identifier: 'dev.evil.app', tauriOverlay: 'x', cargoFeatures: ['a'] };
    const resBadCloud = validateProductManifest(badCloudOnly);
    assert.equal(resBadCloud.ok, false);
    assert.ok(resBadCloud.errors.some((e) => e.includes('desktop = null')));
    assert.ok(resBadCloud.errors.some((e) => e.includes('features.adminConsole')));
    assert.ok(resBadCloud.errors.some((e) => e.includes('mountAdminRoutes')));
    assert.ok(resBadCloud.errors.some((e) => e.includes('allowRawSecretReveal')));

    // 3. operator-client enabling adminConsole
    const badClient = structuredClone(loadProductManifest('operator-client', { repoRoot: REPO_ROOT }));
    badClient.features.adminConsole = true;
    const resBadClient = validateProductManifest(badClient);
    assert.equal(resBadClient.ok, false);
    assert.ok(resBadClient.errors.some((e) => e.includes('features.adminConsole')));

    // 4. Bad schema, bad SemVer & invalid npm-sdk fields
    const badSchema = structuredClone(promo);
    badSchema.schema = 99;
    badSchema.version = 'not-semver';
    const resBadSchema = validateProductManifest(badSchema);
    assert.equal(resBadSchema.ok, false);
    assert.ok(resBadSchema.errors.some((e) => e.includes('schema')));
    assert.ok(resBadSchema.errors.some((e) => e.includes('version')));

    const badSdk = structuredClone(loadProductManifest('sdk-pool-platform', { repoRoot: REPO_ROOT }));
    badSdk.npmPackageName = 'INVALID PACKAGE NAME';
    badSdk.packaging.sdkEntry = '';
    badSdk.cloud = { productEnvId: 'sdk-pool-platform' };
    const resBadSdk = validateProductManifest(badSdk);
    assert.equal(resBadSdk.ok, false);
    assert.ok(resBadSdk.errors.some((e) => e.includes('npmPackageName')));
    assert.ok(resBadSdk.errors.some((e) => e.includes('sdkEntry')));
    assert.ok(resBadSdk.errors.some((e) => e.includes('cloud = null')));

    // 5. Orphan unregistered manifest & duplicate desktop identifier caught by validateAllProducts
    const tmpRepo = makeTempDir('cfx-products-bad-');
    t.after(() => fs.rmSync(tmpRepo, { recursive: true, force: true }));

    writeFileEnsureDir(path.join(tmpRepo, 'VERSION'), '1.0.192\n');
    const studioManifest = structuredClone(loadProductManifest('platform-studio', { repoRoot: REPO_ROOT }));
    const dupClientManifest = structuredClone(loadProductManifest('operator-client', { repoRoot: REPO_ROOT }));
    dupClientManifest.desktop.identifier = studioManifest.desktop.identifier; // collision!

    writeFileEnsureDir(
        path.join(tmpRepo, 'products', 'registry.json'),
        JSON.stringify({
            schema: 1,
            defaultProduct: 'platform-studio',
            aliases: { admin: 'platform-studio' },
            products: {
                'platform-studio': { id: 'platform-studio', manifest: 'products/platform-studio/product.manifest.json' },
                'operator-client': { id: 'operator-client', manifest: 'products/operator-client/product.manifest.json' }
            }
        }, null, 2)
    );
    writeFileEnsureDir(
        path.join(tmpRepo, 'products', 'platform-studio', 'product.manifest.json'),
        JSON.stringify(studioManifest, null, 2)
    );
    writeFileEnsureDir(
        path.join(tmpRepo, 'products', 'operator-client', 'product.manifest.json'),
        JSON.stringify(dupClientManifest, null, 2)
    );
    writeFileEnsureDir(
        path.join(tmpRepo, 'products', 'orphan-biz', 'product.manifest.json'),
        JSON.stringify(promo, null, 2)
    );

    const resTmp = validateAllProducts({ repoRoot: tmpRepo });
    assert.equal(resTmp.ok, false);
    assert.ok(resTmp.errors.some((e) => e.includes('duplicate desktop.identifier')));
    assert.ok(resTmp.errors.some((e) => e.includes('orphan-biz')));
});

// ============================================================================
// 3. P0.3b: Dependency Boundary Guard & Baseline
// ============================================================================

test('P0.3b: dep-boundary-guard passes on real repository with zero baseline debt and clean --strict mode', () => {
    const baselineReport = evaluateDepBoundaries({
        repoRoot: REPO_ROOT,
        baselinePath: path.join(REPO_ROOT, DEFAULT_BASELINE_REL_PATH),
        strict: false
    });
    assert.equal(
        baselineReport.ok,
        true,
        `Unexpected new dependency boundary violations: ${JSON.stringify(baselineReport.newViolations, null, 2)}`
    );
    assert.equal(baselineReport.newViolations.length, 0);
    assert.equal(baselineReport.baselineLoaded, true);
    assert.ok(baselineReport.scannedFiles > 20, 'should scan core, shared, and cloud-server files');
    assert.equal(
        baselineReport.baselinedViolations.length,
        0,
        `Phase 1 cleared all legacy debt; unexpected baselined entries: ${JSON.stringify(baselineReport.baselinedViolations)}`
    );
    assert.equal(
        baselineReport.staleBaselineKeys.length,
        0,
        `Baseline has stale entries: ${baselineReport.staleBaselineKeys.join(', ')}`
    );

    // Strict mode must also pass cleanly with 0 architectural boundary violations
    const strictReport = evaluateDepBoundaries({ repoRoot: REPO_ROOT, strict: true });
    assert.equal(
        strictReport.ok,
        true,
        `Expected --strict mode to pass with 0 violations, got: ${JSON.stringify(strictReport.violations, null, 2)}`
    );
    assert.equal(strictReport.totalViolations, 0);

    // CLI invocation with --json and --strict exits 0
    const cliOut = execFileSync(
        process.execPath,
        [path.join(REPO_ROOT, 'ops', 'scripts', 'dep-boundary-guard.mjs'), '--strict', '--json'],
        { cwd: REPO_ROOT, encoding: 'utf8' }
    );
    const parsed = JSON.parse(cliOut);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.newViolations.length, 0);
    assert.equal(parsed.totalViolations, 0);
});

test('P0.3b: dep-boundary-guard blocks injected violations in isolated temp repo (shared->extensions, cloud->farm, extA->extB, shared biz file)', (t) => {
    const tmpRepo = makeTempDir('cfx-dep-guard-');
    t.after(() => fs.rmSync(tmpRepo, { recursive: true, force: true }));

    // Seed a clean repository layout (including comments that mention forbidden paths - must NOT false-positive!)
    writeFileEnsureDir(
        path.join(tmpRepo, 'fingerprint', 'src', 'camoufox', 'clean.mjs'),
        `// Do not import '../../farm/core/nope.mjs'\n/* path.resolve(__dirname, '../../biz/secret.mjs') */\nexport const ok = true;\n`
    );
    writeFileEnsureDir(
        path.join(tmpRepo, 'fingerprint', 'shared', 'contracts', 'account-vault-contract.mjs'),
        `export const VAULT_API_PREFIX = '/api/v1';\n`
    );
    writeFileEnsureDir(
        path.join(tmpRepo, 'ops', 'cloud-server', 'clean-gw.mjs'),
        `import path from 'node:path';\nexport const p = path.resolve(__dirname, '../../fingerprint/shared/contracts/account-vault-contract.mjs');\n`
    );
    writeFileEnsureDir(
        path.join(tmpRepo, 'extensions', 'alpha', 'helper.mjs'),
        `export const alpha = 1;\n`
    );
    writeFileEnsureDir(
        path.join(tmpRepo, 'extensions', 'alpha', 'index.mjs'),
        `import { alpha } from './helper.mjs';\nimport { VAULT_API_PREFIX } from '../../fingerprint/shared/contracts/account-vault-contract.mjs';\nexport const out = [alpha, VAULT_API_PREFIX];\n`
    );
    writeFileEnsureDir(
        path.join(tmpRepo, 'extensions', 'beta', 'secret.mjs'),
        `export const beta = 2;\n`
    );

    // Clean baseline passes in both default and strict mode
    const cleanStrict = evaluateDepBoundaries({ repoRoot: tmpRepo, strict: true });
    assert.equal(cleanStrict.ok, true, `Expected clean fixture to pass, got: ${JSON.stringify(cleanStrict.violations)}`);

    // Inject violation 1: fingerprint/shared/x.mjs -> extensions/foo/bar.mjs (static import)
    writeFileEnsureDir(
        path.join(tmpRepo, 'fingerprint', 'shared', 'x.mjs'),
        `import { bar } from '../../extensions/foo/bar.mjs';\nexport const leaked = bar;\n`
    );
    // Inject violation 2: ops/cloud-server/x.mjs -> farm/core/y.mjs (path.resolve)
    writeFileEnsureDir(
        path.join(tmpRepo, 'ops', 'cloud-server', 'x.mjs'),
        `import path from 'node:path';\nexport const target = path.resolve(__dirname, '../../farm/core/y.mjs');\n`
    );
    // Inject violation 3: fingerprint/src/camoufox/bad.js -> products/promo-cloud/product.manifest.json (dynamic import)
    writeFileEnsureDir(
        path.join(tmpRepo, 'fingerprint', 'src', 'camoufox', 'bad.js'),
        `export const load = () => import('../../../products/promo-cloud/product.manifest.json');\n`
    );
    // Inject violation 4: extensions/alpha/cross.mjs -> extensions/beta/secret.mjs (cross-extension violation)
    writeFileEnsureDir(
        path.join(tmpRepo, 'extensions', 'alpha', 'cross.mjs'),
        `export { beta } from '../beta/secret.mjs';\n`
    );
    // Inject violation 5: fingerprint/shared/promo-leak.mjs (business-specific file inside shared/)
    writeFileEnsureDir(
        path.join(tmpRepo, 'fingerprint', 'shared', 'promo-leak.mjs'),
        `export const promoOnly = true;\n`
    );

    const injectedScan = scanDepBoundaries({ repoRoot: tmpRepo });
    const keys = injectedScan.violations.map((v) => v.key);
    assert.ok(keys.includes('core-no-biz-ref|fingerprint/shared/x.mjs|extensions/foo/bar.mjs'), `missing shared->extensions violation: ${keys}`);
    assert.ok(keys.includes('core-no-biz-ref|ops/cloud-server/x.mjs|farm/core/y.mjs'), `missing cloud->farm violation: ${keys}`);
    assert.ok(keys.includes('core-no-biz-ref|fingerprint/src/camoufox/bad.js|products/promo-cloud/product.manifest.json'), `missing src->products violation: ${keys}`);
    assert.ok(keys.includes('ext-no-cross-ext-ref|extensions/alpha/cross.mjs|extensions/beta/secret.mjs'), `missing cross-extension violation: ${keys}`);
    assert.ok(keys.includes('shared-no-biz-file|fingerprint/shared/promo-leak.mjs|fingerprint/shared/promo-leak.mjs'), `missing shared biz file violation: ${keys}`);
    assert.equal(injectedScan.violations.length, 5);

    // CLI must exit non-zero on these violations
    assert.throws(
        () => execFileSync(
            process.execPath,
            [path.join(REPO_ROOT, 'ops', 'scripts', 'dep-boundary-guard.mjs'), '--repo-root', tmpRepo],
            { stdio: 'pipe' }
        ),
        (err) => err?.status === 1
    );

    // Writing baseline allows existing 5 violations to pass in default mode, while --strict still fails
    const tmpBaseline = path.join(tmpRepo, 'ops', 'scripts', 'dep-boundary-baseline.json');
    writeBaselineFile(tmpBaseline, injectedScan.violations);

    const afterBaseline = evaluateDepBoundaries({ repoRoot: tmpRepo, baselinePath: tmpBaseline, strict: false });
    assert.equal(afterBaseline.ok, true);
    assert.equal(afterBaseline.baselinedViolations.length, 5);
    assert.equal(afterBaseline.newViolations.length, 0);

    const strictAfterBaseline = evaluateDepBoundaries({ repoRoot: tmpRepo, baselinePath: tmpBaseline, strict: true });
    assert.equal(strictAfterBaseline.ok, false);
    assert.equal(strictAfterBaseline.newViolations.length, 5);

    // Adding ONE more violation after baseline MUST fail immediately with non-zero exit code
    writeFileEnsureDir(
        path.join(tmpRepo, 'ops', 'cloud-server', 'new-leak.mjs'),
        `const bizMod = require('../../biz/scripts/helper.js');\nexport default bizMod;\n`
    );
    const regressed = evaluateDepBoundaries({ repoRoot: tmpRepo, baselinePath: tmpBaseline, strict: false });
    assert.equal(regressed.ok, false);
    assert.equal(regressed.newViolations.length, 1);
    assert.equal(regressed.newViolations[0].key, 'core-no-biz-ref|ops/cloud-server/new-leak.mjs|biz/scripts/helper.js');

    assert.throws(
        () => execFileSync(
            process.execPath,
            [
                path.join(REPO_ROOT, 'ops', 'scripts', 'dep-boundary-guard.mjs'),
                '--repo-root', tmpRepo,
                '--baseline', tmpBaseline
            ],
            { stdio: 'pipe' }
        ),
        (err) => err?.status === 1
    );
});
