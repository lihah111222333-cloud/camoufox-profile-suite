// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 2 P2.2 unit tests:
//   - ops/cloud-server/updater.mjs cross-product 409 anti-misflash, extensions/ & .release-meta.json allowlist, ?product= query
//   - ops/scripts/publish-cloud-release.mjs --product manifest-driven strict cloud packing & auto L4 gate
//   - ops/scripts/product-security-gate.mjs G1, G2, G3, G4 isolated cold-start probe & 4-case --self-test
//   - ops/scripts/artifact-quality-gate.mjs L4 CLI & runner integration

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
    ALLOWED_EXACT_FILES,
    ALLOWED_PREFIXES,
    createCloudUpdater,
    isAllowedRelativePath
} from '../ops/cloud-server/updater.mjs';
import {
    buildReleaseTarball,
    collectProductReleaseEntries,
    isCloudPatchPath,
    parseArgs as parsePublishArgs
} from '../ops/scripts/publish-cloud-release.mjs';
import {
    matchGlob,
    runG1ManifestInterlock,
    runG2FrontendScan,
    runG3ArchiveAudit,
    runG4ColdStartProbe,
    runProductSecurityGate,
    runProductSecurityGateSelfTest
} from '../ops/scripts/product-security-gate.mjs';
import {
    parseCliArgs as parseArtifactGateArgs,
    runL4Gate
} from '../ops/scripts/artifact-quality-gate.mjs';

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

function makeTarBuffer(filesMap) {
    const tmp = makeTmpDir('cfx-tar-maker-');
    try {
        const stage = path.join(tmp, 'stage');
        fs.mkdirSync(stage, { recursive: true });
        const rels = [];
        for (const [rel, content] of Object.entries(filesMap)) {
            writeFile(path.join(stage, rel), content);
            rels.push(rel);
        }
        const listPath = path.join(tmp, 'list.txt');
        fs.writeFileSync(listPath, `${rels.join('\n')}\n`, 'utf8');
        const tarPath = path.join(tmp, 'archive.tar.gz');
        execFileSync('tar', ['-czf', tarPath, '-C', stage, '-T', listPath], {
            env: { ...process.env, COPYFILE_DISABLE: '1' },
            stdio: ['ignore', 'pipe', 'pipe']
        });
        return fs.readFileSync(tarPath);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
}

function createMockAppRoot(prefix = 'cfx-updater-p22-') {
    const root = makeTmpDir(prefix);
    writeFile(path.join(root, 'package.json'), JSON.stringify({ name: 'test-cloud', version: '1.0.0', type: 'module' }));
    writeFile(path.join(root, 'desktop', 'package.json'), JSON.stringify({ version: '1.1.95' }));
    writeFile(path.join(root, 'cloud-server', 'gateway.mjs'), 'export const gw = 1;\n');
    writeFile(path.join(root, 'cloud-server', 'public', 'index.html'), '<h1>v1</h1>\n');
    fs.mkdirSync(path.join(root, 'cloud-server', 'data'), { recursive: true });
    return root;
}

// ===========================================================================
// 1. updater.mjs cross-product 409 anti-misflash & ?product= client releases
// ===========================================================================

test('updater.mjs allows extensions/ + .release-meta.json, blocks cross-product misflash with 409, and supports ?product=', async () => {
    assert.ok(ALLOWED_PREFIXES.includes('extensions/'));
    assert.ok(ALLOWED_EXACT_FILES.has('.release-meta.json'));
    assert.equal(isAllowedRelativePath('extensions/promo-channel/cloud-plugin.mjs'), true);
    assert.equal(isAllowedRelativePath('.release-meta.json'), true);
    assert.equal(isCloudPatchPath('extensions/promo-channel/cloud-plugin.mjs'), true);
    assert.equal(isCloudPatchPath('.release-meta.json'), true);

    const promoRoot = createMockAppRoot('cfx-updater-promo-');
    const studioRoot = createMockAppRoot('cfx-updater-studio-');
    try {
        const promoUpdater = createCloudUpdater({
            appRoot: promoRoot,
            productId: 'promo-cloud',
            restartDelayMs: 5,
            restartHook: () => {}
        });
        const studioUpdater = createCloudUpdater({
            appRoot: studioRoot,
            restartDelayMs: 5,
            restartHook: () => {}
        });

        assert.equal(promoUpdater.getStatus().product, 'promo-cloud');
        assert.equal(studioUpdater.getStatus().product, 'platform-studio');

        // 1. Archive with mismatched .release-meta.json product (cloud-baas -> promo-cloud host) => 409
        const baasTar = makeTarBuffer({
            '.release-meta.json': JSON.stringify({ schema: 1, product: 'cloud-baas', version: '1.0.0' }),
            'cloud-server/public-app/index.html': '<h1>baas</h1>\n'
        });
        await assert.rejects(
            () => promoUpdater.applyTarballBuffer(baasTar),
            (err) => err.status === 409 && err.code === 'release_product_mismatch'
        );
        assert.equal(fs.existsSync(path.join(promoRoot, 'cloud-server', 'public-app', 'index.html')), false);

        // 2. Mismatched X-Release-Product header (platform-studio -> promo-cloud host) => 409
        const promoTar = makeTarBuffer({
            '.release-meta.json': JSON.stringify({ schema: 1, product: 'promo-cloud', version: '1.0.1' }),
            'cloud-server/public-app/index.html': '<h1>promo</h1>\n',
            'extensions/promo-channel/cloud-plugin.mjs': 'export const id = "promo-channel";\n'
        });
        await assert.rejects(
            () => promoUpdater.applyTarballBuffer(promoTar, { product: 'platform-studio' }),
            (err) => err.status === 409 && err.code === 'release_product_mismatch'
        );

        // 3. Legacy archive without .release-meta.json or header rejected on non-default promo-cloud host (409),
        //    but accepted on default platform-studio host (backward compatibility!)
        const legacyTar = makeTarBuffer({
            'cloud-server/public/index.html': '<h1>legacy-v2</h1>\n'
        });
        await assert.rejects(
            () => promoUpdater.applyTarballBuffer(legacyTar),
            (err) => err.status === 409 && err.code === 'release_product_mismatch'
        );
        const legacyRes = await studioUpdater.applyTarballBuffer(legacyTar);
        assert.equal(legacyRes.ok, true);
        assert.equal(legacyRes.hotReloaded, true);
        assert.equal(legacyRes.restartRequired, false);

        // 4. Static-only archive WITH .release-meta.json or shared/.release-meta.json still hot-reloads without restarting
        const staticWithMetaTar = makeTarBuffer({
            '.release-meta.json': JSON.stringify({ schema: 1, product: 'platform-studio', version: '1.1.95' }),
            'cloud-server/public/index.html': '<h1>studio-static-v3</h1>\n'
        });
        const staticRes = await studioUpdater.applyTarballBuffer(staticWithMetaTar, { product: 'platform-studio' });
        assert.equal(staticRes.ok, true);
        assert.equal(staticRes.hotReloaded, true);
        assert.equal(staticRes.restartRequired, false);

        // 4b. Legacy-updater-compatible shared/.release-meta.json is read for product check and ignored in static-only classification
        const sharedMetaMismatchTar = makeTarBuffer({
            'shared/.release-meta.json': JSON.stringify({ schema: 1, product: 'cloud-baas', version: '1.0.0' }),
            'cloud-server/public/index.html': '<h1>wrong-product</h1>\n'
        });
        await assert.rejects(
            () => studioUpdater.applyTarballBuffer(sharedMetaMismatchTar),
            (err) => err.status === 409 && err.code === 'release_product_mismatch'
        );
        const sharedMetaStaticTar = makeTarBuffer({
            'shared/.release-meta.json': JSON.stringify({ schema: 1, product: 'platform-studio', version: '1.1.95' }),
            'cloud-server/public/index.html': '<h1>studio-static-v4</h1>\n'
        });
        const sharedStaticRes = await studioUpdater.applyTarballBuffer(sharedMetaStaticTar, { product: 'platform-studio' });
        assert.equal(sharedStaticRes.ok, true);
        assert.equal(sharedStaticRes.hotReloaded, true);
        assert.equal(sharedStaticRes.restartRequired, false);

        // 5. Valid promo-cloud archive with extensions/ succeeds on promo-cloud host
        const promoRes = await promoUpdater.applyTarballBuffer(promoTar, { product: 'promo-cloud' });
        assert.equal(promoRes.ok, true);
        assert.equal(promoRes.product, 'promo-cloud');
        assert.equal(promoRes.version, '1.0.1');
        assert.equal(
            fs.readFileSync(path.join(promoRoot, 'extensions', 'promo-channel', 'cloud-plugin.mjs'), 'utf8'),
            'export const id = "promo-channel";\n'
        );

        // 6. ?product= client release lookup works alongside legacy ?edition=
        studioUpdater.publishClientRelease({
            version: '1.0.5',
            product: 'operator-client',
            platform: 'macos-arm64',
            filename: 'CamoufoxOperator-1.0.5-arm64.dmg',
            buffer: Buffer.from('DMG_BYTES_OPERATOR')
        });
        const byProduct = studioUpdater.getLatestClientRelease({ product: 'operator-client' });
        assert.equal(byProduct?.version, '1.0.5');
        assert.equal(byProduct?.product, 'operator-client');
        const byEdition = studioUpdater.getLatestClientRelease({ edition: 'client' });
        assert.equal(byEdition?.version, '1.0.5');
    } finally {
        fs.rmSync(promoRoot, { recursive: true, force: true });
        fs.rmSync(studioRoot, { recursive: true, force: true });
    }
});

// ===========================================================================
// 2. publish-cloud-release.mjs --product strict manifest-driven packaging
// ===========================================================================

function createStrictProductFixtureRepo() {
    const repo = makeTmpDir('cfx-strict-pack-repo-');
    writeFile(path.join(repo, 'VERSION'), '1.0.195\n');
    writeFile(path.join(repo, 'package.json'), JSON.stringify({ name: 'fixture-base', version: '1.0.195', type: 'module' }));
    writeFile(path.join(repo, 'products', 'registry.json'), JSON.stringify({
        schema: 1,
        defaultProduct: 'platform-studio',
        aliases: { admin: 'platform-studio' },
        products: {
            'platform-studio': { id: 'platform-studio', manifest: 'products/platform-studio/product.manifest.json' },
            'promo-cloud': { id: 'promo-cloud', manifest: 'products/promo-cloud/product.manifest.json' },
            'cloud-baas': { id: 'cloud-baas', manifest: 'products/cloud-baas/product.manifest.json' }
        }
    }, null, 2));

    const promoManifest = {
        schema: 1,
        id: 'promo-cloud',
        displayName: 'Camoufox Promo Cloud',
        version: '1.0.0',
        minCoreVersion: '1.0.192',
        targets: ['cloud-bundle'],
        executionPolicy: 'cloud_only',
        networkAccess: 'public_domain_https',
        extensions: ['promo-channel'],
        features: {
            cloudStreamViewer: true,
            s2sEmbedApi: true,
            localProfiles: false,
            cloudSyncProfiles: false,
            adminConsole: false,
            accountVaultAdmin: false,
            farmAutomation: false,
            rawSecretReveal: false,
            localCamoufoxEngine: false,
            netdSidecar: false
        },
        cloud: {
            productEnvId: 'promo-cloud',
            mode: 'public_baas',
            enableS2sEmbedApi: true,
            allowKnockFreePublicAccess: true,
            allowedFrameAncestors: [],
            mountAdminRoutes: false,
            mountLocalSyncRoutes: false,
            allowRawSecretReveal: false
        },
        desktop: null,
        frontend: {
            mode: 'web-only',
            entry: 'src/entries/promo-cloud.tsx',
            outDir: 'dist-profiles/promo-cloud',
            tauriAliasShim: 'src/platform/web-shim.ts',
            i18nPacks: ['core', 'promo'],
            forbiddenImportPatterns: ['@tauri-apps/']
        },
        packaging: {
            cloudEntry: 'ops/cloud-server/promo-gateway.mjs',
            include: [
                'ops/cloud-server/core/**',
                'ops/cloud-server/promo-gateway.mjs',
                'ops/cloud-server/public/viewer.html',
                'extensions/promo-channel/**',
                'fingerprint/src/camoufox/**',
                'fingerprint/src/transport/**',
                'fingerprint/src/utils/**',
                'fingerprint/shared/**',
                'fingerprint/desktop/dist-profiles/promo-cloud/**'
            ],
            exclude: [
                'fingerprint/desktop/*.mjs',
                'fingerprint/desktop/src-tauri/**',
                'ops/cloud-server/data/**',
                'farm/**',
                'biz/**'
            ]
        },
        securityGate: {
            forbiddenFrontendMarkers: ['__TAURI__', '@tauri-apps', '/api/admin/users', 'farm/core'],
            forbiddenArchiveGlobs: ['fingerprint/desktop/*.mjs', '**/src-tauri/**', '**/farm/**', '**/biz/**', '**/.env', '**/sources.json'],
            disabledRouteProbes: ['/api/admin/users', '/api/sync/pull-profile', '/api/v1/accounts/probe/reveal']
        }
    };
    const baasManifest = structuredClone(promoManifest);
    baasManifest.id = 'cloud-baas';
    baasManifest.displayName = 'Camoufox Cloud BaaS';
    baasManifest.extensions = [];
    baasManifest.cloud.productEnvId = 'cloud-baas';
    baasManifest.frontend.entry = 'src/entries/cloud-baas.tsx';
    baasManifest.frontend.outDir = 'dist-profiles/cloud-baas';
    baasManifest.frontend.i18nPacks = ['core'];
    baasManifest.packaging.cloudEntry = 'ops/cloud-server/cloud-baas-gateway.mjs';
    baasManifest.packaging.include = [
        'ops/cloud-server/core/**',
        'ops/cloud-server/cloud-baas-gateway.mjs',
        'ops/cloud-server/public/viewer.html',
        'fingerprint/src/camoufox/**',
        'fingerprint/src/transport/**',
        'fingerprint/src/utils/**',
        'fingerprint/shared/**',
        'fingerprint/desktop/dist-profiles/cloud-baas/**'
    ];
    baasManifest.packaging.exclude = [...promoManifest.packaging.exclude, 'extensions/**'];

    writeFile(path.join(repo, 'products', 'promo-cloud', 'product.manifest.json'), JSON.stringify(promoManifest, null, 2));
    writeFile(path.join(repo, 'products', 'cloud-baas', 'product.manifest.json'), JSON.stringify(baasManifest, null, 2));

    // Legitimate allowlisted files
    writeFile(path.join(repo, 'ops', 'cloud-server', 'core', 'cloud-baas-sessions.mjs'), 'export const baasCore = true;\n');
    writeFile(
        path.join(repo, 'ops', 'cloud-server', 'promo-gateway.mjs'),
        "import { baasCore } from './core/cloud-baas-sessions.mjs';\nexport const entry = { product: 'promo-cloud', baasCore };\n"
    );
    writeFile(
        path.join(repo, 'ops', 'cloud-server', 'cloud-baas-gateway.mjs'),
        "import { baasCore } from './core/cloud-baas-sessions.mjs';\nexport const entry = { product: 'cloud-baas', baasCore };\n"
    );
    writeFile(path.join(repo, 'ops', 'cloud-server', 'public', 'viewer.html'), '<!doctype html><html><body>viewer</body></html>\n');
    writeFile(path.join(repo, 'extensions', 'promo-channel', 'cloud-plugin.mjs'), 'export const plugin = { id: "promo-channel" };\n');
    writeFile(path.join(repo, 'fingerprint', 'src', 'camoufox', 'client.js'), 'export const camoufox = true;\n');
    writeFile(path.join(repo, 'fingerprint', 'src', 'transport', 'index.mjs'), 'export const transport = true;\n');
    writeFile(path.join(repo, 'fingerprint', 'src', 'utils', 'logger.js'), 'export const log = () => {};\n');
    writeFile(path.join(repo, 'fingerprint', 'shared', 'contracts', 'account-vault-contract.mjs'), 'export const VAULT_API_PREFIX = "/api/v1";\n');
    writeFile(path.join(repo, 'fingerprint', 'desktop', 'dist-profiles', 'promo-cloud', 'index.html'), '<!doctype html><html><body>promo ui</body></html>\n');
    writeFile(path.join(repo, 'fingerprint', 'desktop', 'dist-profiles', 'cloud-baas', 'index.html'), '<!doctype html><html><body>baas ui</body></html>\n');

    // Decoy/forbidden files that MUST NOT leak into promo-cloud or cloud-baas tarballs
    writeFile(path.join(repo, '.env'), 'TOP_SECRET=do-not-leak\n');
    writeFile(path.join(repo, 'farm', 'core', 'runner.js'), 'export const farmRunner = true;\n');
    writeFile(path.join(repo, 'farm', 'src', 'captcha', 'omo.js'), 'export const captcha = true;\n');
    writeFile(path.join(repo, 'biz', 'src', 'gologin.js'), 'export const biz = true;\n');
    writeFile(path.join(repo, 'fingerprint', 'desktop', 'server.mjs'), 'export const desktopServer = true;\n');
    writeFile(path.join(repo, 'fingerprint', 'desktop', 'src-tauri', 'Cargo.toml'), '[package]\nname = "camoufox-studio"\n');
    writeFile(path.join(repo, 'ops', 'cloud-server', 'data', 'secret.sqlite'), 'LIVE_DB');
    writeFile(path.join(repo, 'camera', 'inject', 'sources.json'), '{"profiles":{"real":true}}');

    // Root 1+3 symlinks (including src/captcha -> ../farm/src/captcha to prove strict packing NEVER dereferences root src/)
    fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
    fs.symlinkSync('../farm/src/captcha', path.join(repo, 'src', 'captcha'));
    fs.symlinkSync('../fingerprint/src/camoufox', path.join(repo, 'src', 'camoufox'));

    return { repo, promoManifest, baasManifest };
}

test('publish-cloud-release --product packs strictly by manifest include/exclude, maps dist-profiles -> public-app, and enforces L4 gate', () => {
    const parsed = parsePublishArgs(['--product', 'promo-cloud', '--out', '/tmp/p.tar.gz', '--skip-gate']);
    assert.equal(parsed.product, 'promo-cloud');
    assert.equal(parsed.out, '/tmp/p.tar.gz');
    assert.equal(parsed.skipGate, true);

    const { repo, promoManifest } = createStrictProductFixtureRepo();
    try {
        // 1. Strict promo-cloud tarball
        const promoOut = path.join(repo, '.tmp-out', 'promo-cloud.tar.gz');
        const promoPkg = buildReleaseTarball(repo, { product: 'promo-cloud', outPath: promoOut });
        assert.equal(promoPkg.product, 'promo-cloud');
        assert.equal(promoPkg.version, '1.0.0');
        assert.equal(promoPkg.releaseMeta.product, 'promo-cloud');
        assert.equal(promoPkg.releaseMeta.executionPolicy, 'cloud_only');
        assert.equal(promoPkg.releaseMeta.cloudEntry, 'cloud-server/promo-gateway.mjs');
        assert.equal(promoPkg.gateReport?.passed, true);
        assert.ok(fs.existsSync(promoOut));

        assert.ok(promoPkg.files.includes('.release-meta.json'));
        assert.ok(promoPkg.files.includes('cloud-server/promo-gateway.mjs'));
        assert.ok(promoPkg.files.includes('cloud-server/public-app/index.html'));
        assert.ok(promoPkg.files.includes('extensions/promo-channel/cloud-plugin.mjs'));
        assert.ok(promoPkg.files.includes('src/camoufox/client.js'));
        assert.ok(promoPkg.files.includes('src/transport/index.mjs'));
        assert.ok(promoPkg.files.includes('shared/contracts/account-vault-contract.mjs'));

        // Zero forbidden leaks (never dereferenced root src/captcha, farm/, biz/, desktop/*.mjs, .env, sources.json)
        for (const f of promoPkg.files) {
            assert.ok(!f.includes('farm/'), `leaked farm file: ${f}`);
            assert.ok(!f.includes('biz/'), `leaked biz file: ${f}`);
            assert.ok(!f.includes('src/captcha'), `dereferenced root src/ symlink: ${f}`);
            assert.ok(!f.startsWith('desktop/'), `leaked desktop file: ${f}`);
            assert.ok(!f.includes('src-tauri'), `leaked src-tauri: ${f}`);
            assert.ok(!f.includes('.env'), `leaked .env: ${f}`);
            assert.ok(!f.includes('sources.json'), `leaked sources.json: ${f}`);
            assert.ok(!f.includes('cloud-server/data/'), `leaked cloud-server/data/: ${f}`);
        }

        // 2. Strict cloud-baas tarball excludes extensions/**
        const baasPkg = buildReleaseTarball(repo, { product: 'cloud-baas' });
        assert.equal(baasPkg.product, 'cloud-baas');
        assert.equal(baasPkg.gateReport?.passed, true);
        assert.ok(baasPkg.files.includes('cloud-server/cloud-baas-gateway.mjs'));
        assert.ok(baasPkg.files.includes('cloud-server/public-app/index.html'));
        assert.ok(!baasPkg.files.some((f) => f.startsWith('extensions/')));

        // 3. Inject forbidden frontend marker -> automatic L4 G2 blocks buildReleaseTarball and removes outPath
        const taintedOut = path.join(repo, '.tmp-out', 'tainted-promo.tar.gz');
        writeFile(
            path.join(repo, 'fingerprint', 'desktop', 'dist-profiles', 'promo-cloud', 'app.js'),
            'const bad = window.__TAURI__;\n'
        );
        assert.throws(
            () => buildReleaseTarball(repo, { product: 'promo-cloud', outPath: taintedOut }),
            /Product security gate blocked release for "promo-cloud".*g2_frontend_scan/
        );
        assert.equal(fs.existsSync(taintedOut), false, 'blocked tarball must not remain on disk');

        // Also check collectProductReleaseEntries directly
        const directEntries = collectProductReleaseEntries(repo, promoManifest);
        assert.ok(directEntries.some((e) => e.dst === 'cloud-server/public-app/index.html'));

        // 4. Default platform-studio release places metadata in shared/.release-meta.json so legacy live updaters accept it
        const studioPkg = buildReleaseTarball(REPO_ROOT);
        assert.equal(studioPkg.product, 'platform-studio');
        assert.ok(studioPkg.files.includes('shared/.release-meta.json'));
        assert.equal(studioPkg.files.includes('.release-meta.json'), false);
        const legacyPrefixes = ['cloud-server/', 'desktop/', 'src/', 'shared/', 'scripts/'];
        const legacyExact = new Set(['package.json', 'package-lock.json']);
        for (const f of studioPkg.files) {
            assert.ok(
                legacyExact.has(f) || legacyPrefixes.some((p) => f.startsWith(p)),
                `default platform-studio file incompatible with legacy updater allowlist: ${f}`
            );
        }
        assert.ok(studioPkg.files.some((f) => f.startsWith('cloud-server/core/')));
        assert.ok(studioPkg.files.some((f) => f.startsWith('desktop/core/')));
        assert.ok(studioPkg.files.some((f) => f.startsWith('src/transport/')));
        assert.ok(studioPkg.files.some((f) => f.startsWith('shared/contracts/')));
        assert.ok(studioPkg.files.some((f) => f.startsWith('shared/extensions/')));
        assert.ok(studioPkg.files.some((f) => f.startsWith('cloud-server/migrations/005')));
        assert.ok(studioPkg.files.some((f) => f.startsWith('cloud-server/migrations/006')));
    } finally {
        fs.rmSync(repo, { recursive: true, force: true });
    }
});

// ===========================================================================
// 3. product-security-gate.mjs (G1-G4 & 4-case --self-test) + artifact-quality-gate L4
// ===========================================================================

test('product-security-gate --self-test catches all 4/4 mandatory negative mutations', async () => {
    const res = await runProductSecurityGateSelfTest({ repoRoot: REPO_ROOT });
    assert.equal(res.passed, true, JSON.stringify(res, null, 2));
    assert.equal(res.detectedCount, 4);
    assert.equal(res.totalCount, 4);
    assert.deepEqual(
        res.cases.map((c) => c.expectedGateId),
        ['g2_frontend_scan', 'g3_archive_audit', 'g1_manifest_interlock', 'g3_archive_audit']
    );
    for (const c of res.cases) {
        assert.equal(c.detected, true, `case #${c.id} (${c.name}) must be caught`);
        assert.equal(c.gatePassed, false);
    }
});

test('product-security-gate G1/G2/G3 detect sourcemaps, dev markers, symlinks, syntax errors, and meta mismatches', () => {
    assert.equal(matchGlob('farm/core/a.js', '**/farm/**'), true);
    assert.equal(matchGlob('a/b/farm/core/a.js', '**/farm/**'), true);
    assert.equal(matchGlob('.env', '**/.env'), true);

    const tmp = makeTmpDir('cfx-l4-unit-');
    try {
        const promoManifest = JSON.parse(
            fs.readFileSync(path.join(REPO_ROOT, 'products', 'promo-cloud', 'product.manifest.json'), 'utf8')
        );

        // G1 passes on real promo-cloud manifest
        const g1Ok = runG1ManifestInterlock({ product: 'promo-cloud', manifest: promoManifest, repoRoot: REPO_ROOT });
        assert.equal(g1Ok.passed, true, JSON.stringify(g1Ok));

        // G2 fails on .map sourcemap and /@vite/client dev marker
        const feDir = path.join(tmp, 'fe-bad');
        writeFile(path.join(feDir, 'index.html'), '<script type="module" src="/@vite/client"></script>\n');
        writeFile(path.join(feDir, 'app.js.map'), '{"version":3}\n');
        const g2Bad = runG2FrontendScan({ manifest: promoManifest, frontendDir: feDir, repoRoot: REPO_ROOT });
        assert.equal(g2Bad.passed, false);
        assert.ok(g2Bad.culprit.violations.some((v) => v.includes('sourcemap')));
        assert.ok(g2Bad.culprit.violations.some((v) => v.includes('/@vite/client')));

        // G3 fails on .release-meta.json product mismatch and JS syntax error
        const badMetaTar = path.join(tmp, 'bad-meta.tar.gz');
        fs.writeFileSync(badMetaTar, makeTarBuffer({
            '.release-meta.json': JSON.stringify({ schema: 1, product: 'cloud-baas', version: '1.0.0' }),
            'cloud-server/promo-gateway.mjs': 'export const broken = {{{;\n'
        }));
        const g3Bad = runG3ArchiveAudit({ manifest: promoManifest, artifactPath: badMetaTar });
        assert.equal(g3Bad.passed, false);
        assert.ok(g3Bad.culprit.violations.some((v) => v.includes('.release-meta.json product mismatch')));
        assert.ok(g3Bad.culprit.violations.some((v) => v.includes('syntax check failed')));
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('product-security-gate G4 isolated cold-start probe verifies /api/health and catches leaked disabled routes', async () => {
    const tmp = makeTmpDir('cfx-l4-g4-probe-');
    try {
        const promoManifest = JSON.parse(
            fs.readFileSync(path.join(REPO_ROOT, 'products', 'promo-cloud', 'product.manifest.json'), 'utf8')
        );

        const buildMockGatewaySource = (leakAdminRoute) => `
import http from 'node:http';
const args = process.argv.slice(2);
const portIdx = args.indexOf('--port');
const port = portIdx >= 0 ? Number(args[portIdx + 1]) : 0;
const srv = http.createServer((req, res) => {
  const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
  if (pathname === '/api/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, product: 'promo-cloud', executionPolicy: 'cloud_only', mode: 'public_baas' }));
    return;
  }
  if (${leakAdminRoute ? 'true' : 'false'} && pathname === '/api/admin/users') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ users: ['leaked'] }));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not Found' }));
});
srv.listen(port, '127.0.0.1');
process.on('SIGTERM', () => srv.close(() => process.exit(0)));
`;

        // 1. Clean isolated tarball -> G4 PASS
        const cleanTar = path.join(tmp, 'clean-promo.tar.gz');
        fs.writeFileSync(cleanTar, makeTarBuffer({
            '.release-meta.json': JSON.stringify({
                schema: 1,
                product: 'promo-cloud',
                version: '1.0.0',
                cloudEntry: 'cloud-server/promo-gateway.mjs'
            }),
            'package.json': JSON.stringify({ name: 'probe', version: '1.0.0', type: 'module' }),
            'cloud-server/promo-gateway.mjs': buildMockGatewaySource(false),
            'cloud-server/public-app/index.html': '<!doctype html><html><body>clean promo</body></html>\n'
        }));

        const fullReport = await runProductSecurityGate({
            product: 'promo-cloud',
            manifest: promoManifest,
            artifactPath: cleanTar,
            probe: true,
            repoRoot: REPO_ROOT
        });
        assert.equal(fullReport.passed, true, JSON.stringify(fullReport, null, 2));
        const g4Pass = fullReport.gates.find((g) => g.gateId === 'g4_cold_start_probe');
        assert.equal(g4Pass?.passed, true);
        assert.equal(g4Pass?.culprit?.health?.product, 'promo-cloud');
        assert.equal(g4Pass?.culprit?.health?.executionPolicy, 'cloud_only');

        // 2. Leaky tarball exposing /api/admin/users with 200 -> G4 FAIL
        const leakyTar = path.join(tmp, 'leaky-promo.tar.gz');
        fs.writeFileSync(leakyTar, makeTarBuffer({
            '.release-meta.json': JSON.stringify({
                schema: 1,
                product: 'promo-cloud',
                version: '1.0.0',
                cloudEntry: 'cloud-server/promo-gateway.mjs'
            }),
            'package.json': JSON.stringify({ name: 'probe', version: '1.0.0', type: 'module' }),
            'cloud-server/promo-gateway.mjs': buildMockGatewaySource(true),
            'cloud-server/public-app/index.html': '<!doctype html><html><body>promo</body></html>\n'
        }));

        const g4Fail = await runG4ColdStartProbe({
            manifest: promoManifest,
            artifactPath: leakyTar,
            repoRoot: REPO_ROOT
        });
        assert.equal(g4Fail.passed, false);
        assert.ok(g4Fail.culprit.violations.some((v) => v.includes('/api/admin/users') && v.includes('200')));

        // 3. artifact-quality-gate.mjs CLI & runL4Gate integration
        const cliOpts = parseArtifactGateArgs(['--layer', 'l4', '--product', 'promo-cloud', '--artifact', cleanTar, '--probe', '--json']);
        assert.equal(cliOpts.layer, 'l4');
        assert.equal(cliOpts.product, 'promo-cloud');
        assert.equal(cliOpts.artifactPath, cleanTar);
        assert.equal(cliOpts.probe, true);

        const l4ViaArtifactGate = await runL4Gate({
            product: 'promo-cloud',
            artifactPath: cleanTar,
            probe: true,
            repoRoot: REPO_ROOT
        });
        assert.equal(l4ViaArtifactGate.passed, true);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
