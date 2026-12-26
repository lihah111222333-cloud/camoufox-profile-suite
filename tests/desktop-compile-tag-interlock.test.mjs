// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const DESKTOP_ROOT = path.join(REPO_ROOT, 'fingerprint', 'desktop');
const TAURI_ROOT = path.join(DESKTOP_ROOT, 'src-tauri');

const {
    buildProductViteConfig,
    camoufoxProductHtmlPlugin,
    camoufoxProductIsolationPlugin,
    resolveProductManifestForVite
} = await import('../fingerprint/desktop/vite.config.ts');

const {
    parseStageCliArgs,
    planProductStaging
} = await import('../fingerprint/desktop/scripts/stage-resources.mjs');

function walkFilesStrict(rootDir) {
    const files = [];
    const symlinks = [];
    const visit = (cur) => {
        for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
            const full = path.join(cur, entry.name);
            const st = fs.lstatSync(full);
            if (st.isSymbolicLink()) {
                symlinks.push(path.relative(rootDir, full));
                continue;
            }
            if (st.isDirectory()) visit(full);
            else if (st.isFile()) files.push(full);
        }
    };
    visit(rootDir);
    return { files, symlinks };
}

test('Rust Cargo.toml, build_policy.rs, build_frontend.rs, build.rs & main.rs enforce 4-layer compile-time interlock', () => {
    const cargoToml = fs.readFileSync(path.join(TAURI_ROOT, 'Cargo.toml'), 'utf8');
    assert.match(cargoToml, /version\s*=\s*"1\.1\.95"/, 'Cargo.toml must preserve version 1.1.95');
    assert.match(cargoToml, /\[features\]/);
    assert.match(
        cargoToml,
        /default\s*=\s*\["core-shell",\s*"product-platform-studio",\s*"sidecar-camoufox",\s*"sidecar-netd",\s*"updater-ota"\]/
    );
    assert.match(cargoToml, /product-platform-studio\s*=\s*\["core-shell"\]/);
    assert.match(cargoToml, /product-operator-client\s*=\s*\["core-shell"\]/);
    assert.match(cargoToml, /sidecar-camoufox\s*=\s*\[\]/);
    assert.match(cargoToml, /sidecar-netd\s*=\s*\[\]/);
    assert.match(cargoToml, /firefox-menu\s*=\s*\[\]/);
    assert.match(cargoToml, /updater-ota\s*=\s*\[\]/);

    // Pure std build scripts (no new Cargo deps added to Cargo.toml)
    const buildPolicySrc = fs.readFileSync(path.join(TAURI_ROOT, 'build_policy.rs'), 'utf8');
    assert.match(buildPolicySrc, /CARGO_FEATURE_PRODUCT_PLATFORM_STUDIO/);
    assert.match(buildPolicySrc, /CARGO_FEATURE_PRODUCT_OPERATOR_CLIENT/);
    assert.match(buildPolicySrc, /\[build-policy\] Exactly one product-\* feature must be enabled/);
    assert.match(buildPolicySrc, /product_policy\.rs/);
    assert.match(buildPolicySrc, /PORT_RANGE_START/);
    assert.match(buildPolicySrc, /IS_OPERATOR_CLIENT/);
    assert.match(buildPolicySrc, /ALLOW_FIREFOX_MENU/);
    assert.doesNotMatch(buildPolicySrc, /use\s+serde/);

    const buildFrontendSrc = fs.readFileSync(path.join(TAURI_ROOT, 'build_frontend.rs'), 'utf8');
    assert.match(buildFrontendSrc, /CARGO_FEATURE_PRODUCT_OPERATOR_CLIENT/);
    assert.match(buildFrontendSrc, /dist-profiles/);
    assert.match(buildFrontendSrc, /\[build-frontend\]/);
    assert.match(buildFrontendSrc, /AdminGateLogin/);
    assert.match(buildFrontendSrc, /\/@vite\/client/);

    const buildRsSrc = fs.readFileSync(path.join(TAURI_ROOT, 'build.rs'), 'utf8');
    assert.match(buildRsSrc, /mod build_policy;/);
    assert.match(buildRsSrc, /mod build_frontend;/);
    assert.match(buildRsSrc, /build_policy::emit_and_verify\(\);/);
    assert.match(buildRsSrc, /build_frontend::verify_if_present\(\);/);
    assert.match(buildRsSrc, /CARGO_FEATURE_SIDECAR_NETD/);

    const mainRsSrc = fs.readFileSync(path.join(TAURI_ROOT, 'src', 'main.rs'), 'utf8');
    assert.match(mainRsSrc, /include!\(concat!\(env!\("OUT_DIR"\),\s*"\/product_policy\.rs"\)\)/);
    assert.match(mainRsSrc, /product_policy::IS_OPERATOR_CLIENT/);
    assert.match(mainRsSrc, /product_policy::PRODUCT_ID/);
    assert.match(mainRsSrc, /product_policy::PORT_RANGE_START/);
    assert.match(mainRsSrc, /product_policy::STATE_DIR_NAME/);
    assert.match(mainRsSrc, /product_policy::ALLOW_FIREFOX_MENU/);
    assert.equal(mainRsSrc.includes('identifier.contains("cloud-client")'), false, 'runtime identifier guesswork must be replaced by compile-time product_policy');
});

test('tauri.overlay.json and operator-default.json capability match product.manifest.json 100%', () => {
    const studioManifest = JSON.parse(
        fs.readFileSync(path.join(REPO_ROOT, 'products', 'platform-studio', 'product.manifest.json'), 'utf8')
    );
    const studioOverlay = JSON.parse(
        fs.readFileSync(path.join(REPO_ROOT, 'products', 'platform-studio', 'tauri.overlay.json'), 'utf8')
    );
    assert.equal(studioOverlay.productName, studioManifest.desktop.productName);
    assert.equal(studioOverlay.identifier, studioManifest.desktop.identifier);
    assert.equal(studioOverlay.version, studioManifest.version);
    assert.equal(studioOverlay.build.frontendDist, `../${studioManifest.frontend.outDir}`);
    assert.equal(studioOverlay.build.beforeBuildCommand, null);
    assert.ok(typeof studioOverlay.app?.security?.csp === 'string' && studioOverlay.app.security.csp.length > 0);
    assert.deepEqual(studioOverlay.bundle.resources, ['resources/suites/platform-studio/**/*']);

    const opManifest = JSON.parse(
        fs.readFileSync(path.join(REPO_ROOT, 'products', 'operator-client', 'product.manifest.json'), 'utf8')
    );
    const opOverlay = JSON.parse(
        fs.readFileSync(path.join(REPO_ROOT, 'products', 'operator-client', 'tauri.overlay.json'), 'utf8')
    );
    assert.equal(opOverlay.productName, 'Camoufox Operator');
    assert.equal(opOverlay.productName, opManifest.desktop.productName);
    assert.equal(opOverlay.mainBinaryName, 'camoufox-operator');
    assert.equal(opOverlay.identifier, 'dev.camoufox.operator');
    assert.equal(opOverlay.identifier, opManifest.desktop.identifier);
    assert.equal(opOverlay.version, opManifest.version);
    assert.equal(opOverlay.build.frontendDist, '../dist-profiles/operator-client');
    assert.equal(opOverlay.build.frontendDist, `../${opManifest.frontend.outDir}`);
    assert.equal(opOverlay.build.beforeBuildCommand, null);
    assert.deepEqual(opOverlay.bundle.resources, ['resources/suites/operator-client/**/*']);
    assert.ok(typeof opOverlay.app?.security?.csp === 'string' && opOverlay.app.security.csp.length > 0);
    assert.deepEqual(opOverlay.app?.security?.capabilities, ['operator-default']);

    // Least-privilege operator capability
    const opCap = JSON.parse(
        fs.readFileSync(path.join(TAURI_ROOT, 'capabilities', 'operator-default.json'), 'utf8')
    );
    assert.equal(opCap.identifier, 'operator-default');
    assert.deepEqual(opCap.windows, ['main']);
    assert.deepEqual(opCap.permissions, ['core:default', 'window-state:default']);
});

test('operator-client Vite pruning config, isolation guard, source audit & built dist-profiles G2 scan', () => {
    const opCfg = buildProductViteConfig({ product: 'operator-client', env: {} });
    assert.equal(opCfg.build.outDir, 'dist-profiles/operator-client');
    assert.equal(opCfg.build.sourcemap, false);
    assert.equal(opCfg.define.__CAMOUFOX_PRODUCT__, '"operator-client"');
    assert.equal(opCfg.define.__FEAT_ADMIN_CONSOLE__, 'false');
    assert.equal(opCfg.define.__FEAT_ACCOUNT_VAULT_ADMIN__, 'false');
    assert.equal(opCfg.define.__FEAT_FARM_AUTOMATION__, 'false');
    assert.equal(opCfg.define.__FEAT_RAW_SECRET_REVEAL__, 'false');
    assert.equal(opCfg.define.__FEAT_LOCAL_PROFILES__, 'true');
    assert.equal(opCfg.define.__FEAT_CLOUD_SYNC_PROFILES__, 'true');

    const { manifest: opManifest } = resolveProductManifestForVite({ product: 'operator-client', env: {} });
    const baseHtml = fs.readFileSync(path.join(DESKTOP_ROOT, 'index.html'), 'utf8');
    const htmlPlugin = camoufoxProductHtmlPlugin(opManifest);
    assert.equal(htmlPlugin.transformIndexHtml.order, 'pre');
    const opHtml = htmlPlugin.transformIndexHtml.handler(baseHtml);
    assert.ok(opHtml.includes('src="/src/entries/operator-client.tsx"'));
    assert.ok(opHtml.includes('<title>Camoufox Operator</title>'));

    // Isolation plugin blocks all forbidden admin components for operator-client
    const iso = camoufoxProductIsolationPlugin(opManifest);
    const importer = path.join(DESKTOP_ROOT, 'src', 'entries', 'operator-client.tsx');
    for (const badImport of [
        '../components/AdminGateLogin',
        '../components/Users',
        '../components/AccountsView',
        '../components/donut/SuiteLabView',
        '../components/donut/ApiCliView'
    ]) {
        assert.throws(
            () => iso.resolveId(badImport, importer),
            /\[product-isolation\] Forbidden import/,
            `operator-client must block ${badImport}`
        );
    }
    assert.equal(iso.resolveId('../i18n/core', importer), null);
    assert.equal(iso.resolveId('../i18n/operator', importer), null);

    // Operator entry source zero-leak check
    const entryPath = path.join(DESKTOP_ROOT, 'src', 'entries', 'operator-client.tsx');
    const entrySrc = fs.readFileSync(entryPath, 'utf8');
    const forbiddenOperatorMarkers = [
        'AdminGateLogin',
        'SuiteLabView',
        'ApiCliView',
        '/api/admin/',
        'account_password',
        'farm/core',
        'dev.camoufox.studio'
    ];
    for (const marker of forbiddenOperatorMarkers) {
        assert.equal(entrySrc.includes(marker), false, `operator-client.tsx must not contain ${marker}`);
    }
    assert.doesNotMatch(entrySrc, /from\s+['"]\.\.\/i18n\/(?:admin|promo|index)['"]/);
    assert.doesNotMatch(entrySrc, /from\s+['"]\.\.\/(?:i18n|App|api)['"]/);

    // Built dist-profiles/operator-client G2 byte scan (exercised after build:ui on TP5)
    const distDir = path.join(DESKTOP_ROOT, 'dist-profiles', 'operator-client');
    if (fs.existsSync(distDir)) {
        const { files, symlinks } = walkFilesStrict(distDir);
        assert.equal(symlinks.length, 0, 'operator-client dist must contain 0 symlinks');
        assert.ok(files.some((f) => path.basename(f) === 'index.html'));
        const allMarkers = [
            ...new Set([
                ...forbiddenOperatorMarkers,
                ...(opManifest.securityGate?.forbiddenFrontendMarkers || [])
            ])
        ];
        for (const file of files) {
            const rel = path.relative(distDir, file);
            assert.equal(rel.endsWith('.map'), false, `operator-client dist must contain 0 .map files (${rel})`);
            const text = fs.readFileSync(file, 'utf8');
            assert.equal(text.includes('/@vite/client'), false, `operator-client dist must contain 0 dev markers (${rel})`);
            for (const marker of allMarkers) {
                assert.equal(
                    text.includes(marker),
                    false,
                    `operator-client built asset ${rel} leaked forbidden marker ${JSON.stringify(marker)}`
                );
            }
        }
    }
});

test('stage-resources.mjs --product operator-client --dry-run enforces strict allowlist and preserves legacy Studio default', () => {
    // CLI flag parsing
    assert.deepEqual(
        parseStageCliArgs(['--product', 'operator-client', '--dry-run', '--json'], {}),
        { product: 'operator-client', useProductDir: false, dryRun: true, json: true }
    );

    // 1. Default platform-studio without --use-product-dir preserves resources/suite (100% zero regression)
    const legacyPlan = planProductStaging({ product: '', useProductDir: false });
    assert.equal(legacyPlan.productId, 'platform-studio');
    assert.equal(legacyPlan.mode, 'legacy-studio');
    assert.ok(legacyPlan.targetDirRel.endsWith('src-tauri/resources/suite'));

    // 2. operator-client uses resources/suites/operator-client and strict allowlist
    const opPlan = planProductStaging({ product: 'operator-client' });
    assert.equal(opPlan.productId, 'operator-client');
    assert.equal(opPlan.mode, 'manifest-allowlist');
    assert.ok(opPlan.targetDirRel.endsWith('src-tauri/resources/suites/operator-client'));

    const dstPaths = opPlan.files.map((f) => f.dstRel);
    assert.ok(dstPaths.includes('desktop/client-entry.mjs'), 'must include desktop/client-entry.mjs');
    assert.ok(dstPaths.includes('desktop/browser-hud.py'), 'must include desktop/browser-hud.py');
    assert.ok(dstPaths.some((p) => p.startsWith('src/camoufox/')), 'must include src/camoufox/*');
    assert.ok(dstPaths.some((p) => p.startsWith('src/transport/')), 'must include src/transport/*');
    assert.ok(dstPaths.some((p) => p.startsWith('shared/')), 'must include shared/*');

    for (const forbidden of [
        'account-manager-store.mjs',
        'account-ops-runner.mjs',
        'extensions/account-vault/',
        'farm/',
        'biz/',
        'cloud-server/',
        '.env',
        'sources.json'
    ]) {
        assert.equal(
            dstPaths.some((p) => p.includes(forbidden)),
            false,
            `operator-client staged allowlist must exclude ${forbidden}`
        );
    }

    // 3. CLI `--product operator-client --dry-run --json` end-to-end execution
    const cliOut = execFileSync(
        process.execPath,
        [path.join(DESKTOP_ROOT, 'scripts', 'stage-resources.mjs'), '--product', 'operator-client', '--dry-run', '--json'],
        { cwd: REPO_ROOT, encoding: 'utf8' }
    );
    const parsedCli = JSON.parse(cliOut);
    assert.equal(parsedCli.productId, 'operator-client');
    assert.equal(parsedCli.mode, 'manifest-allowlist');
    assert.ok(parsedCli.files.length > 0);
});
