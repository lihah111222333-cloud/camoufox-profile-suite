// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const DESKTOP_ROOT = path.join(REPO_ROOT, 'fingerprint', 'desktop');
const require = createRequire(import.meta.url);

const {
    toScreamingSnake,
    resolveProductManifestForVite,
    buildProductDefine,
    camoufoxProductIsolationPlugin,
    camoufoxProductHtmlPlugin,
    buildProductViteConfig
} = await import('../fingerprint/desktop/vite.config.ts');

const webShim = await import('../fingerprint/desktop/src/platform/web-shim.ts');
const i18nCore = await import('../fingerprint/desktop/src/i18n/core.ts');
const i18nPromo = await import('../fingerprint/desktop/src/i18n/promo.ts');
const i18nOperator = await import('../fingerprint/desktop/src/i18n/operator.ts');
const i18nAdmin = await import('../fingerprint/desktop/src/i18n/admin.ts');

const STRICT_PURE_CLOUD_FORBIDDEN_MARKERS = [
    '__TAURI__',
    '@tauri-apps',
    '127.0.0.1:17420',
    'Camoufox.app',
    'AdminGateLogin',
    '/api/admin/',
    'SuiteLabView',
    'ApiCliView',
    'account-vault',
    'farm/core'
];

function walkFilesStrict(rootDir) {
    const files = [];
    const symlinks = [];
    const visit = (cur) => {
        for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
            const full = path.join(cur, entry.name);
            const lstat = fs.lstatSync(full);
            if (lstat.isSymbolicLink()) {
                symlinks.push(path.relative(rootDir, full));
                continue;
            }
            if (lstat.isDirectory()) {
                visit(full);
            } else if (lstat.isFile()) {
                files.push(full);
            }
        }
    };
    visit(rootDir);
    return { files, symlinks };
}

async function importTranspiledI18nIndex() {
    const ts = require(path.join(DESKTOP_ROOT, 'node_modules', 'typescript'));
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-i18n-index-'));
    try {
        for (const name of ['core', 'promo', 'operator', 'admin', 'index']) {
            const abs = path.join(DESKTOP_ROOT, 'src', 'i18n', `${name}.ts`);
            const src = fs.readFileSync(abs, 'utf8');
            const out = ts.transpileModule(src, {
                compilerOptions: {
                    module: ts.ModuleKind.ESNext,
                    target: ts.ScriptTarget.ES2022,
                    strict: true
                },
                fileName: abs
            });
            const rewritten = out.outputText.replace(
                /from\s+(['"])(\.\/[a-zA-Z0-9_-]+)\1/g,
                (_, q, rel) => `from ${q}${rel}.mjs${q}`
            );
            fs.writeFileSync(path.join(tmpDir, `${name}.mjs`), rewritten, 'utf8');
        }
        return await import(pathToFileURL(path.join(tmpDir, 'index.mjs')).href);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

test('buildProductViteConfig flattens __FEAT_*__ defines, resolves aliases, and isolates outDir per product', () => {
    assert.equal(toScreamingSnake('cloudStreamViewer'), 'CLOUD_STREAM_VIEWER');
    assert.equal(toScreamingSnake('s2sEmbedApi'), 'S2S_EMBED_API');
    assert.equal(toScreamingSnake('adminConsole'), 'ADMIN_CONSOLE');

    // 1. Default platform-studio build preserves dist/ and /src/main.tsx for 100% backward compatibility
    const defaultCfg = buildProductViteConfig({ env: {} });
    assert.equal(defaultCfg.build.outDir, 'dist');
    assert.equal(defaultCfg.build.sourcemap, false);
    assert.equal(defaultCfg.define.__CAMOUFOX_PRODUCT__, '"platform-studio"');
    assert.equal(defaultCfg.define.__FEAT_ADMIN_CONSOLE__, 'true');
    assert.equal(defaultCfg.define.__FEAT_LOCAL_PROFILES__, 'true');
    assert.equal(defaultCfg.define.__FEAT_CLOUD_STREAM_VIEWER__, 'true');
    assert.equal(defaultCfg.resolve, undefined, 'tauri-desktop build must not override native packages with web-shim');

    // Default platform-studio with CAMOUFOX_USE_PRODUCT_OUTDIR=1 uses dist-profiles/platform-studio
    const studioOutDirCfg = buildProductViteConfig({
        env: { CAMOUFOX_PRODUCT: 'admin', CAMOUFOX_USE_PRODUCT_OUTDIR: '1' }
    });
    assert.equal(studioOutDirCfg.build.outDir, 'dist-profiles/platform-studio');
    assert.equal(studioOutDirCfg.define.__CAMOUFOX_PRODUCT__, '"platform-studio"');

    // 2. promo-cloud routes to dist-profiles/promo-cloud, strips admin features, aliases @tauri-apps/* to web-shim
    const promoCfg = buildProductViteConfig({ product: 'promo-cloud', env: {} });
    assert.equal(promoCfg.build.outDir, 'dist-profiles/promo-cloud');
    assert.equal(promoCfg.build.sourcemap, false);
    assert.equal(promoCfg.define.__CAMOUFOX_PRODUCT__, '"promo-cloud"');
    assert.equal(promoCfg.define.__FEAT_CLOUD_STREAM_VIEWER__, 'true');
    assert.equal(promoCfg.define.__FEAT_S2S_EMBED_API__, 'true');
    assert.equal(promoCfg.define.__FEAT_ADMIN_CONSOLE__, 'false');
    assert.equal(promoCfg.define.__FEAT_LOCAL_PROFILES__, 'false');
    assert.equal(promoCfg.define.__FEAT_RAW_SECRET_REVEAL__, 'false');
    assert.equal(promoCfg.define.__FEAT_ACCOUNT_VAULT_ADMIN__, 'false');

    assert.ok(Array.isArray(promoCfg.resolve?.alias), 'web-only build must attach web-shim aliases');
    const shimTarget = path.join(DESKTOP_ROOT, 'src', 'platform', 'web-shim.ts');
    assert.ok(
        promoCfg.resolve.alias.some((a) => a.find instanceof RegExp && a.find.test('@tauri-apps/api/core') && a.replacement === shimTarget),
        'web-only alias must redirect @tauri-apps/api/*'
    );
    assert.ok(
        promoCfg.resolve.alias.some((a) => a.find instanceof RegExp && a.find.test('@tauri-apps/plugin-shell') && a.replacement === shimTarget),
        'web-only alias must redirect @tauri-apps/plugin-*'
    );

    // 3. cloud-baas routes to dist-profiles/cloud-baas and sets product/core versions
    const baasCfg = buildProductViteConfig({ product: 'cloud-baas', env: {} });
    assert.equal(baasCfg.build.outDir, 'dist-profiles/cloud-baas');
    assert.equal(baasCfg.define.__CAMOUFOX_PRODUCT__, '"cloud-baas"');
    assert.equal(baasCfg.define.__FEAT_S2S_EMBED_API__, 'true');
    assert.equal(baasCfg.define.__FEAT_ADMIN_CONSOLE__, 'false');
    assert.match(JSON.parse(baasCfg.define.__CAMOUFOX_CORE_VERSION__), /^\d+\.\d+\.\d+/);

    // 4. HTML plugin rewrites entry script and <title> in pre-order (before Vite script extraction)
    const baseHtml = fs.readFileSync(path.join(DESKTOP_ROOT, 'index.html'), 'utf8');
    const promoManifest = resolveProductManifestForVite({ product: 'promo-cloud', env: {} }).manifest;
    const promoHtmlPlugin = camoufoxProductHtmlPlugin(promoManifest);
    assert.equal(promoHtmlPlugin.transformIndexHtml.order, 'pre');
    const promoHtml = promoHtmlPlugin.transformIndexHtml.handler(baseHtml);
    assert.ok(promoHtml.includes('src="/src/entries/promo-cloud.tsx"'));
    assert.ok(promoHtml.includes('<title>Camoufox Promo Cloud</title>'));

    const baasManifest = resolveProductManifestForVite({ product: 'cloud-baas', env: {} }).manifest;
    const baasHtmlPlugin = camoufoxProductHtmlPlugin(baasManifest);
    assert.equal(baasHtmlPlugin.transformIndexHtml.order, 'pre');
    const baasHtml = baasHtmlPlugin.transformIndexHtml.handler(baseHtml);
    assert.ok(baasHtml.includes('src="/src/entries/cloud-baas.tsx"'));
    assert.ok(baasHtml.includes('<title>Camoufox Cloud BaaS</title>'));

    // 5. buildProductDefine direct check
    const customDefine = buildProductDefine(
        { id: 'test-prod', displayName: 'Test Prod', version: '2.0.0', features: { alphaBeta: true, gammaRay: false } },
        '1.0.195'
    );
    assert.equal(customDefine.__FEAT_ALPHA_BETA__, 'true');
    assert.equal(customDefine.__FEAT_GAMMA_RAY__, 'false');
    assert.equal(customDefine.__CAMOUFOX_CORE_VERSION__, '"1.0.195"');
});

test('camoufoxProductIsolationPlugin hard-blocks forbidden imports in both resolveId and load', () => {
    const promoManifest = resolveProductManifestForVite({ product: 'promo-cloud', env: {} }).manifest;
    const promoPlugin = camoufoxProductIsolationPlugin(promoManifest);
    const importer = path.join(DESKTOP_ROOT, 'src', 'entries', 'promo-cloud.tsx');

    // Direct forbidden specifier (@tauri-apps/)
    assert.throws(
        () => promoPlugin.resolveId('@tauri-apps/api/core', importer),
        /\[product-isolation\] Forbidden import/
    );

    // Relative forbidden specifier resolving to /src/components/AdminGateLogin
    assert.throws(
        () => promoPlugin.resolveId('../components/AdminGateLogin', importer),
        /\[product-isolation\] Forbidden import/
    );

    // load() hook catches direct module loads
    assert.throws(
        () => promoPlugin.load(path.join(DESKTOP_ROOT, 'src', 'components', 'donut', 'SuiteLabView.tsx')),
        /\[product-isolation\] Forbidden import/
    );
    assert.throws(
        () => promoPlugin.load(path.join(DESKTOP_ROOT, 'src', 'components', 'donut', 'ApiCliView.tsx?v=1')),
        /\[product-isolation\] Forbidden import/
    );

    // cloud-baas additionally forbids AccountsView
    const baasManifest = resolveProductManifestForVite({ product: 'cloud-baas', env: {} }).manifest;
    const baasPlugin = camoufoxProductIsolationPlugin(baasManifest);
    assert.throws(
        () => baasPlugin.resolveId('../components/AccountsView', path.join(DESKTOP_ROOT, 'src', 'entries', 'cloud-baas.tsx')),
        /\[product-isolation\] Forbidden import/
    );

    // Legitimate pure-cloud imports pass cleanly
    assert.equal(promoPlugin.resolveId('../i18n/core', importer), null);
    assert.equal(promoPlugin.resolveId('../i18n/promo', importer), null);
    assert.equal(promoPlugin.resolveId('../platform/web-shim', importer), null);
    assert.equal(promoPlugin.load(path.join(DESKTOP_ROOT, 'src', 'entries', 'promo-cloud.tsx')), null);

    // Default platform-studio allows admin views (empty forbiddenImportPatterns)
    const studioManifest = resolveProductManifestForVite({ product: 'platform-studio', env: {} }).manifest;
    const studioPlugin = camoufoxProductIsolationPlugin(studioManifest);
    assert.equal(studioPlugin.resolveId('../components/AdminGateLogin', importer), null);
});

test('web-shim and split i18n packs export cleanly with strict pure-cloud zero-leak boundaries', async () => {
    assert.equal(webShim.PLATFORM_MODE, 'web-only');
    assert.equal(webShim.isNativeDesktop(), false);
    assert.equal(webShim.isWebOnlyRuntime(), true);
    await assert.rejects(() => webShim.invoke('launch'), /unavailable in pure web mode/);
    const unlisten = await webShim.listen('test', () => {});
    assert.equal(typeof unlisten, 'function');
    unlisten();
    assert.equal(webShim.getCurrentWindow().label, 'web-main');

    // Individual i18n packs
    assert.ok(i18nCore.coreMessages.zh['core.policyBadge']);
    assert.ok(i18nCore.coreMessages.en['core.policyBadge']);
    assert.ok(i18nPromo.promoMessages.zh['promo.title']);
    assert.ok(i18nOperator.operatorMessages.zh['operator.title']);
    assert.ok(i18nAdmin.adminMessages.zh['admin.title']);

    const tPromoZh = i18nCore.createPackTranslator([i18nCore.coreMessages, i18nPromo.promoMessages], 'zh');
    assert.equal(tPromoZh('core.policyBadge'), '纯云端 · 数据零落地 · 免敲门');
    assert.equal(tPromoZh('promo.badge'), '纯云端版');
    assert.equal(tPromoZh('promo.title'), '云端浏览器工作台');

    // Transpiled i18n/index.ts loader
    const i18nIndex = await importTranspiledI18nIndex();
    const loaded = i18nIndex.loadI18nPacks(['core', 'promo', 'core']);
    assert.equal(loaded.length, 2);

    // Source-level G2 zero-leak check across pure-cloud entry dependency closure
    const pureCloudFiles = [
        path.join(DESKTOP_ROOT, 'src', 'platform', 'web-shim.ts'),
        path.join(DESKTOP_ROOT, 'src', 'i18n', 'core.ts'),
        path.join(DESKTOP_ROOT, 'src', 'i18n', 'promo.ts'),
        path.join(DESKTOP_ROOT, 'src', 'entries', 'promo-cloud.tsx'),
        path.join(DESKTOP_ROOT, 'src', 'entries', 'cloud-baas.tsx')
    ];
    for (const filePath of pureCloudFiles) {
        const text = fs.readFileSync(filePath, 'utf8');
        const rel = path.relative(REPO_ROOT, filePath);
        for (const marker of STRICT_PURE_CLOUD_FORBIDDEN_MARKERS) {
            assert.equal(
                text.includes(marker),
                false,
                `${rel} must not contain forbidden marker ${JSON.stringify(marker)}`
            );
        }
    }

    // Pure-cloud entries must never import admin/operator i18n packs, legacy i18n.ts, App.tsx, or api.ts
    const promoSrc = fs.readFileSync(path.join(DESKTOP_ROOT, 'src', 'entries', 'promo-cloud.tsx'), 'utf8');
    const promoI18nSrc = fs.readFileSync(path.join(DESKTOP_ROOT, 'src', 'i18n', 'promo.ts'), 'utf8');
    const baasSrc = fs.readFileSync(path.join(DESKTOP_ROOT, 'src', 'entries', 'cloud-baas.tsx'), 'utf8');
    for (const [name, src] of [['promo-cloud.tsx', promoSrc], ['cloud-baas.tsx', baasSrc]]) {
        assert.doesNotMatch(src, /from\s+['"]\.\.\/i18n\/(?:admin|operator|index)['"]/, `${name} must not import admin/operator/index i18n`);
        assert.doesNotMatch(src, /from\s+['"]\.\.\/(?:i18n|App|api)['"]/, `${name} must not import desktop monolith modules`);
    }
    assert.doesNotMatch(baasSrc, /from\s+['"]\.\.\/i18n\/promo['"]/, 'cloud-baas.tsx must only import i18n/core');

    // promo-cloud shell stays minimal with zero fabricated policy/watermark/clipboard/duration hooks
    for (const removed of ['/api/ext/promo/policy', 'forceWatermark', 'to_remote_only', 'maxDurationSec']) {
        assert.equal(promoSrc.includes(removed), false, `promo-cloud.tsx must not contain removed marker ${removed}`);
        assert.equal(promoI18nSrc.includes(removed), false, `i18n/promo.ts must not contain removed marker ${removed}`);
    }
});

test('built dist-profiles/promo-cloud and dist-profiles/cloud-baas pass G2 byte scan when present', () => {
    for (const productId of ['promo-cloud', 'cloud-baas']) {
        const outDir = path.join(DESKTOP_ROOT, 'dist-profiles', productId);
        if (!fs.existsSync(outDir)) continue;

        const manifest = resolveProductManifestForVite({ product: productId, env: {} }).manifest;
        const manifestMarkers = Array.isArray(manifest.securityGate?.forbiddenFrontendMarkers)
            ? manifest.securityGate.forbiddenFrontendMarkers
            : [];
        const allMarkers = [...new Set([...STRICT_PURE_CLOUD_FORBIDDEN_MARKERS, ...manifestMarkers])];

        const { files, symlinks } = walkFilesStrict(outDir);
        assert.equal(symlinks.length, 0, `${productId} dist must contain 0 symlinks`);
        assert.ok(files.some((f) => path.basename(f) === 'index.html'), `${productId} dist must include index.html`);

        const indexHtml = fs.readFileSync(path.join(outDir, 'index.html'), 'utf8');
        assert.ok(
            indexHtml.includes(`<title>${manifest.displayName}</title>`),
            `${productId} index.html must carry manifest displayName`
        );

        for (const file of files) {
            const rel = path.relative(outDir, file);
            assert.equal(rel.endsWith('.map'), false, `${productId} dist must contain 0 .map sourcemaps (${rel})`);
            const content = fs.readFileSync(file, 'utf8');
            assert.equal(content.includes('/@vite/client'), false, `${productId} dist must contain 0 dev markers (${rel})`);
            for (const marker of allMarkers) {
                assert.equal(
                    content.includes(marker),
                    false,
                    `${productId} built asset ${rel} leaked forbidden marker ${JSON.stringify(marker)}`
                );
            }
        }
    }
});
