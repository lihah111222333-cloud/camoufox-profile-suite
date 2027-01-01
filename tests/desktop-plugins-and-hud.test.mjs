// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

// Isolate desktop state/profiles before importing fingerprint/desktop/server.mjs
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-desktop-plugins-'));
process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = path.join(tmpRoot, 'state');
process.env.CAMOUFOX_PROFILES_DIR = path.join(tmpRoot, 'profiles');
fs.mkdirSync(process.env.GMAIL_CREATOR_STATE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.CAMOUFOX_PROFILES_DIR, { recursive: true, mode: 0o700 });

const {
    createBridgeRuntimeContext,
    createRpcRegistry,
    parseDisabledExtensions,
    parseEnabledExtensions
} = await import('../fingerprint/desktop/core/rpc-registry.mjs');

const {
    ANTIGRAVITY_VERIFY_CLI_ENV,
    GOOGLE_ANTIGRAVITY_PLUGIN_ID,
    GOOGLE_QR_TO_SMS_HUD_ACTION,
    createGoogleAntigravityBridgePlugin,
    resolveAntigravityVerifyCliPath
} = await import('../extensions/google-antigravity/bridge-plugin.mjs');

const {
    ACCOUNT_VAULT_PLUGIN_ID,
    ACCOUNT_VAULT_RPC_METHODS,
    createAccountVaultBridgePlugin
} = await import('../extensions/account-vault/bridge-plugin.mjs');

const { __serverTestHooks: H } = await import('../fingerprint/desktop/server.mjs');

const SERVER_PATH = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs');
const GOOGLE_PLUGIN_PATH = path.join(REPO_ROOT, 'extensions', 'google-antigravity', 'bridge-plugin.mjs');
const VAULT_PLUGIN_PATH = path.join(REPO_ROOT, 'extensions', 'account-vault', 'bridge-plugin.mjs');
const REGISTRY_PATH = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'core', 'rpc-registry.mjs');
const HUD_PATH = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'browser-hud.py');

test.after(() => {
    try { H.flushPendingStateSync(); } catch {}
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
});

async function allocateFreePort() {
    return await new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const port = srv.address().port;
            srv.close(() => resolve(port));
        });
    });
}

async function startIsolatedBridgeServer({ env = {} } = {}) {
    const subRoot = fs.mkdtempSync(path.join(tmpRoot, 'srv-'));
    const stateDir = path.join(subRoot, 'state');
    const profilesDir = path.join(subRoot, 'profiles');
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });
    const port = await allocateFreePort();

    const child = spawn(process.execPath, [SERVER_PATH], {
        env: {
            ...process.env,
            NODE_ENV: 'test',
            CAMOUFOX_STUDIO_FORCE_LISTEN: '1',
            CAMOUFOX_DISABLE_AUTO_RESTART: '1',
            STUDIO_INTERNAL_TOKEN: '',
            CAMOUFOX_UI_HOST: '127.0.0.1',
            CAMOUFOX_UI_PORT: String(port),
            GMAIL_CREATOR_STATE_DIR: stateDir,
            CAMOUFOX_PROFILES_DIR: profilesDir,
            ...env
        },
        stdio: ['ignore', 'pipe', 'pipe']
    });

    let stderrBuf = '';
    child.stderr?.on('data', (chunk) => { stderrBuf += chunk.toString('utf8'); });

    const baseUrl = `http://127.0.0.1:${port}`;
    const deadline = Date.now() + 15000;
    let ready = false;
    while (Date.now() < deadline) {
        if (child.exitCode !== null) {
            throw new Error(`server.mjs exited early (${child.exitCode}): ${stderrBuf}`);
        }
        try {
            const res = await fetch(`${baseUrl}/api/health`);
            if (res.ok) {
                ready = true;
                break;
            }
        } catch {
            // retry until listening
        }
        await new Promise((r) => setTimeout(r, 120));
    }
    if (!ready) {
        try { child.kill('SIGTERM'); } catch {}
        throw new Error(`Timed out waiting for isolated server.mjs on port ${port}: ${stderrBuf}`);
    }

    return {
        port,
        baseUrl,
        async callRpc(method, params = {}) {
            const res = await fetch(`${baseUrl}/rpc`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ method, params })
            });
            const json = await res.json();
            return { status: res.status, json };
        },
        async stop() {
            if (child.exitCode === null) {
                child.kill('SIGTERM');
                await new Promise((resolve) => {
                    const timer = setTimeout(() => {
                        try { child.kill('SIGKILL'); } catch {}
                        resolve();
                    }, 3000);
                    child.once('exit', () => {
                        clearTimeout(timer);
                        resolve();
                    });
                });
            }
            try { fs.rmSync(subRoot, { recursive: true, force: true }); } catch {}
        }
    };
}

test('RpcRegistry: plugin registration, dispatch, feature/disable pruning, client allowlist & rollback', async () => {
    assert.deepEqual([...parseDisabledExtensions('google-antigravity, account-vault; Foo')], ['google-antigravity', 'account-vault', 'foo']);
    assert.equal(parseEnabledExtensions(null), null);
    assert.deepEqual([...parseEnabledExtensions([])], []);

    const ctx = createBridgeRuntimeContext({
        productId: 'platform-studio',
        edition: 'admin',
        features: { customFeat: true, disabledFeat: false },
        echoService: (v) => `echo:${v}`
    });
    assert.equal(ctx.productId, 'platform-studio');
    assert.equal(ctx.hasFeature('customFeat'), true);
    assert.equal(ctx.hasFeature('disabledFeat'), false);
    assert.equal(ctx.getService('echoService')('ok'), 'echo:ok');

    const registry = createRpcRegistry({
        productId: 'platform-studio',
        features: { customFeat: true, disabledFeat: false },
        allowedClientMethods: ['shell_state'],
        disabledExtensions: ['blocked-ext'],
        ctx
    });

    // 1. Enabled plugin registers RPC, clientAllowedMethods, and HUD action
    const enabledRes = registry.registerPlugin({
        id: 'demo-ext',
        requiredFeatures: ['customFeat'],
        clientAllowedMethods: ['demo.ping'],
        hudActions: [{ id: 'demo_btn', label: '演示', icon: '⚡', rpcMethod: 'demo.ping' }],
        register(runtimeCtx, reg) {
            reg.register('demo.ping', async (params) => ({
                pong: runtimeCtx.echoService(params.value || 'hi')
            }));
            reg.register('demo.adminOnly', async () => ({ secret: true }));
        }
    });
    assert.equal(enabledRes.ok, true);
    assert.equal(enabledRes.enabled, true);
    assert.equal(registry.has('demo.ping'), true);
    assert.equal(registry.has('demo.adminOnly'), true);
    assert.equal(registry.isClientAllowed('demo.ping'), true);
    assert.equal(registry.isClientAllowed('demo.adminOnly'), false);
    assert.deepEqual(registry.listMethods(), ['demo.adminOnly', 'demo.ping']);
    assert.deepEqual(await registry.dispatch('demo.ping', { value: '42' }), { pong: 'echo:42' });

    // Client edition dispatch allows demo.ping (via enabled plugin) and blocks demo.adminOnly
    assert.deepEqual(
        await registry.dispatch('demo.ping', { value: 'client' }, { isClientEdition: true }),
        { pong: 'echo:client' }
    );
    await assert.rejects(
        () => registry.dispatch('demo.adminOnly', {}, { isClientEdition: true }),
        (err) => err.status === 403 && err.code === 'client_edition_rpc_forbidden'
    );

    // 2. Disabled plugin via disabledExtensions registers NOTHING (no RPC, no client allow, no HUD action)
    const disabledRes = registry.registerPlugin({
        id: 'blocked-ext',
        clientAllowedMethods: ['blocked.run'],
        hudActions: [{ id: 'blocked_btn', label: '禁止', rpcMethod: 'blocked.run' }],
        register(_c, reg) {
            reg.register('blocked.run', async () => ({ ok: true }));
        }
    });
    assert.equal(disabledRes.ok, false);
    assert.equal(disabledRes.reason, 'disabled');
    assert.equal(registry.has('blocked.run'), false);
    assert.equal(registry.isClientAllowed('blocked.run'), false);

    // 3. Plugin with missing requiredFeature registers NOTHING
    const missingFeatRes = registry.registerPlugin({
        id: 'gated-ext',
        requiredFeatures: ['disabledFeat'],
        clientAllowedMethods: ['gated.run'],
        hudActions: [{ id: 'gated_btn', label: '门控', rpcMethod: 'gated.run' }],
        register(_c, reg) {
            reg.register('gated.run', async () => ({ ok: true }));
        }
    });
    assert.equal(missingFeatRes.ok, false);
    assert.equal(missingFeatRes.reason, 'missing_required_features');
    assert.deepEqual(missingFeatRes.missingFeatures, ['disabledFeat']);
    assert.equal(registry.has('gated.run'), false);
    assert.equal(registry.isClientAllowed('gated.run'), false);

    // 4. HUD actions only include enabled plugins and respect client-edition filtering
    const adminActions = registry.getHudActions({ isClientEdition: false });
    assert.deepEqual(adminActions.map((a) => a.id), ['demo_btn']);
    assert.equal(adminActions[0].buttonLabel, '⚡ 演示');

    registry.registerHudAction({ id: 'admin_only_btn', label: '管理动作', rpcMethod: 'demo.adminOnly' });
    assert.deepEqual(
        registry.getHudActions({ isClientEdition: false }).map((a) => a.id),
        ['demo_btn', 'admin_only_btn']
    );
    assert.deepEqual(
        registry.getHudActions({ isClientEdition: true }).map((a) => a.id),
        ['demo_btn'],
        'Client edition HUD must strip actions whose RPC is not client-allowed'
    );

    // 5. Partial registration rollback when plugin.register() throws midway
    assert.throws(() => {
        registry.registerPlugin({
            id: 'broken-ext',
            register(_c, reg) {
                reg.register('broken.half', async () => ({}));
                reg.registerHudAction({ id: 'broken_btn', label: '坏按钮', rpcMethod: 'broken.half' });
                throw new Error('boom');
            }
        });
    }, /boom/);
    assert.equal(registry.has('broken.half'), false);
    assert.equal(registry.getHudActions().some((a) => a.id === 'broken_btn'), false);

    // 6. Unknown method rejects with 501 not_supported_local
    await assert.rejects(
        () => registry.dispatch('nonexistent.method', {}),
        (err) => err.status === 501 && err.code === 'not_supported_local'
    );
});

test('Zero hardcoded developer path /Volumes/hello/wj/ across server.mjs and bridge plugins', () => {
    const serverSrc = fs.readFileSync(SERVER_PATH, 'utf8');
    const googlePluginSrc = fs.readFileSync(GOOGLE_PLUGIN_PATH, 'utf8');
    const vaultPluginSrc = fs.readFileSync(VAULT_PLUGIN_PATH, 'utf8');
    const registrySrc = fs.readFileSync(REGISTRY_PATH, 'utf8');

    for (const [label, src] of [
        ['server.mjs', serverSrc],
        ['extensions/google-antigravity/bridge-plugin.mjs', googlePluginSrc],
        ['extensions/account-vault/bridge-plugin.mjs', vaultPluginSrc],
        ['fingerprint/desktop/core/rpc-registry.mjs', registrySrc]
    ]) {
        assert.equal(src.includes('/Volumes/hello/wj/'), false, `${label} must have 0 occurrences of /Volumes/hello/wj/`);
        assert.equal(src.includes('cockpit-tools'), false, `${label} must not hardcode cockpit-tools paths`);
    }
});

test('CLIENT_EDITION_ALLOWED_RPC_METHODS and ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS omit profile.verifyAccount by default', () => {
    assert.equal(
        H.CLIENT_EDITION_ALLOWED_RPC_METHODS.has('profile.verifyAccount'),
        false,
        'CLIENT_EDITION_ALLOWED_RPC_METHODS must not hardcode Google-specific profile.verifyAccount'
    );
    assert.equal(
        H.ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS.has('profile.verifyAccount'),
        false,
        'ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS must not hardcode Google-specific profile.verifyAccount'
    );
    // Generic base HUD RPCs remain allowlisted
    assert.equal(H.CLIENT_EDITION_ALLOWED_RPC_METHODS.has('translate_profile_page'), true);
    assert.equal(H.CLIENT_EDITION_ALLOWED_RPC_METHODS.has('capture_page_diagnostic'), true);
});

test('google-antigravity bridge plugin: antigravity.link env/config resolution, profile.verifyAccount & HUD action', async () => {
    // 1. Missing CLI env/config returns structured error (never touches dev paths)
    const unconfigured = resolveAntigravityVerifyCliPath({ env: {}, config: null });
    assert.equal(unconfigured.ok, false);
    assert.equal(unconfigured.code, 'antigravity_verify_cli_not_configured');
    assert.equal(unconfigured.envVar, ANTIGRAVITY_VERIFY_CLI_ENV);

    const missingPath = path.join(tmpRoot, 'does-not-exist-cli.mjs');
    const notFound = resolveAntigravityVerifyCliPath({
        env: { [ANTIGRAVITY_VERIFY_CLI_ENV]: missingPath }
    });
    assert.equal(notFound.ok, false);
    assert.equal(notFound.code, 'antigravity_verify_cli_not_found');

    // 2. Real temp CLI script via CAMOUFOX_ANTIGRAVITY_VERIFY_CLI
    const fakeCliPath = path.join(tmpRoot, 'fake-antigravity-cli.mjs');
    fs.writeFileSync(
        fakeCliPath,
        [
            'console.log(JSON.stringify({ hash: "aaaa11112222", email: "alice@example.test", validation_url: "https://accounts.google.com/v?a=1" }));',
            'console.log(JSON.stringify({ hash: "bbbb33334444", email: "bob@example.test", needsVerification: false }));'
        ].join('\n'),
        'utf8'
    );

    let downgradeCalledWith = null;
    let cloudShellCalled = 0;
    const activeMap = new Map();
    const ctx = createBridgeRuntimeContext({
        env: {},
        activeLocalProcesses: activeMap,
        openCloudShellVerifyChallenge: async () => { cloudShellCalled += 1; },
        classifyQrOutcome: (o) => ({ verdict: 'environment-blocked', hint: o.error }),
        downgradeGoogleQrForProfile: async (_state, arg) => {
            downgradeCalledWith = arg;
            return { ok: true, stage: 'selection', verdict: 'sms-selection' };
        }
    });
    const registry = createRpcRegistry({ ctx });
    const plugin = createGoogleAntigravityBridgePlugin();
    assert.equal(plugin.id, GOOGLE_ANTIGRAVITY_PLUGIN_ID);
    registry.registerPlugin(plugin, ctx);

    // Structured error when env var is missing
    const missingRes = await registry.dispatch('antigravity.link', {}, { env: {} });
    assert.equal(missingRes.ok, false);
    assert.equal(missingRes.code, 'antigravity_verify_cli_not_configured');
    assert.equal(missingRes.envVar, ANTIGRAVITY_VERIFY_CLI_ENV);
    assert.deepEqual(missingRes.rows, []);
    assert.deepEqual(missingRes.links, []);

    // Structured success when CAMOUFOX_ANTIGRAVITY_VERIFY_CLI is provided
    const okRes = await registry.dispatch(
        'antigravity.link',
        { account: 'alice@example.test' },
        { env: { [ANTIGRAVITY_VERIFY_CLI_ENV]: fakeCliPath } }
    );
    assert.equal(okRes.ok, true);
    assert.equal(okRes.rows.length, 1);
    assert.equal(okRes.links[0].email, 'alice@example.test');
    assert.equal(okRes.links[0].url, 'https://accounts.google.com/v?a=1');

    // profile.verifyAccount throws 409 when window is not open
    await assert.rejects(
        () => registry.dispatch('profile.verifyAccount', { profileId: 'closed-prof' }),
        (err) => err.status === 409
    );

    // profile.verifyAccount runs downgrade when challenge tab exists
    activeMap.set('open-prof', {
        pwContext: { pages: () => [{ url: () => 'https://accounts.google.com/v3/signin/challenge/iap/qrcode' }] }
    });
    const qrRes = await registry.dispatch('profile.verifyAccount', { profileId: 'open-prof' });
    assert.equal(qrRes.ok, true);
    assert.equal(cloudShellCalled, 0);
    assert.deepEqual(downgradeCalledWith, { profileId: 'open-prof' });

    // HUD action descriptor check
    const actions = registry.getHudActions();
    assert.equal(actions.length, 1);
    assert.equal(actions[0].id, GOOGLE_QR_TO_SMS_HUD_ACTION.id);
    assert.equal(actions[0].label, '转短信');
    assert.equal(actions[0].rpcMethod, 'profile.verifyAccount');
    assert.equal(actions[0].timeoutEnv, 'CAMOUFOX_QR_RPC_TIMEOUT');
});

test('account-vault bridge plugin: registers all 17 RPCs when enabled, exposes zero when disabled or feature-gated', async () => {
    const fakeStore = {
        invalidated: 0,
        invalidateCache() { this.invalidated += 1; },
        async listAccounts(opts) {
            return {
                mode: 'local',
                configured: true,
                generatedAt: '2026-12-26T00:00:00Z',
                summary: { total: 1 },
                items: [{ email: 'vault@example.test', device: { primaryNativeProfileId: '' } }],
                opts
            };
        },
        async revealSecret({ email, field, confirm }) {
            return { email, field, confirm, value: 'redacted-test-secret' };
        }
    };
    const fakeRunner = { getActiveJobsMap: () => new Map() };
    const ctx = createBridgeRuntimeContext({
        features: { accountVaultAdmin: true },
        getAccountManagerStore: () => fakeStore,
        getAccountOpsRunner: () => fakeRunner,
        getAccountVaultClient: () => ({ isConfigured: () => false, listPendingUploads: () => [] }),
        getAccountStoreMode: () => 'local',
        assertAdminEdition: () => {}
    });

    // 1. Enabled with accountVaultAdmin: true
    const enabledReg = createRpcRegistry({
        productId: 'platform-studio',
        features: { accountVaultAdmin: true },
        ctx
    });
    const regResult = enabledReg.registerPlugin(createAccountVaultBridgePlugin(), ctx);
    assert.equal(regResult.ok, true);
    assert.equal(regResult.id, ACCOUNT_VAULT_PLUGIN_ID);
    for (const m of ACCOUNT_VAULT_RPC_METHODS) {
        assert.equal(enabledReg.has(m), true, `expected ${m} to be registered`);
        assert.equal(enabledReg.isClientAllowed(m), false, `${m} must never be client-allowed`);
    }

    const listOut = await enabledReg.dispatch('accounts_list', { query: 'vault', forceRefresh: true });
    assert.equal(listOut.items[0].email, 'vault@example.test');
    const refreshOut = await enabledReg.dispatch('accounts_refresh', {});
    assert.equal(refreshOut.ok, true);
    assert.equal(fakeStore.invalidated, 1);
    const revealOut = await enabledReg.dispatch('accounts_secret_reveal', {
        email: 'vault@example.test',
        field: 'password',
        confirm: true
    });
    assert.equal(revealOut.value, 'redacted-test-secret');
    const proxyOut = await enabledReg.dispatch('accounts_profile_proxy', { email: 'vault@example.test' });
    assert.equal(proxyOut.ok, false);

    // 2. Disabled via disabledExtensions
    const disabledReg = createRpcRegistry({
        productId: 'platform-studio',
        features: { accountVaultAdmin: true },
        disabledExtensions: ['account-vault'],
        ctx
    });
    const disabledRes = disabledReg.registerPlugin(createAccountVaultBridgePlugin(), ctx);
    assert.equal(disabledRes.ok, false);
    assert.equal(disabledRes.reason, 'disabled');
    for (const m of ACCOUNT_VAULT_RPC_METHODS) {
        assert.equal(disabledReg.has(m), false, `disabled account-vault must not expose ${m}`);
    }
    await assert.rejects(
        () => disabledReg.dispatch('accounts_list', {}),
        (err) => err.status === 501 && err.code === 'not_supported_local'
    );

    // 3. Disabled via product manifest feature flag (accountVaultAdmin: false)
    const strippedReg = createRpcRegistry({
        productId: 'operator-client',
        features: { accountVaultAdmin: false },
        ctx
    });
    const strippedRes = strippedReg.registerPlugin(createAccountVaultBridgePlugin(), ctx);
    assert.equal(strippedRes.ok, false);
    assert.equal(strippedRes.reason, 'missing_required_features');
    assert.equal(strippedReg.listMethods().length, 0);
});

test('server.mjs bootstrapBridgePlugins: resilient to missing plugin files, respects CAMOUFOX_DISABLED_EXTENSIONS and product policy', async () => {
    // 1. Default Studio Admin instance loaded both plugins and exposes qr_to_sms HUD action
    assert.equal(H.bridgeRpcRegistry.has('profile.verifyAccount'), true);
    assert.equal(H.bridgeRpcRegistry.has('antigravity.link'), true);
    assert.equal(H.bridgeRpcRegistry.has('accounts_list'), true);
    assert.equal(H.bridgeRpcRegistry.has('accounts_secret_reveal'), true);

    const studioPayload = H.buildHudPayload({
        profile: { id: 'prof-studio', serial_number: 7, account_email: 'u@example.test' },
        pid: 12345,
        rpcPort: 17420
    });
    assert.ok(Array.isArray(studioPayload.actions));
    assert.ok(studioPayload.actions.some((a) => a.id === 'qr_to_sms' && a.rpcMethod === 'profile.verifyAccount'));

    // 2. Missing plugin directory (stripped product bundle) silently skips without throwing
    const emptyRepoRoot = fs.mkdtempSync(path.join(tmpRoot, 'stripped-repo-'));
    try {
        const missingBoot = await H.bootstrapBridgePlugins({
            env: {},
            isClientEdition: false,
            repoRoot: emptyRepoRoot
        });
        assert.deepEqual(missingBoot.registry.listMethods(), []);
        const emptyPayload = H.buildHudPayload({
            profile: { id: 'prof-stripped' },
            pid: 999,
            rpcPort: 17420,
            registry: missingBoot.registry
        });
        assert.deepEqual(emptyPayload.actions, []);
    } finally {
        fs.rmSync(emptyRepoRoot, { recursive: true, force: true });
    }

    // 3. CAMOUFOX_DISABLED_EXTENSIONS=account-vault,google-antigravity prunes both plugins cleanly
    const disabledBoot = await H.bootstrapBridgePlugins({
        env: { CAMOUFOX_DISABLED_EXTENSIONS: 'account-vault,google-antigravity' },
        isClientEdition: false
    });
    assert.equal(disabledBoot.registry.has('accounts_list'), false);
    assert.equal(disabledBoot.registry.has('profile.verifyAccount'), false);
    assert.equal(disabledBoot.registry.has('antigravity.link'), false);
    assert.deepEqual(disabledBoot.registry.getHudActions(), []);

    // 4. Default client edition (operator-client) loads 0 plugins & rejects profile.verifyAccount
    const clientBoot = await H.bootstrapBridgePlugins({
        env: {},
        isClientEdition: true
    });
    assert.equal(clientBoot.config.productId, 'operator-client');
    assert.equal(clientBoot.registry.has('profile.verifyAccount'), false);
    assert.equal(clientBoot.registry.isClientAllowed('profile.verifyAccount'), false);
    assert.equal(clientBoot.registry.has('accounts_list'), false);
    assert.deepEqual(clientBoot.registry.getHudActions({ isClientEdition: true }), []);

    // 5. Explicitly enabling google-antigravity in client edition allows ONLY profile.verifyAccount (not antigravity.link or accounts_list)
    const optedInClientBoot = await H.bootstrapBridgePlugins({
        env: { CAMOUFOX_ENABLED_EXTENSIONS: 'google-antigravity' },
        isClientEdition: true
    });
    assert.equal(optedInClientBoot.registry.has('profile.verifyAccount'), true);
    assert.equal(optedInClientBoot.registry.isClientAllowed('profile.verifyAccount'), true);
    assert.equal(optedInClientBoot.registry.isClientAllowed('antigravity.link'), false);
    assert.equal(optedInClientBoot.registry.has('accounts_list'), false);
    assert.deepEqual(
        optedInClientBoot.registry.getHudActions({ isClientEdition: true }).map((a) => a.id),
        ['qr_to_sms']
    );

    // 6. Packaged suite OTA priority: shared/extensions/<id>/bridge-plugin.mjs overrides stale DMG extensions/<id>/bridge-plugin.mjs
    const packagedSuiteRoot = fs.mkdtempSync(path.join(tmpRoot, 'packaged-suite-'));
    try {
        const dmgExtFile = path.join(packagedSuiteRoot, 'extensions', 'account-vault', 'bridge-plugin.mjs');
        const otaExtFile = path.join(packagedSuiteRoot, 'shared', 'extensions', 'account-vault', 'bridge-plugin.mjs');
        const packagedDesktopDir = path.join(packagedSuiteRoot, 'desktop');
        fs.mkdirSync(path.dirname(dmgExtFile), { recursive: true });
        fs.mkdirSync(packagedDesktopDir, { recursive: true });
        fs.writeFileSync(
            dmgExtFile,
            'export default { id: "account-vault", source: "dmg", register(_ctx, reg) { reg.register("test.ext_origin", async () => "dmg"); } };\n',
            'utf8'
        );

        // Fresh DMG before OTA hot-patch falls back to suite/extensions/<id>/bridge-plugin.mjs
        const dmgLoaded = await H.loadBridgePluginById('account-vault', {
            repoRoot: packagedSuiteRoot,
            desktopDir: packagedDesktopDir
        });
        assert.equal(dmgLoaded.found, true);
        assert.equal(dmgLoaded.path, dmgExtFile);
        assert.equal(dmgLoaded.plugin?.source, 'dmg');

        // After OTA hot-patch installs shared/extensions/<id>/bridge-plugin.mjs, OTA copy wins
        fs.mkdirSync(path.dirname(otaExtFile), { recursive: true });
        fs.writeFileSync(
            otaExtFile,
            'export default { id: "account-vault", source: "ota", register(_ctx, reg) { reg.register("test.ext_origin", async () => "ota"); } };\n',
            'utf8'
        );
        const packagedCandidates = H.resolveBridgePluginCandidates('account-vault', {
            repoRoot: packagedSuiteRoot,
            desktopDir: packagedDesktopDir
        });
        assert.ok(
            packagedCandidates.indexOf(otaExtFile) >= 0 && packagedCandidates.indexOf(otaExtFile) < packagedCandidates.indexOf(dmgExtFile),
            `packaged suite must check shared/extensions before extensions (got: ${packagedCandidates.join(', ')})`
        );
        const otaLoaded = await H.loadBridgePluginById('account-vault', {
            repoRoot: packagedSuiteRoot,
            desktopDir: packagedDesktopDir
        });
        assert.equal(otaLoaded.found, true);
        assert.equal(otaLoaded.path, otaExtFile);
        assert.equal(otaLoaded.plugin?.source, 'ota');
    } finally {
        fs.rmSync(packagedSuiteRoot, { recursive: true, force: true });
    }

    // 7. Source repo layout (where fingerprint/ exists) still prioritizes repoRoot/extensions/<id>/bridge-plugin.mjs
    const sourceCandidates = H.resolveBridgePluginCandidates('account-vault', {
        repoRoot: REPO_ROOT,
        desktopDir: path.join(REPO_ROOT, 'fingerprint', 'desktop')
    });
    assert.equal(
        sourceCandidates[0],
        path.join(REPO_ROOT, 'extensions', 'account-vault', 'bridge-plugin.mjs'),
        'source git repo must prioritize <repoRoot>/extensions/<id>/bridge-plugin.mjs'
    );
});

test('server.mjs isolated processes enforce CAMOUFOX_DISABLED_EXTENSIONS and client-edition profile.verifyAccount blocking', async () => {
    // 1. Admin server with both extensions disabled via CAMOUFOX_DISABLED_EXTENSIONS
    const disabledSrv = await startIsolatedBridgeServer({
        env: {
            CAMOUFOX_EDITION: 'admin',
            CAMOUFOX_DISABLED_EXTENSIONS: 'account-vault,google-antigravity'
        }
    });
    try {
        for (const method of ['accounts_list', 'accounts_secret_reveal', 'profile.verifyAccount', 'antigravity.link']) {
            const res = await disabledSrv.callRpc(method, {});
            assert.equal(res.status, 501, `disabled extension method ${method} must return 501`);
            assert.equal(res.json.code, 'not_supported_local');
        }
    } finally {
        await disabledSrv.stop();
    }

    // 2. Default Client edition blocks profile.verifyAccount with 403 client_edition_rpc_forbidden
    const clientSrv = await startIsolatedBridgeServer({
        env: { CAMOUFOX_EDITION: 'client' }
    });
    try {
        const qrRes = await clientSrv.callRpc('profile.verifyAccount', { profileId: 'p1' });
        assert.equal(qrRes.status, 403);
        assert.equal(qrRes.json.code, 'client_edition_rpc_forbidden');

        const acctRes = await clientSrv.callRpc('accounts_list', {});
        assert.equal(acctRes.status, 403);
        assert.equal(acctRes.json.code, 'client_edition_rpc_forbidden');
    } finally {
        await clientSrv.stop();
    }
});

test('browser-hud.py declarative actions slot: actions: [] hides Google button, custom actions dispatch dynamically, legacy flag works', (t) => {
    const compileRes = spawnSync('python3', ['-m', 'py_compile', HUD_PATH], { encoding: 'utf8' });
    if (compileRes.error && compileRes.error.code === 'ENOENT') {
        t.skip('python3 is not available in this environment');
        return;
    }
    assert.equal(compileRes.status, 0, `py_compile failed: ${compileRes.stderr}`);

    const probe = `
import io, json, os, socket, sys, time, urllib.error
from types import SimpleNamespace as Obj

hud_path = sys.argv[1]
src = open(hud_path, encoding="utf-8").read()

# 1. Pure helper slice (same slice used by existing security/telemetry tests)
start = src.index("DEFAULT_QR_RPC_TIMEOUT")
end = src.index("class DraggableHudView")
ns = {"json": json, "os": os, "sys": sys}
exec(src[start:end], ns)

resolve_actions = ns["resolve_hud_actions"]
format_result = ns["format_custom_action_result"]
resolve_action_timeout = ns["resolve_action_rpc_timeout"]

# Empty actions: [] MUST NEVER render Google 转短信 button
assert resolve_actions({"pid": 1, "profile_id": "p1", "rpc_port": 17420, "actions": []}) == []

# Bare payload without actions and without legacy opt-in MUST NOT hardcode Google button
prev_legacy = os.environ.pop("CAMOUFOX_HUD_LEGACY_QR_ACTION", None)
try:
    assert resolve_actions({"pid": 1, "profile_id": "p1", "rpc_port": 17420}) == []
    assert resolve_actions({"pid": 1, "show_qr_btn": False}) == []

    # Legacy opt-in payload (without actions) preserves backward compatibility
    legacy = resolve_actions({"pid": 1, "show_qr_btn": True, "qr_rpc_timeout": 33})
    assert len(legacy) == 1
    assert legacy[0]["id"] == "qr_to_sms"
    assert legacy[0]["rpc_method"] == "profile.verifyAccount"
    assert legacy[0]["button_label"] == "📲 转短信"
    assert legacy[0]["timeout"] == 33.0

    # Explicit actions: [] overrides even legacy opt-in flags
    assert resolve_actions({"pid": 1, "show_qr_btn": True, "actions": []}) == []
finally:
    if prev_legacy is not None:
        os.environ["CAMOUFOX_HUD_LEGACY_QR_ACTION"] = prev_legacy

# Custom declarative actions + env timeout override + deduplication + disabled filtering
os.environ["CAMOUFOX_CUSTOM_ACTION_TIMEOUT"] = "19.5"
try:
    custom = resolve_actions({
        "pid": 1,
        "profile_id": "p-custom",
        "rpc_port": 17420,
        "actions": [
            {
                "id": "promo_check",
                "label": "风控体检",
                "icon": "🛡",
                "rpcMethod": "promo.checkRisk",
                "timeoutEnv": "CAMOUFOX_CUSTOM_ACTION_TIMEOUT",
                "defaultTimeoutSec": 25,
                "params": {"mode": "fast"},
                "tooltip": "检查风控状态",
            },
            {"id": "promo_check", "label": "重复忽略", "rpcMethod": "promo.dup"},
            {"id": "off_btn", "label": "关闭项", "rpcMethod": "promo.off", "enabled": False},
            {"id": "bad_btn", "label": "缺RPC"},
        ],
    })
finally:
    os.environ.pop("CAMOUFOX_CUSTOM_ACTION_TIMEOUT", None)

assert len(custom) == 1
assert custom[0]["id"] == "promo_check"
assert custom[0]["button_label"] == "🛡 风控体检"
assert custom[0]["rpc_method"] == "promo.checkRisk"
assert custom[0]["timeout"] == 19.5
assert custom[0]["params"] == {"mode": "fast"}

# Result formatting for generic custom actions vs qr_to_sms
assert format_result(custom[0], {"ok": True, "result": {"ok": True, "label": "✓ 风控正常", "detail": "评分 98"}}) == ("✓ 风控正常", "评分 98")
assert format_result(custom[0], {"ok": False, "message": "代理未就绪"}) == ("⚠ 代理未就绪", "代理未就绪")
qr_spec = resolve_actions({"actions": [{"id": "qr_to_sms", "label": "转短信", "icon": "📲", "rpcMethod": "profile.verifyAccount"}]})[0]
assert format_result(qr_spec, {"ok": True, "result": {"ok": False, "verdict": "environment-blocked", "hint": "换出口"}}) == ("⛔ 环境受限", "换出口")

# 2. Simulated HudController._trigger_custom_action dispatches custom RPC cleanly
ns2 = dict(
    AppKit=Obj(NSView=object),
    Foundation=Obj(NSObject=object),
    json=json,
    os=os,
    sys=sys,
    time=time,
    socket=socket,
    urllib=urllib,
    objc=Obj(python_method=lambda fn: fn),
    threading=Obj(Thread=lambda target, daemon: Obj(start=target)),
)
exec(src[src.index("DEFAULT_QR_RPC_TIMEOUT"):src.index("def main():")], ns2)
hud = ns2["HudController"]()
sent = []
tips = []
hud.rpc_port = 17420
hud.profile_id = "prof-promo-1"
hud._build_rpc_request = lambda port, method, params: (port, method, params)
hud._refresh_custom_action_btn = lambda _aid: None
hud.custom_action_states = {
    "promo_check": {
        "spec": custom[0],
        "btn": Obj(setToolTip_=tips.append),
        "busy": False,
        "started_at": 0.0,
        "flash_until": 0.0,
        "flash_text": "",
        "timeout": 19.5,
    }
}
hud._custom_action_ids = {0: "promo_check"}
def fake_open(req, timeout):
    assert timeout == 19.5
    sent.append(req)
    return io.BytesIO(json.dumps({"ok": True, "result": {"ok": True, "label": "✓ 风险极低", "detail": "纯净出口"}}).encode())
hud._loopback_opener = Obj(open=fake_open)
hud.performSelectorOnMainThread_withObject_waitUntilDone_ = lambda _sel, data, _wait: hud.onFinishCustomAction_(data)

hud.onCustomAction_(Obj(tag=lambda: 0))
assert sent == [(17420, "promo.checkRisk", {"mode": "fast", "profileId": "prof-promo-1"})], sent
assert hud.custom_action_states["promo_check"]["busy"] is False
assert hud.custom_action_states["promo_check"]["flash_text"] == "✓ 风险极低"
assert tips == ["纯净出口"], tips
print("OK")
`;

    const res = spawnSync('python3', ['-c', probe, HUD_PATH], { encoding: 'utf8' });
    assert.equal(res.status, 0, `browser-hud.py declarative action test failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
    assert.equal(res.stdout.trim(), 'OK');
});
