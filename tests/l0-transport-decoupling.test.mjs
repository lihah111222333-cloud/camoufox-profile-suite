// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 1 P1.2 unit tests:
//   - 7 desktop/* thin shims have 100% export parity with fingerprint/src/transport/*
//   - Root 1+3 symlink src/transport -> ../fingerprint/src/transport
//   - Isolated cloud-bridge.mjs shim bundle respects sibling cloud-defaults.json
//   - farm/ has zero direct imports from fingerprint/desktop/
//   - L0 ProxyTransport facade (direct-proxy, netd-tunnel, provider registry)
//   - extensions/phone-edge-transport adapter implements ProxyTransport (`phone-edge`)
//   - publish-cloud-release.mjs & stage-resources.mjs include transport, contracts, desktop/core, and bundled extensions

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import * as l0Transport from '../fingerprint/src/transport/index.mjs';
import * as phoneEdgeExt from '../extensions/phone-edge-transport/index.mjs';
import {
    CLOUD_BUNDLED_EXTENSIONS,
    CLOUD_EXTENSIONS_CANONICAL_DIR,
    buildReleaseTarball,
    collectReleaseEntries,
    isCloudPatchPath
} from '../ops/scripts/publish-cloud-release.mjs';
import { verifyStagedEsmImports } from '../fingerprint/desktop/scripts/stage-resources.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const TRANSPORT_FILES = [
    'netd-bridge.mjs',
    'proxy-relay.mjs',
    'ip-reputation.mjs',
    'ping0-gate.mjs',
    'cloud-bridge.mjs',
    'edge-client.mjs',
    'account-vault-client.mjs'
];

function stripJsComments(source) {
    return String(source || '')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/(^|[^:\\])\/\/[^\n]*/g, '$1');
}

function walkCodeFiles(dir, acc = []) {
    if (!fs.existsSync(dir)) return acc;
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        if (ent.name === 'node_modules' || ent.name === 'state' || ent.name === '.git') continue;
        const full = path.join(dir, ent.name);
        if (ent.isDirectory()) {
            walkCodeFiles(full, acc);
        } else if (ent.isFile() && /\.(?:mjs|js|cjs)$/i.test(ent.name)) {
            acc.push(full);
        }
    }
    return acc;
}

test('all 7 desktop/* transport shims match fingerprint/src/transport/* exports 100% and src/transport symlink is valid', async () => {
    const symlinkPath = path.join(REPO_ROOT, 'src', 'transport');
    const lstat = fs.lstatSync(symlinkPath);
    assert.equal(lstat.isSymbolicLink(), true, 'src/transport must be a symlink');
    assert.equal(fs.readlinkSync(symlinkPath), '../fingerprint/src/transport');
    assert.equal(
        fs.realpathSync(symlinkPath),
        fs.realpathSync(path.join(REPO_ROOT, 'fingerprint', 'src', 'transport'))
    );

    for (const file of TRANSPORT_FILES) {
        const canonicalPath = path.join(REPO_ROOT, 'fingerprint', 'src', 'transport', file);
        const shimPath = path.join(REPO_ROOT, 'fingerprint', 'desktop', file);
        const viaSymlinkPath = path.join(REPO_ROOT, 'src', 'transport', file);

        assert.ok(fs.existsSync(canonicalPath), `missing L0 transport module: ${canonicalPath}`);
        assert.ok(fs.existsSync(shimPath), `missing desktop shim: ${shimPath}`);
        assert.ok(fs.existsSync(viaSymlinkPath), `missing symlink target: ${viaSymlinkPath}`);

        const canonicalMod = await import(pathToFileURL(canonicalPath).href);
        const shimMod = await import(pathToFileURL(shimPath).href);
        const symlinkMod = await import(pathToFileURL(fs.realpathSync(viaSymlinkPath)).href);

        const canonicalKeys = Object.keys(canonicalMod).sort();
        const shimKeys = Object.keys(shimMod).sort();
        const symlinkKeys = Object.keys(symlinkMod).sort();

        assert.ok(canonicalKeys.length > 0, `${file} must export at least one symbol`);
        assert.deepEqual(shimKeys, canonicalKeys, `${file}: desktop shim export keys must equal L0 transport export keys`);
        assert.deepEqual(symlinkKeys, canonicalKeys, `${file}: src/transport symlink export keys must equal L0 transport`);

        for (const key of canonicalKeys) {
            assert.strictEqual(
                shimMod[key],
                canonicalMod[key],
                `${file}: desktop shim export "${key}" must reference the exact L0 export`
            );
        }
    }
});

test('isolated desktop/cloud-bridge.mjs shim copy still discovers sibling cloud-defaults.json', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-cloud-bridge-shim-'));
    try {
        fs.copyFileSync(
            path.join(REPO_ROOT, 'fingerprint', 'desktop', 'cloud-bridge.mjs'),
            path.join(tmpDir, 'cloud-bridge.mjs')
        );
        fs.writeFileSync(
            path.join(tmpDir, 'cloud-defaults.json'),
            JSON.stringify({
                serverUrl: 'https://198.51.100.42:9443',
                tlsFingerprintSha256: 'AA:BB:CC:DD',
                knockToken: 'test-token-123'
            }),
            'utf8'
        );

        const mod = await import(`${pathToFileURL(path.join(tmpDir, 'cloud-bridge.mjs')).href}?isolated=1`);
        assert.equal(mod.DEFAULT_CLOUD_CONFIG.serverUrl, 'https://198.51.100.42:9443');
        assert.equal(mod.DEFAULT_CLOUD_CONFIG.tlsFingerprintSha256, 'AA:BB:CC:DD');
        assert.equal(mod.DEFAULT_CLOUD_CONFIG.knockToken, 'test-token-123');
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('farm/ contains zero direct imports from fingerprint/desktop/', () => {
    const farmDir = path.join(REPO_ROOT, 'farm');
    const files = walkCodeFiles(farmDir);
    assert.ok(files.length > 0, 'farm/ should contain source files');

    const importLikeRe = /(?:from\s+['"`][^'"`\n]*fingerprint\/desktop\/|import\s*\(\s*['"`][^'"`\n]*fingerprint\/desktop\/|require\s*\(\s*['"`][^'"`\n]*fingerprint\/desktop\/|['"`][^'"`\n]*fingerprint\/desktop\/[^'"`\n]*\.m?js['"`])/;
    const offenders = [];

    for (const file of files) {
        const clean = stripJsComments(fs.readFileSync(file, 'utf8'));
        if (importLikeRe.test(clean)) {
            offenders.push(path.relative(REPO_ROOT, file).replace(/\\/g, '/'));
        }
    }

    assert.deepEqual(
        offenders,
        [],
        `farm/ must not directly depend on fingerprint/desktop/; offending files: ${offenders.join(', ')}`
    );
});

test('L0 ProxyTransport facade supports direct-proxy, netd-tunnel, custom providers, and flat re-exports', async () => {
    assert.equal(l0Transport.TRANSPORT_KINDS.DIRECT_PROXY, 'direct-proxy');
    assert.equal(l0Transport.TRANSPORT_KINDS.NETD_TUNNEL, 'netd-tunnel');
    assert.equal(l0Transport.TRANSPORT_KINDS.PHONE_EDGE, 'phone-edge');
    assert.equal(typeof l0Transport.createEdgeClient, 'function');
    assert.equal(typeof l0Transport.createAccountVaultClient, 'function');
    assert.equal(typeof l0Transport.startProfileNetworkEngine, 'function');
    assert.equal(typeof l0Transport.startLocalProxyRelay, 'function');
    assert.equal(typeof l0Transport.checkIpReputation, 'function');
    assert.equal(typeof l0Transport.decodeKnockToken, 'function');
    assert.equal(typeof l0Transport.ping0Session, 'function');
    assert.ok(l0Transport.netdBridge && l0Transport.proxyRelay && l0Transport.edgeClient);

    // 1. direct-proxy transport lifecycle
    let preflightCalledWith = null;
    let purityCalledWith = null;
    const direct = l0Transport.createProxyTransport({
        kind: 'direct-proxy',
        preflightFn: async (proxy, timeoutMs) => {
            preflightCalledWith = { proxy, timeoutMs };
            return { ok: true, latencyMs: 12 };
        },
        checkReputationFn: async (opts) => {
            purityCalledWith = opts;
            return { ok: true, ip: opts.ip || '203.0.113.5', score: 98 };
        }
    });
    assert.equal(direct.kind, 'direct-proxy');
    const ep = await direct.prepareEndpoint({
        proxy: 'socks5://alice:secret@198.51.100.10:1080',
        preflight: true,
        exitIp: '203.0.113.5'
    });
    assert.equal(ep.kind, 'direct-proxy');
    assert.equal(ep.proxy.host, '198.51.100.10');
    assert.equal(ep.proxy.port, 1080);
    assert.equal(ep.proxy.username, 'alice');
    assert.equal(preflightCalledWith.proxy.host, '198.51.100.10');
    const report = await direct.probePurity(ep);
    assert.equal(report.ok, true);
    assert.equal(purityCalledWith.ip, '203.0.113.5');
    assert.equal(direct.listActiveEndpoints().length, 1);
    await direct.teardown(ep.endpointId);
    assert.equal(direct.listActiveEndpoints().length, 0);

    // 2. netd-tunnel transport lifecycle
    let stopped = false;
    const netd = l0Transport.createProxyTransport({
        kind: 'netd-tunnel',
        startEngineFn: async (profileId, proxy) => ({
            profileId,
            browserProxy: { type: 'socks5', host: '127.0.0.1', port: 41080 },
            upstream: proxy,
            stop: async () => { stopped = true; }
        }),
        checkReputationFn: async ({ proxy }) => ({ ok: true, proxyPort: proxy.port })
    });
    assert.equal(netd.kind, 'netd-tunnel');
    const netdEp = await netd.prepareEndpoint({
        profileId: 'prof-1',
        proxy: { type: 'socks5', host: '198.51.100.20', port: 2080 }
    });
    assert.equal(netdEp.proxy.port, 41080);
    const netdPurity = await netd.probePurity(netdEp.endpointId);
    assert.equal(netdPurity.proxyPort, 41080);
    await netd.teardown(netdEp.endpointId);
    assert.equal(stopped, true);
    assert.equal(netd.getActiveEndpoint(netdEp.endpointId), null);
});

test('extensions/phone-edge-transport implements ProxyTransport contract and plugs into L0 registry', async () => {
    assert.equal(phoneEdgeExt.EXTENSION_ID, 'phone-edge-transport');
    assert.equal(phoneEdgeExt.PHONE_EDGE_TRANSPORT_KIND, 'phone-edge');
    assert.equal(typeof phoneEdgeExt.createEdgeClient, 'function');
    assert.equal(typeof phoneEdgeExt.extractVerificationCode, 'function');
    assert.equal(typeof phoneEdgeExt.normalizeTunnelEgress, 'function');

    const closedSerials = [];
    const mockClient = {
        openTunnel: async (serial) => ({
            serial,
            listen_host: '127.0.0.1',
            listen_port: 31080,
            egress_ip: '198.51.100.77',
            egress_country: 'US',
            egress_isp: 'MockCarrier'
        }),
        closeTunnel: async (serial) => {
            closedSerials.push(serial);
        }
    };

    const transport = phoneEdgeExt.createPhoneEdgeTransport({
        client: mockClient,
        checkReputationFn: async ({ proxy, ip }) => ({ ok: true, proxyHost: proxy.host, proxyPort: proxy.port, ip })
    });
    assert.equal(transport.kind, 'phone-edge');
    assert.strictEqual(transport.getClient(), mockClient);

    const ep = await transport.prepareEndpoint({ serial: 'IPHONE-SN-01' });
    assert.equal(ep.kind, 'phone-edge');
    assert.equal(ep.deviceSerial, 'IPHONE-SN-01');
    assert.equal(ep.proxy.host, '127.0.0.1');
    assert.equal(ep.proxy.port, 31080);
    assert.equal(ep.exitIp, '198.51.100.77');

    const purity = await transport.probePurity(ep);
    assert.deepEqual(purity, { ok: true, proxyHost: '127.0.0.1', proxyPort: 31080, ip: '198.51.100.77' });

    await transport.teardown(ep.endpointId);
    assert.deepEqual(closedSerials, ['IPHONE-SN-01']);
    assert.equal(transport.listActiveEndpoints().length, 0);

    // Also verify scanner_entry shape parsed by normalizeTunnelEgress
    const scannerEp = await transport.prepareEndpoint({
        tunnel: {
            sn: 'SN-SCAN-02',
            scanner_entry: 'socks5h://scanner+SN-SCAN-02:pass123@relay.example.invalid:11001',
            exit_ip: '203.0.113.88'
        }
    });
    assert.equal(scannerEp.proxy.host, 'relay.example.invalid');
    assert.equal(scannerEp.proxy.port, 11001);
    assert.equal(scannerEp.proxy.username, 'scanner+SN-SCAN-02');
    assert.equal(scannerEp.proxy.password, 'pass123');
    assert.equal(scannerEp.exitIp, '203.0.113.88');
    await transport.teardown(scannerEp.endpointId);

    // Registration into L0 createProxyTransport factory
    phoneEdgeExt.registerPhoneEdgeTransport();
    try {
        assert.ok(l0Transport.listProxyTransportKinds().includes('phone-edge'));
        const viaFacade = l0Transport.createProxyTransport({ kind: 'phone-edge', client: mockClient });
        assert.equal(viaFacade.kind, 'phone-edge');
    } finally {
        l0Transport.unregisterProxyTransportProvider('phone-edge');
    }
});

test('publish-cloud-release and stage-resources include src/transport, shared/contracts, desktop/core, and bundled extensions', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-p12-pack-'));
    try {
        fs.mkdirSync(path.join(tmpRoot, 'ops', 'cloud-server', 'public'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'fingerprint', 'desktop', 'core'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'fingerprint', 'desktop', 'dist'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'fingerprint', 'src', 'camoufox'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'fingerprint', 'src', 'transport'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'fingerprint', 'src', 'utils'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'fingerprint', 'shared', 'contracts'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'extensions', 'google-antigravity'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'extensions', 'account-vault'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'src'), { recursive: true });

        fs.writeFileSync(path.join(tmpRoot, 'package.json'), JSON.stringify({ name: 'test', version: '1.0.0' }));
        fs.writeFileSync(path.join(tmpRoot, 'ops', 'cloud-server', 'gateway.mjs'), 'export const gw = 1;\n');
        fs.writeFileSync(path.join(tmpRoot, 'ops', 'cloud-server', 'public', 'index.html'), '<h1>ok</h1>\n');
        fs.writeFileSync(path.join(tmpRoot, 'fingerprint', 'desktop', 'package.json'), JSON.stringify({ version: '1.1.95' }));
        fs.writeFileSync(
            path.join(tmpRoot, 'fingerprint', 'desktop', 'server.mjs'),
            "import { createRpcRegistry } from './core/rpc-registry.mjs';\nexport const r = createRpcRegistry;\n"
        );
        fs.writeFileSync(path.join(tmpRoot, 'fingerprint', 'desktop', 'core', 'rpc-registry.mjs'), 'export function createRpcRegistry() {}\n');
        fs.writeFileSync(path.join(tmpRoot, 'fingerprint', 'desktop', 'dist', 'index.html'), '<div>ok</div>\n');
        fs.writeFileSync(path.join(tmpRoot, 'fingerprint', 'src', 'camoufox', 'client.js'), 'export const c = 1;\n');
        fs.writeFileSync(path.join(tmpRoot, 'fingerprint', 'src', 'utils', 'state-paths.js'), 'export const s = 1;\n');
        fs.writeFileSync(
            path.join(tmpRoot, 'fingerprint', 'src', 'transport', 'account-vault-client.mjs'),
            "import { VAULT_API_PREFIX } from '../../shared/contracts/account-vault-contract.mjs';\nexport const p = VAULT_API_PREFIX;\n"
        );
        fs.writeFileSync(
            path.join(tmpRoot, 'fingerprint', 'shared', 'contracts', 'account-vault-contract.mjs'),
            "export const VAULT_API_PREFIX = '/api/v1';\n"
        );
        fs.writeFileSync(
            path.join(tmpRoot, 'extensions', 'google-antigravity', 'antigravity-eligibility.mjs'),
            'export const ok = true;\n'
        );
        fs.writeFileSync(
            path.join(tmpRoot, 'extensions', 'google-antigravity', 'cloud-plugin.mjs'),
            "import { ok } from './antigravity-eligibility.mjs';\nexport const plugin = { id: 'google-antigravity', ok };\n"
        );
        fs.writeFileSync(
            path.join(tmpRoot, 'extensions', 'account-vault', 'bridge-plugin.mjs'),
            "export const plugin = { id: 'account-vault' };\n"
        );

        // 1+3 symlinks
        fs.symlinkSync('ops/cloud-server', path.join(tmpRoot, 'cloud-server'));
        fs.symlinkSync('fingerprint/desktop', path.join(tmpRoot, 'desktop'));
        fs.symlinkSync('fingerprint/shared', path.join(tmpRoot, 'shared'));
        fs.symlinkSync('../fingerprint/src/camoufox', path.join(tmpRoot, 'src', 'camoufox'));
        fs.symlinkSync('../fingerprint/src/transport', path.join(tmpRoot, 'src', 'transport'));
        fs.symlinkSync('../fingerprint/src/utils', path.join(tmpRoot, 'src', 'utils'));

        const entries = collectReleaseEntries(tmpRoot);
        const dsts = entries.map((e) => e.dst);

        assert.deepEqual(CLOUD_BUNDLED_EXTENSIONS, ['google-antigravity', 'account-vault']);
        assert.equal(CLOUD_EXTENSIONS_CANONICAL_DIR, 'shared/extensions');
        assert.ok(dsts.includes('desktop/core/rpc-registry.mjs'));
        assert.ok(dsts.includes('src/transport/account-vault-client.mjs'));
        assert.ok(dsts.includes('shared/contracts/account-vault-contract.mjs'));
        assert.ok(dsts.includes('shared/extensions/google-antigravity/cloud-plugin.mjs'));
        assert.ok(dsts.includes('shared/extensions/google-antigravity/antigravity-eligibility.mjs'));
        assert.ok(dsts.includes('shared/extensions/account-vault/bridge-plugin.mjs'));

        for (const dst of dsts) {
            assert.equal(isCloudPatchPath(dst), true, `release entry must be updater-allowlisted: ${dst}`);
        }

        const tarball = buildReleaseTarball(tmpRoot);
        assert.equal(tarball.version, '1.1.95');
        assert.ok(tarball.files.includes('src/transport/account-vault-client.mjs'));
        assert.ok(tarball.files.includes('shared/extensions/google-antigravity/cloud-plugin.mjs'));

        // Verify stage-resources.mjs includes transport, desktop/core, and extensions
        const stageSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'scripts', 'stage-resources.mjs'), 'utf8');
        assert.match(stageSrc, /src', 'transport'/);
        assert.match(stageSrc, /desktop', 'core'/);
        assert.match(stageSrc, /'google-antigravity', 'account-vault'/);

        // Verify verifyStagedEsmImports passes on staged flat layout with transport + contracts + extensions
        const stageDir = path.join(tmpRoot, 'staged-suite');
        fs.mkdirSync(path.join(stageDir, 'desktop', 'core'), { recursive: true });
        fs.mkdirSync(path.join(stageDir, 'src', 'transport'), { recursive: true });
        fs.mkdirSync(path.join(stageDir, 'shared', 'contracts'), { recursive: true });
        fs.mkdirSync(path.join(stageDir, 'extensions', 'google-antigravity'), { recursive: true });
        fs.writeFileSync(
            path.join(stageDir, 'desktop', 'server.mjs'),
            "import { createRpcRegistry } from './core/rpc-registry.mjs';\nexport const r = createRpcRegistry;\n"
        );
        fs.writeFileSync(path.join(stageDir, 'desktop', 'core', 'rpc-registry.mjs'), 'export function createRpcRegistry() {}\n');
        fs.writeFileSync(
            path.join(stageDir, 'src', 'transport', 'account-vault-client.mjs'),
            "import { VAULT_API_PREFIX } from '../../shared/contracts/account-vault-contract.mjs';\nexport const p = VAULT_API_PREFIX;\n"
        );
        fs.writeFileSync(path.join(stageDir, 'shared', 'contracts', 'account-vault-contract.mjs'), "export const VAULT_API_PREFIX = '/api/v1';\n");
        fs.writeFileSync(path.join(stageDir, 'extensions', 'google-antigravity', 'antigravity-eligibility.mjs'), 'export const ok = true;\n');
        fs.writeFileSync(
            path.join(stageDir, 'extensions', 'google-antigravity', 'cloud-plugin.mjs'),
            "import { ok } from './antigravity-eligibility.mjs';\nexport const plugin = { ok };\n"
        );
        assert.doesNotThrow(() => verifyStagedEsmImports(stageDir));
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});
