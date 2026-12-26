// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 1 P1.3 + P1.4 Test Suite:
//   - Unified CloudBrowserRuntime & LocalStreamNodeAdapter (StreamNodeAdapter contract)
//   - Zero farm/ and zero extensions/google-antigravity/ isolated cold start for vault-stream-runner.mjs & gateway.mjs
//   - Optional CloudRoutePlugin discovery (repo layout + flat shared/extensions layout + CAMOUFOX_DISABLED_EXTENSIONS)
//   - Static zero-violation audit for ops/cloud-server/**, fingerprint/shared/**, and extensions/google-antigravity/**
//
// SAFETY GUARANTEES (AGENTS.md):
//   - NEVER connects to or touches production PostgreSQL, /opt/camoufox-cloud, or ~/.local/state.
//   - All HTTP/Unix sockets bind strictly to 127.0.0.1 / os.tmpdir() and clean up in finally/after.

process.env.PING0_GATE = 'off';

import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
    allocateDisplaySlot,
    buildXvncArgs,
    createCloudBrowserRuntime,
    createLocalStreamNodeAdapter
} from '../ops/cloud-server/core/cloud-browser-runtime.mjs';
import * as streamManagerMod from '../ops/cloud-server/stream-manager.mjs';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';
import {
    CLOUD_PLUGIN_ID,
    createAntigravityCloudPlugin,
    normalizeProxyForCurl,
    redactAntigravitySecrets
} from '../extensions/google-antigravity/cloud-plugin.mjs';
import { scanDepBoundaries } from '../ops/scripts/dep-boundary-guard.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const trackedTempDirs = new Set();

function makeTempDir(prefix = 'cfx-p1-cloud-') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    trackedTempDirs.add(dir);
    return dir;
}

test.after(() => {
    for (const dir of [...trackedTempDirs]) {
        try {
            fs.rmSync(dir, { recursive: true, force: true });
        } catch {
            // best-effort
        }
        trackedTempDirs.delete(dir);
    }
});

function createFakeProcess() {
    const proc = new EventEmitter();
    proc.stderr = new EventEmitter();
    proc.exitCode = null;
    proc.signalCode = null;
    proc.signals = [];
    proc.kill = (sig = 'SIGTERM') => {
        proc.signals.push(sig);
        if (proc.exitCode === null && proc.signalCode === null) {
            proc.signalCode = sig;
            setImmediate(() => {
                proc.emit('exit', null, sig);
                proc.emit('close', null, sig);
            });
        }
        return true;
    };
    return proc;
}

function createFakeWs() {
    const ws = new EventEmitter();
    ws.readyState = 1;
    ws.sent = [];
    ws.closed = [];
    ws.send = (chunk) => {
        ws.sent.push(Buffer.from(chunk));
    };
    ws.close = (code, reason) => {
        ws.readyState = 3;
        ws.closed.push({ code, reason });
        ws.emit('close');
    };
    ws.terminate = () => {
        ws.readyState = 3;
        ws.emit('close');
    };
    return ws;
}

// ===========================================================================
// 1. Unified CloudBrowserRuntime & LocalStreamNodeAdapter (StreamNodeAdapter)
// ===========================================================================
test('CloudBrowserRuntime and LocalStreamNodeAdapter manage Xvnc/openbox, RFB attach, gracefulStop, and health', async () => {
    // stream-manager re-exports the shared runtime primitives with 100% identity
    assert.equal(streamManagerMod.allocateDisplaySlot, allocateDisplaySlot);
    assert.equal(streamManagerMod.buildXvncArgs, buildXvncArgs);
    assert.equal(streamManagerMod.createLocalStreamNodeAdapter, createLocalStreamNodeAdapter);

    const tmpRoot = makeTempDir('cfx-rt-node-');
    const workDir = path.join(tmpRoot, 'sess-rt-1');
    const sockPath = path.join(workDir, 'vnc.sock');

    // Start a real ephemeral Unix socket echo server acting as Xvnc RFB endpoint
    let rfbServer = null;
    const rfbServerSockets = new Set();
    const spawned = [];
    const gracefulStops = [];

    const runtime = createCloudBrowserRuntime({
        nodeId: 'test-node-01',
        displayStart: 60,
        displayEnd: 65,
        useUnixSocket: true,
        openboxSettleMs: 0,
        pathExistsImpl: () => false,
        spawnImpl: (cmd, args) => {
            const p = createFakeProcess();
            spawned.push({ cmd, args, proc: p });
            if (cmd === 'Xvnc') {
                const idx = args.indexOf('-rfbunixpath');
                const unixSock = idx >= 0 ? args[idx + 1] : sockPath;
                rfbServer = net.createServer((socket) => {
                    rfbServerSockets.add(socket);
                    socket.on('error', () => {});
                    socket.once('close', () => rfbServerSockets.delete(socket));
                    socket.write(Buffer.from('RFB 003.008\n'));
                    socket.on('data', (chunk) => {
                        if (!socket.destroyed && socket.writable) {
                            socket.write(chunk);
                        }
                    });
                });
                rfbServer.on('error', () => {});
                rfbServer.listen(unixSock);
            }
            return p;
        },
        launchBrowserImpl: async (ctx) => ({
            sessionId: ctx.sessionId,
            async gracefulStop(reason) {
                gracefulStops.push({ sessionId: ctx.sessionId, reason });
                return { stateSaved: true, revision: 42 };
            }
        })
    });

    const adapter = runtime.defaultAdapter;
    try {
        assert.equal(adapter.nodeId, 'test-node-01');
        const h0 = await adapter.getHealth();
        assert.equal(h0.nodeId, 'test-node-01');
        assert.equal(h0.activeSessions, 0);
        assert.equal(h0.maxSessions, 6);

        const sess = await adapter.startSession({
            sessionId: 'sess-rt-1',
            subjectId: 'acct-1',
            tenantId: 'tenant-demo',
            productId: 'cloud-baas',
            width: 1280,
            height: 800,
            clipboardMode: 'disabled',
            workDir
        });
        assert.equal(sess.display, ':60');
        assert.equal(sess.rfbUnixPath, sockPath);
        assert.equal(sess.tenantId, 'tenant-demo');
        assert.equal(sess.productId, 'cloud-baas');

        // Verify clipboardMode='disabled' sets -AcceptCutText=0 -SendCutText=0
        const xvncSpawn = spawned.find((s) => s.cmd === 'Xvnc');
        assert.ok(xvncSpawn);
        assert.ok(xvncSpawn.args.includes('-AcceptCutText=0'));
        assert.ok(xvncSpawn.args.includes('-SendCutText=0'));

        const h1 = await adapter.getHealth();
        assert.equal(h1.activeSessions, 1);

        // Attach WebSocket to RFB Unix socket and verify bidirectional byte bridge
        const fakeWs = createFakeWs();
        const attached = await adapter.attachRfbStream('sess-rt-1', fakeWs, { userId: 'u-1' });
        assert.equal(attached, true);

        await new Promise((r) => setTimeout(r, 40));
        assert.ok(fakeWs.sent.some((b) => b.toString('utf8').includes('RFB 003.008')));

        fakeWs.emit('message', Buffer.from('PING_RFB'));
        await new Promise((r) => setTimeout(r, 40));
        assert.ok(fakeWs.sent.some((b) => b.toString('utf8').includes('PING_RFB')));

        // Graceful stop returns revision, invokes browser.gracefulStop (never SIGKILL), terminates Xvnc/openbox, frees slot
        const stopRes = await adapter.stopSession('sess-rt-1', 'unit_test_stop');
        assert.equal(stopRes.stopped, true);
        assert.equal(stopRes.revision, 42);
        assert.deepEqual(gracefulStops, [{ sessionId: 'sess-rt-1', reason: 'unit_test_stop' }]);
        assert.equal(fakeWs.closed.length > 0, true);
        assert.equal(fs.existsSync(workDir), false, 'stopSession must delete isolated workDir');

        const h2 = await adapter.getHealth();
        assert.equal(h2.activeSessions, 0);
        assert.equal(await adapter.attachRfbStream('sess-rt-1', createFakeWs()), false);
    } finally {
        await adapter.shutdownAll();
        for (const sock of [...rfbServerSockets]) {
            try { sock.destroy(); } catch {}
        }
        rfbServerSockets.clear();
        if (rfbServer) {
            await new Promise((resolve) => rfbServer.close(resolve));
        }
    }
});

// ===========================================================================
// 2. Isolated Cold Start WITHOUT farm/ AND WITHOUT extensions/google-antigravity/
// ===========================================================================
test('isolated vault-stream-runner.mjs and gateway.mjs cold-start cleanly with zero farm/ and zero extensions/ directories', async () => {
    const isoRoot = makeTempDir('cfx-iso-cloud-');
    const cloudDir = path.join(isoRoot, 'cloud-server');
    const coreDir = path.join(cloudDir, 'core');
    const sharedDir = path.join(isoRoot, 'shared');
    const contractsDir = path.join(sharedDir, 'contracts');
    const l0CamoufoxDir = path.join(isoRoot, 'src', 'camoufox');
    fs.mkdirSync(coreDir, { recursive: true });
    fs.mkdirSync(contractsDir, { recursive: true });
    fs.mkdirSync(l0CamoufoxDir, { recursive: true });

    // Symlink node_modules so 'ws' resolves inside isolated temp root
    fs.symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(isoRoot, 'node_modules'));

    // Copy ONLY core cloud-server & pure shared/L0 files (ZERO farm/, ZERO extensions/, ZERO antigravity-eligibility)
    for (const f of [
        'gateway.mjs',
        'auth-db.mjs',
        'stream-manager.mjs',
        'vault-stream-runner.mjs',
        'account-vault-contract.mjs',
        'account-vault-crypto.mjs',
        'account-vault-routes.mjs',
        'updater.mjs'
    ]) {
        fs.copyFileSync(path.join(REPO_ROOT, 'ops', 'cloud-server', f), path.join(cloudDir, f));
    }
    fs.copyFileSync(
        path.join(REPO_ROOT, 'ops', 'cloud-server', 'core', 'cloud-browser-runtime.mjs'),
        path.join(coreDir, 'cloud-browser-runtime.mjs')
    );
    for (const f of ['zstd-duplex-dict.mjs', 'zstd-stream-sync.mjs']) {
        fs.copyFileSync(path.join(REPO_ROOT, 'fingerprint', 'shared', f), path.join(sharedDir, f));
    }
    fs.copyFileSync(
        path.join(REPO_ROOT, 'fingerprint', 'shared', 'contracts', 'account-vault-contract.mjs'),
        path.join(contractsDir, 'account-vault-contract.mjs')
    );
    if (fs.existsSync(path.join(REPO_ROOT, 'fingerprint', 'src', 'camoufox', 'profile-spec-v2.mjs'))) {
        fs.copyFileSync(
            path.join(REPO_ROOT, 'fingerprint', 'src', 'camoufox', 'profile-spec-v2.mjs'),
            path.join(l0CamoufoxDir, 'profile-spec-v2.mjs')
        );
    }

    assert.equal(fs.existsSync(path.join(isoRoot, 'farm')), false);
    assert.equal(fs.existsSync(path.join(isoRoot, 'extensions')), false);
    assert.equal(fs.existsSync(path.join(sharedDir, 'antigravity-eligibility.mjs')), false);

    // 2a. vault-stream-runner.mjs loads and operates without farm/
    const isoRunnerMod = await import(`${pathToFileURL(path.join(cloudDir, 'vault-stream-runner.mjs')).href}?t=${Date.now()}`);
    const tunnelsPath = path.join(isoRoot, 'custom-tunnels.json');
    fs.writeFileSync(tunnelsPath, JSON.stringify({ groups: { SN_TEST: { proxy: 'socks5://198.51.100.20:1080', ip: '198.51.100.20' } } }));
    const isoRunner = isoRunnerMod.createVaultStreamRunner({
        vaultStore: {},
        tunnelsRegistryPath: tunnelsPath,
        sessionWorkRoot: path.join(isoRoot, 'sessions'),
        heartbeatIntervalMs: 0,
        reaperIntervalMs: 0
    });
    assert.deepEqual(
        isoRunnerMod.resolveLockedViewportFromSpec({ immutable: { screen: { width: 1440, height: 900 } } }),
        { width: 1440, height: 900 }
    );
    await isoRunner.shutdownAll();

    // 2b. gateway.mjs loads and cold-starts cleanly without farm/ or extensions/
    const isoGatewayMod = await import(`${pathToFileURL(path.join(cloudDir, 'gateway.mjs')).href}?t=${Date.now()}`);
    const dataDir = path.join(isoRoot, 'data');
    const dbPath = path.join(dataDir, 'cloud.sqlite');
    const credsPath = path.join(dataDir, 'admin.json');

    const gateway = isoGatewayMod.createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        accountVaultStore: {
            getAntigravityRefreshContext: async () => {
                throw new Error('should not be reached when antigravity plugin is absent');
            }
        },
        streamManager: {
            getSession: () => null,
            listSessions: () => [],
            registerWsClient: () => true,
            disconnectUserSockets: () => {},
            startStreamSession: async () => ({}),
            stopStreamSession: async () => ({ stopped: true }),
            terminateUserSessions: async () => [],
            shutdownAll: async () => {}
        },
        backendRpc: async () => []
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;

    try {
        // /api/health returns 200 ok with zero plugins loaded
        const healthRes = await fetch(`${base}/api/health`);
        assert.equal(healthRes.status, 200);
        const health = await healthRes.json();
        assert.equal(health.ok, true);
        assert.deepEqual(health.plugins, []);

        // Login as admin and confirm Antigravity refresh degrades gracefully with 501 (never crashes)
        const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const loginRes = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify(ownerCreds)
        });
        assert.equal(loginRes.status, 200);
        const adminCookie = loginRes.headers.get('set-cookie').split(';')[0];

        const agRes = await fetch(`${base}/api/workspaces/accounts/acc-probe/antigravity/refresh`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: adminCookie },
            body: JSON.stringify({})
        });
        assert.equal(agRes.status, 501);
        const agBody = await agRes.json();
        assert.equal(agBody.code, 'antigravity_plugin_disabled');

        // Lightweight CloudRoutePlugin registration hook works dynamically
        const registered = gateway.registerCloudPlugin({
            id: 'demo-cloud-ext',
            mountPrefix: '/api/ext/demo',
            allowedModes: ['internal_knock', 'public_baas'],
            register(_ctx, router) {
                router.add('GET', '/api/ext/demo/ping', ({ res, sendJson }) => {
                    sendJson(res, 200, { ok: true, pong: 'demo-cloud-ext' });
                    return true;
                });
            }
        });
        assert.equal(registered, true);
        const pingRes = await fetch(`${base}/api/ext/demo/ping`);
        assert.equal(pingRes.status, 200);
        const pingJson = await pingRes.json();
        assert.equal(pingJson.pong, 'demo-cloud-ext');
    } finally {
        await gateway.close();
    }
});

// ===========================================================================
// 3. Antigravity Plugin Present vs Disabled & Flat shared/extensions Discovery
// ===========================================================================
test('google-antigravity cloud-plugin loads cleanly when enabled, degrades when disabled/cloud_only, and resolves from flat shared/extensions', async () => {
    // Old shared location MUST be deleted; new extensions location MUST exist
    assert.equal(
        fs.existsSync(path.join(REPO_ROOT, 'fingerprint', 'shared', 'antigravity-eligibility.mjs')),
        false,
        'fingerprint/shared/antigravity-eligibility.mjs must be deleted'
    );
    assert.equal(
        fs.existsSync(path.join(REPO_ROOT, 'extensions', 'google-antigravity', 'antigravity-eligibility.mjs')),
        true
    );
    assert.equal(
        fs.existsSync(path.join(REPO_ROOT, 'extensions', 'google-antigravity', 'cloud-plugin.mjs')),
        true
    );
    assert.equal(CLOUD_PLUGIN_ID, 'google-antigravity');
    assert.equal(
        normalizeProxyForCurl('socks5://u:p@203.0.113.10:1080', { requireProxy: true }),
        'socks5h://u:p@203.0.113.10:1080'
    );
    assert.equal(redactAntigravitySecrets('socks5://u:secret@1.2.3.4:1080').includes('secret'), false);

    const plugin = createAntigravityCloudPlugin();
    assert.equal(plugin.id, 'google-antigravity');
    assert.equal(plugin.mountPrefix, '/api/ext/antigravity');
    assert.deepEqual([...plugin.allowedModes], ['internal_knock']);

    // 3a. Default repo gateway loads google-antigravity plugin and serves /api/ext/antigravity/status
    const dirA = makeTempDir('cfx-p1-ag-on-');
    const gwEnabled = createCloudGateway({
        dbPath: path.join(dirA, 'cloud.sqlite'),
        credentialsFile: path.join(dirA, 'admin.json'),
        useTls: false,
        streamManager: {
            getSession: () => null,
            listSessions: () => [],
            registerWsClient: () => true,
            disconnectUserSockets: () => {},
            startStreamSession: async () => ({}),
            stopStreamSession: async () => ({ stopped: true }),
            terminateUserSessions: async () => [],
            shutdownAll: async () => {}
        },
        backendRpc: async () => []
    });
    await new Promise((resolve) => gwEnabled.server.listen(0, '127.0.0.1', resolve));
    const baseA = `http://127.0.0.1:${gwEnabled.server.address().port}`;
    try {
        const h = await (await fetch(`${baseA}/api/health`)).json();
        assert.ok(h.plugins.includes('google-antigravity'), `Expected google-antigravity in plugins: ${JSON.stringify(h.plugins)}`);
        const st = await fetch(`${baseA}/api/ext/antigravity/status`);
        assert.equal(st.status, 200);
        const stJson = await st.json();
        assert.equal(stJson.plugin, 'google-antigravity');
        assert.equal(stJson.enabled, true);
    } finally {
        await gwEnabled.close();
    }

    // 3b. CAMOUFOX_DISABLED_EXTENSIONS=google-antigravity disables plugin cleanly
    const prevDisabled = process.env.CAMOUFOX_DISABLED_EXTENSIONS;
    process.env.CAMOUFOX_DISABLED_EXTENSIONS = 'google-antigravity';
    const dirB = makeTempDir('cfx-p1-ag-off-');
    let gwDisabled = null;
    try {
        gwDisabled = createCloudGateway({
            dbPath: path.join(dirB, 'cloud.sqlite'),
            credentialsFile: path.join(dirB, 'admin.json'),
            useTls: false,
            streamManager: {
                getSession: () => null,
                listSessions: () => [],
                registerWsClient: () => true,
                disconnectUserSockets: () => {},
                startStreamSession: async () => ({}),
                stopStreamSession: async () => ({ stopped: true }),
                terminateUserSessions: async () => [],
                shutdownAll: async () => {}
            },
            backendRpc: async () => []
        });
        assert.equal(gwDisabled.getLoadedPlugins().includes('google-antigravity'), false);
    } finally {
        if (gwDisabled) await gwDisabled.close();
        if (prevDisabled === undefined) delete process.env.CAMOUFOX_DISABLED_EXTENSIONS;
        else process.env.CAMOUFOX_DISABLED_EXTENSIONS = prevDisabled;
    }

    // 3c. Flat release shared/extensions/<id>/cloud-plugin.mjs discovery works
    const dirC = makeTempDir('cfx-p1-flat-ext-');
    const flatSharedExtDir = path.join(dirC, 'shared', 'extensions', 'google-antigravity');
    fs.mkdirSync(flatSharedExtDir, { recursive: true });
    fs.copyFileSync(
        path.join(REPO_ROOT, 'extensions', 'google-antigravity', 'antigravity-eligibility.mjs'),
        path.join(flatSharedExtDir, 'antigravity-eligibility.mjs')
    );
    fs.copyFileSync(
        path.join(REPO_ROOT, 'extensions', 'google-antigravity', 'cloud-plugin.mjs'),
        path.join(flatSharedExtDir, 'cloud-plugin.mjs')
    );
    const gwFlat = createCloudGateway({
        dbPath: path.join(dirC, 'cloud.sqlite'),
        credentialsFile: path.join(dirC, 'admin.json'),
        useTls: false,
        pluginDirs: [path.join(dirC, 'shared', 'extensions')],
        streamManager: {
            getSession: () => null,
            listSessions: () => [],
            registerWsClient: () => true,
            disconnectUserSockets: () => {},
            startStreamSession: async () => ({}),
            stopStreamSession: async () => ({ stopped: true }),
            terminateUserSessions: async () => [],
            shutdownAll: async () => {}
        },
        backendRpc: async () => []
    });
    try {
        await gwFlat.ensureCloudPluginsReady();
        assert.ok(gwFlat.getLoadedPlugins().includes('google-antigravity'));
    } finally {
        await gwFlat.close();
    }
});

// ===========================================================================
// 4. Static Boundary Guard Verification for Cloud & Shared Layers
// ===========================================================================
test('ops/cloud-server/**, fingerprint/shared/**, and extensions/google-antigravity/** have zero dependency boundary violations', () => {
    const scan = scanDepBoundaries({ repoRoot: REPO_ROOT });
    const ownedViolations = scan.violations.filter((v) =>
        v.file.startsWith('ops/cloud-server/')
        || v.file.startsWith('fingerprint/shared/')
        || v.file.startsWith('extensions/google-antigravity/')
    );
    assert.deepEqual(
        ownedViolations,
        [],
        `Unexpected boundary violations in cloud/shared/antigravity: ${JSON.stringify(ownedViolations, null, 2)}`
    );
});
