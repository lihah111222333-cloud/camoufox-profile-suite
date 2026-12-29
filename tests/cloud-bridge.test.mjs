import test from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import http from 'node:http';
import net from 'node:net';
import {
    DEFAULT_CLOUD_CONFIG,
    OFFICIAL_CLOUD_GATEWAY_PINS,
    decodeKnockToken,
    normalizeCloudConfig,
    probeCloudHealth,
    proxyCloudHttpRequest,
    requestCloudGatewayJson,
    resolveCloudTlsPinForServer,
    sendCloudKnockSequence
} from '../desktop/cloud-bridge.mjs';

test('decodeKnockToken & normalizeCloudConfig parse base64url token and derive serverUrl', () => {
    const tokenObj = {
        host: '156.240.236.16',
        ports: [58806, 53848, 50710],
        secret: 'deadbeef12345678',
        url: 'https://156.240.236.16:8443'
    };
    const token = Buffer.from(JSON.stringify(tokenObj), 'utf8').toString('base64url');
    const decoded = decodeKnockToken(token);
    assert.deepEqual(decoded, tokenObj);

    const cfg = normalizeCloudConfig({ knockToken: token });
    assert.equal(cfg.serverUrl, 'https://156.240.236.16:8443');
    assert.equal(cfg.knockToken, token);
    assert.ok(DEFAULT_CLOUD_CONFIG.tlsFingerprintSha256.length > 32);
});

test('sendCloudKnockSequence delivers 3 signed UDP packets in order', async () => {
    const received = [];
    const socks = [];
    const ports = [];
    try {
        for (let i = 0; i < 3; i++) {
            const s = dgram.createSocket('udp4');
            await new Promise((resolve) => s.bind(0, '127.0.0.1', resolve));
            const p = s.address().port;
            s.on('message', (msg) => received.push({ port: p, text: msg.toString('utf8') }));
            socks.push(s);
            ports.push(p);
        }
        const res = await sendCloudKnockSequence({
            host: '127.0.0.1',
            ports,
            secret: 'test-secret-hex',
            delayMs: 20
        });
        assert.equal(res.ok, true);
        assert.equal(res.protocol, 'udp');
        await new Promise((r) => setTimeout(r, 80));
        assert.equal(received.length, 3);
        assert.equal(received[0].port, ports[0]);
        assert.ok(received[0].text.startsWith('v1:1:'));
        assert.equal(received[1].port, ports[1]);
        assert.ok(received[1].text.startsWith('v1:2:'));
        assert.equal(received[2].port, ports[2]);
        assert.ok(received[2].text.startsWith('v1:3:'));
    } finally {
        for (const s of socks) {
            try { s.close(); } catch {}
        }
    }
});

test('sendCloudKnockSequence prefers TCP and delivers 3 signed TCP knock lines in order', async () => {
    const received = [];
    const servers = [];
    const ports = [];
    try {
        for (let i = 0; i < 3; i++) {
            const srv = net.createServer((conn) => {
                const chunks = [];
                let done = false;
                const finish = () => {
                    if (done) return;
                    done = true;
                    received.push({ port: srv.address().port, text: Buffer.concat(chunks).toString('utf8').trim() });
                    conn.end();
                };
                conn.on('data', (c) => {
                    chunks.push(c);
                    if (c.includes(0x0a)) finish();
                });
                conn.on('end', finish);
            });
            await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
            servers.push(srv);
            ports.push(srv.address().port);
        }
        const res = await sendCloudKnockSequence({
            host: '127.0.0.1',
            ports,
            secret: 'test-secret-hex',
            delayMs: 20
        });
        assert.equal(res.ok, true);
        assert.equal(res.protocol, 'tcp');
        await new Promise((r) => setTimeout(r, 80));
        assert.equal(received.length, 3);
        assert.equal(received[0].port, ports[0]);
        assert.ok(received[0].text.startsWith('v1:1:'));
        assert.equal(received[1].port, ports[1]);
        assert.ok(received[1].text.startsWith('v1:2:'));
        assert.equal(received[2].port, ports[2]);
        assert.ok(received[2].text.startsWith('v1:3:'));
    } finally {
        for (const s of servers) {
            await new Promise((r) => { try { s.close(() => r()); } catch { r(); } });
        }
    }
});

test('proxyCloudHttpRequest rewrites HTML paths, Set-Cookie, and strips frame-ancestors none for embedded desktop console', async () => {
    const upstream = http.createServer((req, res) => {
        if (req.url === '/api/health') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, version: '1.1.2' }));
            return;
        }
        if (req.url === '/') {
            res.writeHead(200, {
                'Content-Type': 'text/html; charset=utf-8',
                'X-Frame-Options': 'SAMEORIGIN',
                'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
                'Set-Cookie': 'cfx_cloud_token=abc123; Path=/; HttpOnly; SameSite=Strict; Secure'
            });
            res.end(`<script>fetch('/api/auth/me'); import RFB from '/novnc/core/rfb.js'; const u = \`\${proto}//\${location.host}/ws/vnc/p1\`; const v1 = res.stream.viewerUrl; const v2 = res?.stream?.viewerUrl;</script>`);
            return;
        }
        res.writeHead(404);
        res.end('nope');
    });
    await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
    const upUrl = `http://127.0.0.1:${upstream.address().port}`;

    const proxySrv = http.createServer((req, res) => {
        proxyCloudHttpRequest(req, res, { serverUrl: upUrl, proxyPrefix: '/cloud-proxy' });
    });
    await new Promise((r) => proxySrv.listen(0, '127.0.0.1', r));
    const pxBase = `http://127.0.0.1:${proxySrv.address().port}`;

    try {
        const probe = await probeCloudHealth(upUrl);
        assert.equal(probe.ok, true);
        assert.equal(probe.health.version, '1.1.2');

        const res = await fetch(`${pxBase}/cloud-proxy/`);
        assert.equal(res.status, 200);
        assert.equal(res.headers.get('x-frame-options'), null);
        assert.match(res.headers.get('content-security-policy') || '', /frame-ancestors 'self'/);
        const cookie = res.headers.get('set-cookie') || '';
        assert.ok(!/;\s*Secure\b/i.test(cookie));
        assert.match(cookie, /Path=\/cloud-proxy/);
        const html = await res.text();
        assert.ok(html.includes("'/cloud-proxy/api/auth/me'"));
        assert.ok(html.includes("'/cloud-proxy/novnc/core/rfb.js'"));
        assert.ok(html.includes('/cloud-proxy/ws/vnc/p1'));
        assert.ok(!html.includes('const v1 = res.stream.viewerUrl;'));
        assert.ok(!html.includes('const v2 = res?.stream?.viewerUrl;'));
        assert.ok(html.includes("'/cloud-proxy' + res.stream.viewerUrl"));
    } finally {
        await new Promise((r) => proxySrv.close(r));
        await new Promise((r) => upstream.close(r));
    }
});

test('resolveCloudTlsPinForServer heals cross-node vpn1 pin to tp5 pin and preserves custom overrides', () => {
    const tp5Url = 'https://156.240.236.16:8443';
    const vpn1Url = 'https://156.238.245.223:9443';
    const tp5Pin = OFFICIAL_CLOUD_GATEWAY_PINS[tp5Url];
    assert.equal(OFFICIAL_CLOUD_GATEWAY_PINS[vpn1Url], undefined);
    const vpn1Pin = 'CC:'.repeat(31) + 'DD';
    const vpn1Bundled = { serverUrl: vpn1Url, tlsFingerprintSha256: vpn1Pin };

    // 1. vpn1 bundle switching to tp5 with stale vpn1 pin or empty pin -> resolves tp5 pin
    assert.equal(
        resolveCloudTlsPinForServer(tp5Url, vpn1Pin, { previousServerUrl: vpn1Url, previousPin: vpn1Pin, bundledDefaults: vpn1Bundled }),
        tp5Pin
    );
    assert.equal(
        resolveCloudTlsPinForServer(tp5Url, '', { previousServerUrl: vpn1Url, previousPin: vpn1Pin, bundledDefaults: vpn1Bundled }),
        tp5Pin
    );
    // 2. Poisoned saved state where serverUrl is already tp5 but pin is vpn1 -> self-heals to tp5 pin
    assert.equal(
        resolveCloudTlsPinForServer(tp5Url, vpn1Pin, { previousServerUrl: tp5Url, previousPin: vpn1Pin, bundledDefaults: vpn1Bundled }),
        tp5Pin
    );
    // 3. Explicit new custom pin on tp5 (e.g. future cert rotation) is preserved
    const rotatedPin = 'AA:'.repeat(31) + 'BB';
    assert.equal(
        resolveCloudTlsPinForServer(tp5Url, rotatedPin, { previousServerUrl: tp5Url, previousPin: tp5Pin, bundledDefaults: vpn1Bundled }),
        rotatedPin
    );
    // 4. Switching to third-party custom gateway clears foreign official pin without leaking
    assert.equal(
        resolveCloudTlsPinForServer('https://custom.example.org:8443', vpn1Pin, { previousServerUrl: vpn1Url, previousPin: vpn1Pin, bundledDefaults: vpn1Bundled }),
        ''
    );
});

test('Locked Admin Gate keeps cloud_save_config gated while cloud_knock persists tlsFingerprintSha256 via resolveAdminGateLoginCloudConfig', async () => {
    const fs = await import('node:fs');
    const serverSrc = fs.readFileSync(new URL('../fingerprint/desktop/server.mjs', import.meta.url), 'utf8');
    const match = serverSrc.match(/const ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS = new Set\(\[[\s\S]*?\]\)/);
    assert.ok(match, 'ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS definition found');
    assert.doesNotMatch(match[0], /'cloud_save_config'/);
    assert.match(match[0], /'cloud_knock'/);
    assert.match(serverSrc, /hasTlsPinParam\s*=\s*params\?\.tlsFingerprintSha256\s*!==\s*undefined/);
});

test('desktop server.mjs cold-boots cleanly and migrates legacy vpn1 desktop-state.json to tp5 without ReferenceError', async () => {
    const fs = await import('node:fs');
    const os = await import('node:os');
    const path = await import('node:path');
    const net = await import('node:net');
    const { spawn } = await import('node:child_process');
    const { fileURLToPath } = await import('node:url');

    const tmpStateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-vpn1-boot-mig-'));
    const freePort = await new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.listen(0, '127.0.0.1', () => {
            const p = srv.address().port;
            srv.close(() => resolve(p));
        });
        srv.on('error', reject);
    });
    fs.writeFileSync(
        path.join(tmpStateDir, 'desktop-state.json'),
        JSON.stringify({
            cloudConfig: {
                serverUrl: 'https://156.238.245.223:9443',
                serverUrlUserSet: true,
                knockToken: '',
                tlsFingerprintSha256: 'CC:'.repeat(31) + 'DD'
            },
            adminGateSession: {
                username: 'legacy_admin',
                role: 'admin',
                serverUrl: 'https://156.238.245.223:9443',
                expiresAt: Date.now() + 3600_000
            }
        }, null, 2),
        'utf8'
    );

    const serverScript = fileURLToPath(new URL('../fingerprint/desktop/server.mjs', import.meta.url));
    const child = spawn(process.execPath, [serverScript], {
        env: {
            ...process.env,
            CAMOUFOX_STUDIO_FORCE_LISTEN: '1',
            STUDIO_INTERNAL_TOKEN: '',
            CAMOUFOX_UI_HOST: '127.0.0.1',
            CAMOUFOX_UI_PORT: String(freePort),
            CAMOUFOX_UI_DESKTOP: '1',
            CAMOUFOX_ADMIN_GATE: '1',
            CAMOUFOX_ADMIN_GATE_ENFORCE: '1',
            CAMOUFOX_TELEMETRY_DISABLED: '1',
            GMAIL_CREATOR_STATE_DIR: tmpStateDir
        },
        stdio: ['ignore', 'pipe', 'pipe']
    });

    let stderrText = '';
    let lastHttpDiag = '';
    child.stderr.on('data', (c) => { stderrText += c.toString('utf8'); });

    try {
        let ready = false;
        for (let i = 0; i < 60; i += 1) {
            try {
                const r = await fetch(`http://127.0.0.1:${freePort}/rpc`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        Origin: `http://127.0.0.1:${freePort}`,
                        Referer: `http://127.0.0.1:${freePort}/`
                    },
                    body: JSON.stringify({ method: 'shell_state', params: {} })
                });
                if (r.status === 200) {
                    const body = await r.json();
                    assert.equal(body.error, undefined, `shell_state returned error: ${JSON.stringify(body)} | stderr: ${stderrText}`);
                    assert.equal(body.result.admin_gate_server_url, 'https://156.240.236.16:8443');
                    assert.equal(body.result.admin_gate_unlocked, false, 'legacy vpn1 adminGateSession must be cleared');
                    ready = true;
                    break;
                }
                lastHttpDiag = `HTTP ${r.status}: ${await r.text()}`;
            } catch (e) {
                lastHttpDiag = e?.message || String(e);
            }
            await new Promise((r) => setTimeout(r, 150));
        }
        assert.ok(ready, `server.mjs failed to respond 200 on shell_state (${lastHttpDiag}); stderr=${stderrText}`);

        const migrated = JSON.parse(fs.readFileSync(path.join(tmpStateDir, 'desktop-state.json'), 'utf8'));
        assert.equal(migrated.vpn1ToTp5DefaultMigrated, true);
        assert.equal(migrated.cloudConfig.serverUrl, 'https://156.240.236.16:8443');
        assert.equal(migrated.adminGateSession, null);
    } finally {
        child.kill('SIGTERM');
        await new Promise((r) => child.once('exit', r));
        fs.rmSync(tmpStateDir, { recursive: true, force: true });
    }
});
