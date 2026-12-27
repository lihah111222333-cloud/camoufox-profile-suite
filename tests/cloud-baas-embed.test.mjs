// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 2 P2.1 Test Suite:
//   - Cloud BaaS S2S Session API (/api/cloud/v1/sessions, /ticket, /redeem, GET, DELETE)
//   - Single-use 60s launchTicket replay rejection & rotation invalidation
//   - Memory-only scopedToken session binding, cross-session rejection (403), WSS /ws/cloud-vnc/:id subprotocol auth
//   - Dynamic viewer.html CSP frame-ancestors without conflicting X-Frame-Options
//   - Graceful browser stop (AGENTS.md §5) + HMAC-SHA256 Webhook delivery + SSRF blocking
//   - Standalone cloud-baas-gateway.mjs & promo-gateway.mjs + extensions/promo-channel/cloud-plugin.mjs policy enforcement
//   - gateway.mjs public_baas mode isolation + internal_knock backward compatibility
//   - viewer.html, Nginx template, and dep-boundary-guard static security audits
//
// SAFETY GUARANTEES (AGENTS.md):
//   - All HTTP/WS/TCP servers bind strictly to 127.0.0.1 ephemeral ports and clean up in finally/after.
//   - NEVER connects to or touches production services, PostgreSQL, or ~/.local/state.

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import WebSocket from 'ws';

import {
    CLOUD_VNC_SUBPROTOCOL,
    buildViewerCspHeader,
    createCloudBaasSessionManager,
    isPrivateOrBlockedIp,
    redactProxyForSummary,
    validateWebhookUrl
} from '../ops/cloud-server/core/cloud-baas-sessions.mjs';
import { createLocalStreamNodeAdapter } from '../ops/cloud-server/core/cloud-browser-runtime.mjs';
import {
    createCloudBaasGateway,
    parseCloudBaasGatewayArgs
} from '../ops/cloud-server/cloud-baas-gateway.mjs';
import {
    createPromoGateway,
    parsePromoGatewayArgs
} from '../ops/cloud-server/promo-gateway.mjs';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';
import {
    CLOUD_PLUGIN_ID as PROMO_PLUGIN_ID,
    createPromoChannelCloudPlugin
} from '../extensions/promo-channel/cloud-plugin.mjs';
import { scanDepBoundaries } from '../ops/scripts/dep-boundary-guard.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const trackedTempDirs = new Set();

function makeTempDir(prefix = 'cfx-p21-baas-') {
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

async function startMockRfbServer() {
    const sockets = new Set();
    const server = net.createServer((sock) => {
        sockets.add(sock);
        sock.on('error', () => {});
        sock.once('close', () => sockets.delete(sock));
        sock.write(Buffer.from('RFB 003.008\n'));
        sock.on('data', (chunk) => {
            if (!sock.destroyed && sock.writable) {
                sock.write(chunk);
            }
        });
    });
    server.on('error', () => {});
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    return {
        port,
        async close() {
            for (const s of [...sockets]) {
                try { s.destroy(); } catch {}
            }
            sockets.clear();
            await new Promise((resolve) => server.close(() => resolve()));
        }
    };
}

async function startMockWebhookServer() {
    const received = [];
    const server = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            const rawBody = Buffer.concat(chunks).toString('utf8');
            let json = null;
            try { json = JSON.parse(rawBody); } catch {}
            received.push({
                method: req.method,
                url: req.url,
                headers: req.headers,
                rawBody,
                json
            });
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
        });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    return {
        url: `http://127.0.0.1:${port}/webhook/cloud-baas`,
        received,
        async close() {
            try { server.closeAllConnections?.(); } catch {}
            await new Promise((resolve) => server.close(() => resolve()));
        }
    };
}

function openWsWithSubprotocols(url, protocols, headers = {}) {
    return new Promise((resolve, reject) => {
        const ws = new WebSocket(url, protocols, { headers });
        const messages = [];
        let settled = false;

        ws.on('message', (data) => {
            messages.push(Buffer.from(data));
        });
        ws.once('open', () => {
            if (settled) return;
            settled = true;
            resolve({ ws, messages });
        });
        ws.once('unexpected-response', (_req, res) => {
            if (settled) return;
            settled = true;
            reject(Object.assign(new Error(`WS HTTP ${res.statusCode}`), { statusCode: res.statusCode }));
        });
        ws.once('error', (err) => {
            if (settled) return;
            settled = true;
            reject(err);
        });
    });
}

// ===========================================================================
// 1. Full Cloud BaaS E2E Protocol (S2S, 1-time Ticket, WSS, Cross-Session, Webhook)
// ===========================================================================
test('cloud-baas-gateway enforces S2S auth, 1-time ticket replay/rotation, scopedToken WSS RFB, dynamic CSP, force-kick 4003, and signed webhook', async () => {
    const rfbMock = await startMockRfbServer();
    const webhookMock = await startMockWebhookServer();
    const tmpData = makeTempDir('cfx-baas-e2e-');
    const gracefulStops = [];

    const tokenA = 'cfx_s2s_tenant_alpha_secret_001';
    const tokenB = 'cfx_s2s_tenant_beta_secret_002';
    const webhookSecret = 'whsec_test_cloud_baas_hmac_2026';

    const gw = createCloudBaasGateway({
        dataDir: tmpData,
        allowedFrameAncestors: 'https://taizi.example.com',
        allowPrivateWebhookHosts: true,
        webhookSecret,
        s2sTokens: {
            [tokenA]: {
                tenantId: 'tenant-alpha',
                allowedFrameAncestors: ['https://embed-alpha.example.com'],
                maxDurationSec: 1800,
                webhookSecret
            },
            [tokenB]: {
                tenantId: 'tenant-beta',
                maxDurationSec: 900
            }
        },
        sessionLauncher: async (spec) => ({
            endpoint: { host: '127.0.0.1', port: rfbMock.port },
            exitSummary: { proxy: 'socks5h://198.51.100.44:1080', country: 'US' },
            async gracefulStop(reason) {
                gracefulStops.push({ sessionId: spec.sessionId, reason });
                return { stateSaved: true, revision: 77 };
            }
        })
    });

    await gw.ensurePluginsReady();
    await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
    const port = gw.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const wsBase = `ws://127.0.0.1:${port}`;

    try {
        // 1a. Health endpoint reports public_baas / cloud_only / allowRawSecretReveal=false
        const healthRes = await fetch(`${base}/api/health`);
        assert.equal(healthRes.status, 200);
        const health = await healthRes.json();
        assert.equal(health.ok, true);
        assert.equal(health.product, 'cloud-baas');
        assert.equal(health.mode, 'public_baas');
        assert.equal(health.executionPolicy, 'cloud_only');
        assert.equal(health.allowRawSecretReveal, false);
        assert.equal(health.knockRequired, false);
        assert.deepEqual(health.plugins, []);

        // 1b. SSRF validator rejects loopback/private/metadata webhook URLs when allowPrivateHosts=false
        assert.throws(
            () => validateWebhookUrl('http://127.0.0.1:8080/hook', { allowPrivateHosts: false }),
            (err) => err.code === 'webhook_ssrf_blocked' && err.status === 403
        );
        assert.throws(
            () => validateWebhookUrl('http://169.254.169.254/latest/meta-data', { allowPrivateHosts: false }),
            (err) => err.code === 'webhook_ssrf_blocked' && err.status === 403
        );
        assert.throws(
            () => validateWebhookUrl('http://localhost:9999/hook', { allowPrivateHosts: false }),
            (err) => err.code === 'webhook_ssrf_blocked' && err.status === 403
        );
        assert.equal(
            validateWebhookUrl('https://callbacks.taizi.example.com/events', { allowPrivateHosts: false }),
            'https://callbacks.taizi.example.com/events'
        );

        // 1c. S2S auth, executionPolicy='cloud_only', and tenant isolation guards
        const unauthRes = await fetch(`${base}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ subjectId: 'acct-1' })
        });
        assert.equal(unauthRes.status, 401);

        const badPolicyRes = await fetch(`${base}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
            body: JSON.stringify({ tenantId: 'tenant-alpha', subjectId: 'acct-1', executionPolicy: 'local_sync' })
        });
        assert.equal(badPolicyRes.status, 403);
        assert.equal((await badPolicyRes.json()).code, 'cloud_only_policy');

        const crossTenantCreate = await fetch(`${base}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
            body: JSON.stringify({ tenantId: 'tenant-beta', subjectId: 'acct-1' })
        });
        assert.equal(crossTenantCreate.status, 403);
        assert.equal((await crossTenantCreate.json()).code, 'tenant_mismatch');

        // 1d. Create Session 1 (tenant-alpha) and Session 2 (tenant-beta)
        const create1Res = await fetch(`${base}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
            body: JSON.stringify({
                tenantId: 'tenant-alpha',
                subjectId: 'acct-alpha-01',
                operatorId: 'op-007',
                executionPolicy: 'cloud_only',
                embed: true,
                maxDurationSec: 600,
                webhookUrl: webhookMock.url
            })
        });
        assert.equal(create1Res.status, 201);
        const s1 = await create1Res.json();
        assert.equal(s1.ok, true);
        assert.ok(s1.sessionId);
        assert.ok(s1.launchTicket.startsWith('cfx_tkt_'));
        assert.ok(s1.viewerUrl.includes('/viewer.html?ticket='));
        assert.ok(s1.viewerUrl.includes('&embed=1'));

        const create2Res = await fetch(`${base}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenB}` },
            body: JSON.stringify({
                tenantId: 'tenant-beta',
                subjectId: 'acct-beta-02',
                operatorId: 'op-beta',
                executionPolicy: 'cloud_only'
            })
        });
        assert.equal(create2Res.status, 201);
        const s2 = await create2Res.json();

        // 1e. GET /viewer.html emits dynamic CSP frame-ancestors and OMITS X-Frame-Options
        const viewerRes = await fetch(`${base}${s1.viewerUrl}`);
        assert.equal(viewerRes.status, 200);
        const viewerCsp = viewerRes.headers.get('content-security-policy') || '';
        assert.ok(viewerCsp.includes("frame-ancestors 'self'"), `Missing frame-ancestors in CSP: ${viewerCsp}`);
        assert.ok(viewerCsp.includes('https://taizi.example.com'), `Missing global ancestor in CSP: ${viewerCsp}`);
        assert.ok(viewerCsp.includes('https://embed-alpha.example.com'), `Missing tenant ancestor in CSP: ${viewerCsp}`);
        assert.equal(viewerRes.headers.get('x-frame-options'), null, 'viewer.html must omit X-Frame-Options in embed/public_baas mode');
        assert.equal(viewerRes.headers.get('cache-control'), 'no-store');

        // 1f. Ticket rotation immediately invalidates previous launchTicket
        const rotateRes = await fetch(`${base}/api/cloud/v1/sessions/${encodeURIComponent(s1.sessionId)}/ticket`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
            body: JSON.stringify({ embed: true })
        });
        assert.equal(rotateRes.status, 200);
        const rotated = await rotateRes.json();
        assert.notEqual(rotated.launchTicket, s1.launchTicket);

        // Old superseded ticket MUST be rejected (410 ticket_invalidated)
        const oldRedeemRes = await fetch(`${base}/api/cloud/v1/sessions/redeem`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'Sec-Fetch-Site': 'cross-site' },
            body: JSON.stringify({ ticket: s1.launchTicket })
        });
        assert.equal(oldRedeemRes.status, 410);
        assert.equal((await oldRedeemRes.json()).code, 'ticket_invalidated');

        // 1g. Redeem rotated ticket (simulating cross-site iframe Origin + Sec-Fetch-Site: cross-site)
        const redeemRes = await fetch(`${base}/api/cloud/v1/sessions/redeem`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'Sec-Fetch-Site': 'cross-site' },
            body: JSON.stringify({ ticket: rotated.launchTicket })
        });
        assert.equal(redeemRes.status, 200);
        assert.equal(redeemRes.headers.get('cache-control'), 'no-store');
        const redeemed = await redeemRes.json();
        assert.equal(redeemed.ok, true);
        assert.ok(redeemed.scopedToken.startsWith('cfx_sc_'));
        assert.equal(redeemed.sessionId, s1.sessionId);
        assert.equal(redeemed.embed, true);
        assert.equal(redeemed.wsProtocol, CLOUD_VNC_SUBPROTOCOL);
        assert.ok(Array.isArray(redeemed.allowedFrameAncestors));
        assert.ok(redeemed.allowedFrameAncestors.includes('https://taizi.example.com'));
        assert.ok(redeemed.allowedFrameAncestors.includes('https://embed-alpha.example.com'));

        // 1h. Second redeem of same ticket MUST fail (410 ticket_already_used)
        const replayRes = await fetch(`${base}/api/cloud/v1/sessions/redeem`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify({ ticket: rotated.launchTicket })
        });
        assert.equal(replayRes.status, 410);
        assert.equal((await replayRes.json()).code, 'ticket_already_used');

        // 1i. Cross-session scopedToken MUST be rejected with 403 on GET, DELETE, and WSS
        const crossGet = await fetch(`${base}/api/cloud/v1/sessions/${encodeURIComponent(s2.sessionId)}`, {
            headers: { Authorization: `Bearer ${redeemed.scopedToken}` }
        });
        assert.equal(crossGet.status, 403);
        assert.equal((await crossGet.json()).code, 'scoped_token_session_mismatch');

        const crossDel = await fetch(`${base}/api/cloud/v1/sessions/${encodeURIComponent(s2.sessionId)}`, {
            method: 'DELETE',
            headers: { Authorization: `Bearer ${redeemed.scopedToken}` }
        });
        assert.equal(crossDel.status, 403);

        await assert.rejects(
            () => openWsWithSubprotocols(
                `${wsBase}/ws/cloud-vnc/${encodeURIComponent(s2.sessionId)}`,
                [CLOUD_VNC_SUBPROTOCOL, `bearer.${redeemed.scopedToken}`],
                { Origin: base, 'Sec-Fetch-Site': 'cross-site' }
            ),
            (err) => err.statusCode === 403
        );

        // Missing subprotocol auth on WSS MUST fail with 401
        await assert.rejects(
            () => openWsWithSubprotocols(
                `${wsBase}/ws/cloud-vnc/${encodeURIComponent(s1.sessionId)}`,
                [CLOUD_VNC_SUBPROTOCOL],
                { Origin: base }
            ),
            (err) => err.statusCode === 401
        );

        // 1j. Valid WSS /ws/cloud-vnc/:sessionId connection with Sec-WebSocket-Protocol: cfx-vnc-v1, bearer.<scopedToken>
        const { ws, messages } = await openWsWithSubprotocols(
            `${wsBase}/ws/cloud-vnc/${encodeURIComponent(s1.sessionId)}`,
            [CLOUD_VNC_SUBPROTOCOL, `bearer.${redeemed.scopedToken}`],
            { Origin: base, 'Sec-Fetch-Site': 'cross-site' }
        );
        assert.equal(ws.protocol, CLOUD_VNC_SUBPROTOCOL, 'Server must negotiate cfx-vnc-v1 without echoing bearer token');

        await new Promise((r) => setTimeout(r, 50));
        assert.ok(messages.some((m) => m.toString('utf8').includes('RFB 003.008')), 'Must receive RFB handshake');

        ws.send(Buffer.from('BAAS_PING_FRAME'));
        await new Promise((r) => setTimeout(r, 50));
        assert.ok(messages.some((m) => m.toString('utf8').includes('BAAS_PING_FRAME')), 'Must bridge client->RFB bytes');

        // 1k. GET /api/cloud/v1/sessions/:id with scopedToken reflects active viewer & redacted exitSummary
        const get1Res = await fetch(`${base}/api/cloud/v1/sessions/${encodeURIComponent(s1.sessionId)}`, {
            headers: { Authorization: `Bearer ${redeemed.scopedToken}` }
        });
        assert.equal(get1Res.status, 200);
        const get1 = await get1Res.json();
        assert.equal(get1.session.status, 'running');
        assert.equal(get1.session.viewers, 1);
        assert.equal(get1.session.exitSummary.country, 'US');

        // Cross-tenant S2S GET must return 403
        const crossS2sGet = await fetch(`${base}/api/cloud/v1/sessions/${encodeURIComponent(s1.sessionId)}`, {
            headers: { Authorization: `Bearer ${tokenB}` }
        });
        assert.equal(crossS2sGet.status, 403);

        // 1l. DELETE /api/cloud/v1/sessions/:id triggers WS close 4003, gracefulStop(), and HMAC Webhook
        const wsClosePromise = new Promise((resolve) => {
            ws.once('close', (code, reasonBuf) => resolve({ code, reason: reasonBuf.toString('utf8') }));
        });
        const del1Res = await fetch(`${base}/api/cloud/v1/sessions/${encodeURIComponent(s1.sessionId)}`, {
            method: 'DELETE',
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${redeemed.scopedToken}`
            },
            body: JSON.stringify({ reason: 'viewer_user_stop' })
        });
        assert.equal(del1Res.status, 200);
        const del1 = await del1Res.json();
        assert.equal(del1.status, 'stopped');
        assert.equal(del1.revision, 77);
        assert.equal(del1.webhookScheduled, true);

        const wsClosed = await wsClosePromise;
        assert.equal(wsClosed.code, 4003);
        assert.equal(wsClosed.reason, 'viewer_user_stop');
        assert.deepEqual(gracefulStops, [{ sessionId: s1.sessionId, reason: 'viewer_user_stop' }]);

        await gw.sessionManager.waitForPendingWebhooks();
        assert.equal(webhookMock.received.length, 1);
        const wh = webhookMock.received[0];
        assert.equal(wh.headers['x-camoufox-event'], 'session.stopped');
        assert.equal(wh.json.sessionId, s1.sessionId);
        assert.equal(wh.json.revision, 77);
        assert.equal(wh.json.reason, 'viewer_user_stop');
        const expectedSig = `sha256=${crypto
            .createHmac('sha256', webhookSecret)
            .update(`${wh.headers['x-camoufox-timestamp']}.${wh.rawBody}`)
            .digest('hex')}`;
        assert.equal(wh.headers['x-camoufox-signature-256'], expectedSig);

        // 1m. Force-kick closes Session 2 viewer WS with 4003
        const redeem2 = await (await fetch(`${base}/api/cloud/v1/sessions/redeem`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify({ ticket: s2.launchTicket })
        })).json();
        const { ws: ws2 } = await openWsWithSubprotocols(
            `${wsBase}/ws/cloud-vnc/${encodeURIComponent(s2.sessionId)}`,
            [CLOUD_VNC_SUBPROTOCOL, `bearer.${redeem2.scopedToken}`],
            { Origin: base }
        );
        const ws2Close = new Promise((resolve) => {
            ws2.once('close', (code, reasonBuf) => resolve({ code, reason: reasonBuf.toString('utf8') }));
        });
        assert.equal(gw.sessionManager.forceKickSession(s2.sessionId, 'operator_revoked'), true);
        const kicked = await ws2Close;
        assert.equal(kicked.code, 4003);
        assert.equal(kicked.reason, 'operator_revoked');
    } finally {
        await gw.close();
        await rfbMock.close();
        await webhookMock.close();
    }
});

// ===========================================================================
// 2. promo-gateway.mjs + extensions/promo-channel/cloud-plugin.mjs (Minimal Skeleton)
// ===========================================================================
test('promo-gateway loads minimal promo-channel plugin skeleton, exposes /api/ext/promo/health, serves pure webDist, and blocks disabled routes', async () => {
    const tmpDir = makeTempDir('cfx-promo-gw-');
    const webDistDir = path.join(tmpDir, 'public-app');
    fs.mkdirSync(webDistDir, { recursive: true });
    fs.writeFileSync(path.join(webDistDir, 'index.html'), '<!doctype html><title>Promo Web App</title><div id="root"></div>');

    const promoToken = 'cfx_s2s_promo_channel_01';
    const rfbMock = await startMockRfbServer();

    const gw = createPromoGateway({
        dataDir: path.join(tmpDir, 'data'),
        webDistDir,
        pluginDirs: [path.join(REPO_ROOT, 'extensions')],
        s2sTokens: {
            [promoToken]: { tenantId: 'promo-cn-east' }
        },
        sessionLauncher: async () => ({
            endpoint: { host: '127.0.0.1', port: rfbMock.port },
            async gracefulStop() { return { stateSaved: true }; }
        })
    });

    await gw.ensurePluginsReady();
    await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${gw.server.address().port}`;

    try {
        // 2a. Health & plugin check: promo-channel loaded, google-antigravity NOT loaded
        const health = await (await fetch(`${base}/api/health`)).json();
        assert.equal(health.ok, true);
        assert.equal(health.product, 'promo-cloud');
        assert.equal(health.mode, 'public_baas');
        assert.equal(health.executionPolicy, 'cloud_only');
        assert.equal(health.allowRawSecretReveal, false);
        assert.ok(health.plugins.includes(PROMO_PLUGIN_ID));
        assert.equal(health.plugins.includes('google-antigravity'), false);

        // 2b. Minimal plugin skeleton exposes /api/ext/promo/health (and no unsolicited /policy restriction endpoint)
        const pluginHealthRes = await fetch(`${base}/api/ext/promo/health`);
        assert.equal(pluginHealthRes.status, 200);
        const pluginHealth = await pluginHealthRes.json();
        assert.deepEqual(pluginHealth, {
            ok: true,
            plugin: PROMO_PLUGIN_ID,
            portalEnabled: true,
            vaultBridgeConfigured: false
        });

        const removedPolicyRes = await fetch(`${base}/api/ext/promo/policy`);
        assert.equal(removedPolicyRes.status, 404);

        // 2c. Session creation works cleanly as pure base without unsolicited watermark or clipboard restriction
        const sessRes = await fetch(`${base}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${promoToken}` },
            body: JSON.stringify({
                tenantId: 'promo-cn-east',
                subjectId: 'promo-acct-99',
                operatorId: 'promoter-88',
                maxDurationSec: 1800
            })
        });
        assert.equal(sessRes.status, 201);
        const sess = await sessRes.json();
        assert.equal(sess.ok, true);
        assert.equal(sess.executionPolicy, 'cloud_only');
        assert.equal(sess.watermarkText, undefined);
        assert.equal(sess.clipboardMode, undefined);

        // 2d. All disabled routes MUST return 404 (or 403)
        const disabledRoutes = [
            { method: 'GET', path: '/api/admin/users' },
            { method: 'POST', path: '/api/admin/update/upload' },
            { method: 'POST', path: '/api/sync/pull-profile' },
            { method: 'POST', path: '/api/workspaces/accounts/probe/local/pull' },
            { method: 'POST', path: '/api/v1/accounts/probe/reveal' }
        ];
        for (const probe of disabledRoutes) {
            const res = await fetch(`${base}${probe.path}`, {
                method: probe.method,
                headers: probe.method === 'POST' ? { 'Content-Type': 'application/json' } : {},
                body: probe.method === 'POST' ? '{}' : undefined
            });
            assert.ok(
                res.status === 404 || res.status === 403,
                `${probe.method} ${probe.path} returned ${res.status}, expected 403/404`
            );
        }

        // 2e. Root serves pure webDistDir/index.html with frame-ancestors 'none'
        const rootRes = await fetch(`${base}/`);
        assert.equal(rootRes.status, 200);
        const rootHtml = await rootRes.text();
        assert.ok(rootHtml.includes('Promo Web App'));
        assert.ok((rootRes.headers.get('content-security-policy') || '').includes("frame-ancestors 'none'"));

        // 2f. CLI arg parsers support all required flags
        const promoCli = parsePromoGatewayArgs([
            '--host', '127.0.0.1',
            '--port', '19451',
            '--data-dir', '/tmp/p-data',
            '--no-tls',
            '--web-dist', '/tmp/p-web',
            '--plugin-dir', '/tmp/p-ext'
        ]);
        assert.equal(promoCli.host, '127.0.0.1');
        assert.equal(promoCli.port, 19451);
        assert.equal(promoCli.noTls, true);
        assert.equal(promoCli.webDistDir, '/tmp/p-web');
        assert.equal(promoCli.pluginDirs.length, 1);

        const baasCli = parseCloudBaasGatewayArgs(['--port=19450', '--no-tls']);
        assert.equal(baasCli.port, 19450);
        assert.equal(baasCli.noTls, true);

        // Plugin factory contract verification
        const plugin = createPromoChannelCloudPlugin();
        assert.equal(plugin.id, 'promo-channel');
        assert.deepEqual([...plugin.allowedModes], ['public_baas']);
    } finally {
        await gw.close();
        await rfbMock.close();
    }
});

// ===========================================================================
// 3. gateway.mjs public_baas Mode Isolation & internal_knock Compatibility
// ===========================================================================
test('gateway.mjs supports mode=public_baas with dynamic viewer CSP while preserving default internal_knock behavior', async () => {
    const dirPublic = makeTempDir('cfx-gw-pub-');
    const dirInternal = makeTempDir('cfx-gw-int-');
    const s2sTok = 'cfx_s2s_gw_public_01';

    const noopStreams = {
        getSession: () => null,
        listSessions: () => [],
        registerWsClient: () => true,
        disconnectUserSockets: () => {},
        startStreamSession: async () => ({}),
        stopStreamSession: async () => ({ stopped: true }),
        terminateUserSessions: async () => [],
        shutdownAll: async () => {}
    };

    const gwPublic = createCloudGateway({
        dbPath: path.join(dirPublic, 'cloud.sqlite'),
        credentialsFile: path.join(dirPublic, 'admin.json'),
        useTls: false,
        mode: 'public_baas',
        productId: 'cloud-baas',
        allowedFrameAncestors: 'https://partner.example.com',
        s2sTokens: { [s2sTok]: { tenantId: 'partner-1' } },
        cloudBaasOptions: {
            sessionLauncher: async () => ({
                endpoint: { host: '127.0.0.1', port: 1 },
                async gracefulStop() { return { stateSaved: true }; }
            })
        },
        streamManager: noopStreams,
        backendRpc: async () => []
    });

    const gwInternal = createCloudGateway({
        dbPath: path.join(dirInternal, 'cloud.sqlite'),
        credentialsFile: path.join(dirInternal, 'admin.json'),
        useTls: false,
        streamManager: noopStreams,
        backendRpc: async () => []
    });

    await new Promise((resolve) => gwPublic.server.listen(0, '127.0.0.1', resolve));
    await new Promise((resolve) => gwInternal.server.listen(0, '127.0.0.1', resolve));
    const basePub = `http://127.0.0.1:${gwPublic.server.address().port}`;
    const baseInt = `http://127.0.0.1:${gwInternal.server.address().port}`;

    try {
        // public_baas health & disabled routes
        const pubHealth = await (await fetch(`${basePub}/api/health`)).json();
        assert.equal(pubHealth.ok, true);
        assert.equal(pubHealth.mode, 'public_baas');
        assert.equal(pubHealth.executionPolicy, 'cloud_only');
        assert.equal(pubHealth.allowRawSecretReveal, false);

        for (const p of ['/api/admin/users', '/api/sync/pull-profile', '/api/workspaces/accounts/a/local/pull', '/api/v1/accounts/a/reveal']) {
            const r = await fetch(`${basePub}${p}`);
            assert.equal(r.status, 404, `public_baas gateway must disable ${p}`);
        }

        // public_baas viewer.html dynamic CSP without X-Frame-Options
        const pubViewer = await fetch(`${basePub}/viewer.html`);
        assert.equal(pubViewer.status, 200);
        assert.ok((pubViewer.headers.get('content-security-policy') || '').includes('https://partner.example.com'));
        assert.equal(pubViewer.headers.get('x-frame-options'), null);

        // public_baas /api/cloud/v1/sessions works through gateway.mjs
        const createRes = await fetch(`${basePub}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${s2sTok}` },
            body: JSON.stringify({ tenantId: 'partner-1', subjectId: 'gw-acct-1' })
        });
        assert.equal(createRes.status, 201);

        // Default internal_knock preserves SAMEORIGIN X-Frame-Options and frame-ancestors 'self'
        const intViewer = await fetch(`${baseInt}/viewer.html`);
        assert.equal(intViewer.status, 200);
        assert.equal(intViewer.headers.get('x-frame-options'), 'SAMEORIGIN');
        assert.ok((intViewer.headers.get('content-security-policy') || '').includes("frame-ancestors 'self'"));

        // Default internal_knock still protects /novnc/* behind login cookie
        const intNovnc = await fetch(`${baseInt}/novnc/core/rfb.js`);
        assert.equal(intNovnc.status, 401);

        // buildViewerCspHeader rejects wildcards & injection characters
        const cspSafe = buildViewerCspHeader(['*', "https://ok.example.com", "https://bad.example.com; script-src *"]);
        assert.deepEqual(cspSafe.frameAncestors, ['https://ok.example.com']);
        assert.equal(cspSafe.omitXFrameOptions, true);
    } finally {
        await gwPublic.close();
        await gwInternal.close();
    }
});

// ===========================================================================
// 4. Static Security Audits: viewer.html, Nginx Template, Dep Boundary Guard
// ===========================================================================
test('viewer.html, cloud-baas Nginx template, and Phase 2 P2.1 code pass static security & boundary audits', () => {
    const viewerSrc = fs.readFileSync(path.join(REPO_ROOT, 'ops', 'cloud-server', 'public', 'viewer.html'), 'utf8');

    // Memory-only scopedToken guarantee: ZERO browser persistence APIs
    assert.equal(/\blocalStorage\b/.test(viewerSrc), false, 'viewer.html must never use localStorage');
    assert.equal(/\bsessionStorage\b/.test(viewerSrc), false, 'viewer.html must never use sessionStorage');
    assert.equal(/\bdocument\.cookie\b/.test(viewerSrc), false, 'viewer.html must never write document.cookie');

    // Zero G2 forbidden markers
    for (const marker of [
        '__TAURI__',
        '@tauri-apps',
        '127.0.0.1:17420',
        'Camoufox.app',
        'AdminGateLogin',
        '/api/admin/users',
        '/api/admin/update/upload',
        'farm/core'
    ]) {
        assert.equal(viewerSrc.includes(marker), false, `viewer.html must not contain forbidden marker: ${marker}`);
    }

    // Required Cloud BaaS & backward-compatibility capabilities (clean base, zero watermark/clipboard restrictions)
    for (const required of [
        'history.replaceState',
        '/api/cloud/v1/sessions/redeem',
        'cfx-vnc-v1',
        'bearer.',
        'cfx:ready',
        'cfx:connected',
        'cfx:disconnected',
        'cfx:stopped',
        'cfx:expired',
        '/ws/vault-vnc/',
        '/ws/vnc/'
    ]) {
        assert.ok(viewerSrc.includes(required), `viewer.html missing required feature: ${required}`);
    }
    assert.equal(viewerSrc.includes('watermarkLayer'), false, 'viewer.html must not contain removed watermarkLayer');
    assert.equal(viewerSrc.includes('to_remote_only'), false, 'viewer.html must not contain removed to_remote_only restriction');
    assert.ok(viewerSrc.includes('allowedFrameAncestors'), 'viewer.html must consume server allowedFrameAncestors');
    assert.ok(viewerSrc.includes('document.referrer'), 'viewer.html must match document.referrer against allowlist');
    assert.ok(viewerSrc.includes('resolvePostMessageTargetOrigins'), 'viewer.html must resolve strict targetOrigin(s)');
    assert.equal(/postMessage\([^)]*,\s*['"]\*['"]\s*\)/.test(viewerSrc), false, 'viewer.html must never blindly postMessage with wildcard "*"');

    // Nginx template audit
    const nginxPath = path.join(REPO_ROOT, 'ops', 'cloud-server', 'nginx', 'cloud-baas.conf.example');
    assert.equal(fs.existsSync(nginxPath), true);
    const nginxSrc = fs.readFileSync(nginxPath, 'utf8');
    for (const token of [
        'TLSv1.2 TLSv1.3',
        'X-Forwarded-For',
        'X-Forwarded-Proto',
        'proxy_set_header Upgrade',
        'proxy_read_timeout',
        'limit_req_zone',
        'location /api/cloud/v1/',
        'location /ws/cloud-vnc/',
        'location = /viewer.html',
        'return 404;'
    ]) {
        assert.ok(nginxSrc.includes(token), `Nginx template missing required directive: ${token}`);
    }

    // Dependency boundary guard: 0 violations in ops/cloud-server/** and extensions/promo-channel/**
    const scan = scanDepBoundaries({ repoRoot: REPO_ROOT });
    const ownedViolations = scan.violations.filter((v) =>
        v.file.startsWith('ops/cloud-server/')
        || v.file.startsWith('extensions/promo-channel/')
    );
    assert.deepEqual(
        ownedViolations,
        [],
        `Unexpected dependency boundary violations: ${JSON.stringify(ownedViolations, null, 2)}`
    );
});

// ===========================================================================
// 5. Audit Hardening Regressions (P0-1, P0-4, P1-4, P1-5, P2-3)
// ===========================================================================
test('P0-1/P0-4/P1-4/P1-5/P2-3: gateway default launcher + shared usedDisplays, webhook DNS/redirect/IPv6 SSRF, @ password redaction, mixed /novnc, and adapter forceKick RFB destroy', async () => {
    // P1-5: proxy password containing multiple raw '@' characters never leaks tail segment
    const redactedAt = redactProxyForSummary('socks5://alice:p@ss@word@198.51.100.10:1080');
    assert.equal(redactedAt, 'socks5://[REDACTED]@198.51.100.10:1080');
    assert.equal(redactedAt.includes('ss'), false);
    assert.equal(redactedAt.includes('word'), false);

    // P0-4: IPv6 SIIT (::ffff:0:0/96), 6to4 (2002::/16), site-local (fec0::/10), Teredo (2001:0000::/32) blocked
    for (const blockedIpv6 of [
        '::ffff:0:127.0.0.1',
        '::ffff:0:7f00:1',
        '2002:7f00:0001::1',
        'fec0::1',
        '2001:0000:4136:e378:8000:63bf:3fff:fdd2'
    ]) {
        assert.equal(isPrivateOrBlockedIp(blockedIpv6), true, `IPv6 ${blockedIpv6} must be blocked`);
        assert.throws(
            () => validateWebhookUrl(`https://[${blockedIpv6}]/hook`, { allowPrivateHosts: false }),
            (err) => err.code === 'webhook_ssrf_blocked' && err.status === 403
        );
    }
    assert.equal(isPrivateOrBlockedIp('2606:4700:4700::1111'), false, 'Public IPv6 must be allowed');

    // P0-4: DNS resolution returning private/IPv6-private IP aborts webhook before fetchImpl; public IP passes redirect:'error'
    const fetchCalls = [];
    const auditEvents = [];
    const dnsAnswers = new Map([
        ['rebind-v4.example.com', [{ address: '127.0.0.1', family: 4 }]],
        ['rebind-v6.example.com', [{ address: 'fec0::1', family: 6 }]],
        ['ok-public.example.com', [{ address: '93.184.216.34', family: 4 }]]
    ]);
    const ssrfTok = 'cfx_s2s_ssrf_test_01';
    const mgr = createCloudBaasSessionManager({
        s2sTokens: { [ssrfTok]: { tenantId: 't-ssrf' } },
        allowPrivateWebhookHosts: false,
        dnsLookupImpl: async (host) => dnsAnswers.get(host) || [],
        fetchImpl: async (url, init) => {
            fetchCalls.push({ url, init });
            return { ok: true, status: 200 };
        },
        onAudit: (ev) => auditEvents.push(ev),
        sessionLauncher: async () => ({
            endpoint: { host: '127.0.0.1', port: 1 },
            async gracefulStop() { return { stateSaved: false }; }
        })
    });

    const mockReq = (method, pathname, body, token) => {
        const chunks = body ? [Buffer.from(JSON.stringify(body))] : [];
        const listeners = {};
        const req = {
            method,
            url: pathname,
            headers: {
                host: '127.0.0.1:8450',
                'content-type': 'application/json',
                ...(token ? { authorization: `Bearer ${token}` } : {})
            },
            socket: { remoteAddress: '127.0.0.1' },
            on(ev, fn) {
                listeners[ev] = fn;
                if (ev === 'end') {
                    setImmediate(() => {
                        for (const c of chunks) listeners.data?.(c);
                        listeners.end?.();
                    });
                }
            }
        };
        let status = 0;
        let outBody = '';
        const res = {
            writeHead(s) { status = s; },
            end(b) { outBody = String(b || ''); }
        };
        return { req, res, getResult: () => ({ status, json: outBody ? JSON.parse(outBody) : null }) };
    };

    try {
        // Rebinding hostname -> private IPv4: fetchImpl must NOT be called
        const c1 = mockReq('POST', '/api/cloud/v1/sessions', {
            tenantId: 't-ssrf',
            webhookUrl: 'https://rebind-v4.example.com/hook'
        }, ssrfTok);
        await mgr.handleHttpRequest(c1.req, c1.res, new URL('http://127.0.0.1:8450/api/cloud/v1/sessions'));
        assert.equal(c1.getResult().status, 201);
        await mgr.stopSession(c1.getResult().json.sessionId, { reason: 'ssrf_check' });
        await mgr.waitForPendingWebhooks();
        assert.equal(fetchCalls.length, 0, 'DNS resolving to 127.0.0.1 must block fetchImpl');
        assert.ok(auditEvents.some((e) => e.action === 'cloud_baas.webhook.ssrf_blocked' && e.resolvedIp === '127.0.0.1'));

        // Rebinding hostname -> site-local IPv6: fetchImpl must NOT be called
        const c2 = mockReq('POST', '/api/cloud/v1/sessions', {
            tenantId: 't-ssrf',
            webhookUrl: 'https://rebind-v6.example.com/hook'
        }, ssrfTok);
        await mgr.handleHttpRequest(c2.req, c2.res, new URL('http://127.0.0.1:8450/api/cloud/v1/sessions'));
        await mgr.stopSession(c2.getResult().json.sessionId, { reason: 'ssrf_check_v6' });
        await mgr.waitForPendingWebhooks();
        assert.equal(fetchCalls.length, 0, 'DNS resolving to fec0::1 must block fetchImpl');

        // Public IP hostname -> fetchImpl invoked WITH redirect: 'error'
        const c3 = mockReq('POST', '/api/cloud/v1/sessions', {
            tenantId: 't-ssrf',
            webhookUrl: 'https://ok-public.example.com/hook'
        }, ssrfTok);
        await mgr.handleHttpRequest(c3.req, c3.res, new URL('http://127.0.0.1:8450/api/cloud/v1/sessions'));
        await mgr.stopSession(c3.getResult().json.sessionId, { reason: 'public_ok' });
        await mgr.waitForPendingWebhooks();
        assert.equal(fetchCalls.length, 1);
        assert.equal(fetchCalls[0].url, 'https://ok-public.example.com/hook');
        assert.equal(fetchCalls[0].init.redirect, 'error', 'Webhook fetch MUST set redirect:"error"');
    } finally {
        await mgr.close();
    }

    // P0-1 & P1-4: gateway.mjs wires default ephemeral launcher + shared usedDisplays, and serves /novnc/* in mixed mode
    const dirMix = makeTempDir('cfx-gw-mix-');
    const novncDir = path.join(dirMix, 'novnc');
    fs.mkdirSync(path.join(novncDir, 'core'), { recursive: true });
    fs.writeFileSync(path.join(novncDir, 'core', 'rfb.js'), 'export default class RFB {}');
    const gwMix = createCloudGateway({
        dbPath: path.join(dirMix, 'cloud.sqlite'),
        credentialsFile: path.join(dirMix, 'admin.json'),
        novncDir,
        useTls: false,
        mode: 'internal_knock',
        s2sTokens: { cfx_s2s_mix_01: { tenantId: 'mix-tenant' } },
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
    await new Promise((resolve) => gwMix.server.listen(0, '127.0.0.1', resolve));
    const baseMix = `http://127.0.0.1:${gwMix.server.address().port}`;
    try {
        assert.equal(gwMix.cloudBaasSessions.hasDefaultEphemeralLauncher, true, 'gateway.mjs must default to Camoufox ephemeral launcher');
        assert.ok(gwMix.cloudBaasSessions.usedDisplays instanceof Set, 'gateway.mjs must pass shared usedDisplays Set');

        // P1-4: mixed-mode gateway with cloudBaasSessions enabled serves /novnc/* without 401
        const novncRes = await fetch(`${baseMix}/novnc/core/rfb.js`);
        assert.equal(novncRes.status, 200, 'Mixed-mode gateway with cloudBaasSessions must serve /novnc/* without login cookie');
    } finally {
        await gwMix.close();
    }

    // P2-3: forceKickSession on a usedAdapter session immediately destroys the underlying RFB socket
    const rfbMock = await startMockRfbServer();
    let rfbDestroyed = false;
    const fakeAdapter = createLocalStreamNodeAdapter({
        useUnixSocket: false,
        openboxSettleMs: 0,
        pathExistsImpl: () => false,
        checkPortFreeImpl: async () => true,
        waitForEndpointImpl: async () => true,
        spawnImpl: () => ({ on: () => {}, once: () => {}, stderr: { on: () => {} }, exitCode: 0, signalCode: null, kill: () => {} }),
        connectRfbImpl: async () => {
            const s = net.createConnection({ host: '127.0.0.1', port: rfbMock.port });
            await new Promise((resolve) => s.once('connect', resolve));
            const origDestroy = s.destroy.bind(s);
            s.destroy = (...args) => {
                rfbDestroyed = true;
                return origDestroy(...args);
            };
            return s;
        }
    });
    const kickTok = 'cfx_s2s_kick_adapter_01';
    const gwKick = createCloudBaasGateway({
        dataDir: makeTempDir('cfx-kick-adp-'),
        streamNodeAdapter: fakeAdapter,
        s2sTokens: { [kickTok]: { tenantId: 't-kick' } }
    });
    await new Promise((resolve) => gwKick.server.listen(0, '127.0.0.1', resolve));
    const kickPort = gwKick.server.address().port;
    const kickBase = `http://127.0.0.1:${kickPort}`;
    try {
        const cr = await (await fetch(`${kickBase}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${kickTok}` },
            body: JSON.stringify({ tenantId: 't-kick', subjectId: 'kick-1' })
        })).json();
        const rd = await (await fetch(`${kickBase}/api/cloud/v1/sessions/redeem`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: kickBase },
            body: JSON.stringify({ ticket: cr.launchTicket })
        })).json();
        const { ws: kickWs } = await openWsWithSubprotocols(
            `ws://127.0.0.1:${kickPort}/ws/cloud-vnc/${encodeURIComponent(cr.sessionId)}`,
            [CLOUD_VNC_SUBPROTOCOL, `bearer.${rd.scopedToken}`],
            { Origin: kickBase }
        );
        await new Promise((r) => setTimeout(r, 40));
        const closedP = new Promise((resolve) => {
            kickWs.once('close', (code, reasonBuf) => resolve({ code, reason: reasonBuf.toString('utf8') }));
        });
        assert.equal(gwKick.sessionManager.forceKickSession(cr.sessionId, 'kick_rfb_now'), true);
        assert.equal(rfbDestroyed, true, 'forceKickSession must immediately destroy underlying RFB socket on usedAdapter session');
        const closeInfo = await closedP;
        assert.equal(closeInfo.code, 4003, 'Delayed terminate must preserve exact 4003 close code');
        assert.equal(closeInfo.reason, 'kick_rfb_now');
    } finally {
        await gwKick.close();
        await rfbMock.close();
    }
});
