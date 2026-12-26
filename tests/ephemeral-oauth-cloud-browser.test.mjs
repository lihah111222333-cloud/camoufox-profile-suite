// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 3 P3.1 Test Suite:
//   - Ephemeral & persistent visual Camoufox launcher (startUrl direct navigation, 0o700 temp profile, burn-on-close, optional promote)
//   - OAuth callback URL matching (urlPattern / redirectHosts / loopbackPorts) & payload extraction
//   - Cloud BaaS ephemeral OAuth E2E: startUrl validation, proxy password redaction, callback.captured HMAC Webhook,
//     autoCloseOnCallback gracefulStop + session.stopped Webhook, scopedToken redacted summary vs S2S full code/params
//   - PG migration 006-generic-tenant-payload.sql idempotency & account-vault-store.mjs v4/v5/v6 compatibility
//   - viewer.html ephemeral/OAuth contract & dep-boundary-guard --strict 0 violations
//
// SAFETY GUARANTEES (AGENTS.md):
//   - All HTTP/WS/TCP servers bind strictly to 127.0.0.1 ephemeral ports and clean up in finally/after.
//   - NEVER connects to or touches production PostgreSQL, /opt/camoufox-cloud, or ~/.local/state.

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import WebSocket from 'ws';

import {
    RFB_WS_HIGH_WATERMARK,
    createCamoufoxEphemeralLauncher,
    createLocalStreamNodeAdapter,
    extractCallbackPayload,
    matchCallbackUrl
} from '../ops/cloud-server/core/cloud-browser-runtime.mjs';
import { CLOUD_VNC_SUBPROTOCOL } from '../ops/cloud-server/core/cloud-baas-sessions.mjs';
import { createCloudBaasGateway } from '../ops/cloud-server/cloud-baas-gateway.mjs';
import {
    VAULT_MIGRATION_FILES,
    createAccountVaultStore
} from '../ops/cloud-server/account-vault-store.mjs';
import { generateKekRing } from '../ops/cloud-server/account-vault-crypto.mjs';
import { createAccountVaultBlobStore } from '../ops/cloud-server/account-vault-blobs.mjs';
import { scanDepBoundaries } from '../ops/scripts/dep-boundary-guard.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const trackedTempDirs = new Set();

function makeTempDir(prefix = 'cfx-p31-eph-') {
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

async function getFreeTcpPort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const port = srv.address().port;
            srv.close(() => resolve(port));
        });
    });
}

async function startMockRfbServer() {
    const sockets = new Set();
    const server = net.createServer((sock) => {
        sockets.add(sock);
        sock.on('error', () => {});
        sock.once('close', () => sockets.delete(sock));
        sock.write(Buffer.from('RFB 003.008\n'));
        sock.on('data', (chunk) => {
            if (!sock.destroyed && sock.writable) sock.write(chunk);
        });
    });
    server.on('error', () => {});
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
        port: server.address().port,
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
                headers: req.headers,
                rawBody,
                json
            });
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
        });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
        url: `http://127.0.0.1:${server.address().port}/webhooks/oauth`,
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
        let settled = false;
        ws.once('open', () => {
            if (settled) return;
            settled = true;
            resolve(ws);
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
// 1. matchCallbackUrl, extractCallbackPayload & createCamoufoxEphemeralLauncher
// ===========================================================================
test('matchCallbackUrl, extractCallbackPayload, and createCamoufoxEphemeralLauncher capture OAuth callbacks and burn ephemeral dirs on gracefulStop', async () => {
    // 1a. URL matching matrix
    assert.equal(
        matchCallbackUrl('https://taizi.example.com/oauth/callback?code=abc&state=s1', {
            urlPattern: 'https://taizi.example.com/oauth/callback*'
        }),
        true
    );
    assert.equal(
        matchCallbackUrl('https://accounts.google.com/o/oauth2/v2/auth?client_id=123', {
            urlPattern: 'https://taizi.example.com/oauth/callback*'
        }),
        false
    );
    assert.equal(
        matchCallbackUrl('https://cb.partner.example.com/auth/done?code=xyz', {
            redirectHosts: ['cb.partner.example.com']
        }),
        true
    );
    assert.equal(
        matchCallbackUrl('https://evil.example.com/auth/done?code=xyz', {
            redirectHosts: ['cb.partner.example.com']
        }),
        false
    );
    assert.equal(
        matchCallbackUrl('http://127.0.0.1:51121/oauth-callback?code=loop1&state=st2', {
            loopbackPorts: [51121]
        }),
        true
    );
    assert.equal(
        matchCallbackUrl('http://127.0.0.1:51122/oauth-callback?code=loop1', {
            loopbackPorts: [51121]
        }),
        false
    );
    assert.equal(matchCallbackUrl('javascript:alert(1)', { urlPattern: '*' }), false);

    // 1b. Payload extraction (query + hash fragment)
    const extracted = extractCallbackPayload('https://cb.example.com/oauth/done?code=CODE_123&state=ST_456&scope=email#extra=1');
    assert.equal(extracted.origin, 'https://cb.example.com');
    assert.equal(extracted.pathname, '/oauth/done');
    assert.equal(extracted.code, 'CODE_123');
    assert.equal(extracted.state, 'ST_456');
    assert.equal(extracted.error, null);
    assert.equal(extracted.params.scope, 'email');
    assert.equal(extracted.params.extra, '1');
    assert.ok(extracted.capturedAt);

    // 1c. Ephemeral launcher: isolated 0o700 dir, startUrl goto, Playwright framenavigated capture, promoteOnClose, burn-on-close
    const tmpBase = makeTempDir('cfx-eph-launcher-');
    const navCalls = [];
    const engineLaunches = [];
    const gracefulStops = [];
    const capturedEvents = [];
    const promotedRecords = [];

    const fakePage = new EventEmitter();
    fakePage.url = () => 'https://accounts.google.com/o/oauth2/v2/auth';
    fakePage.goto = async (url) => {
        navCalls.push(url);
    };
    const fakePlaywrightCtx = new EventEmitter();
    fakePlaywrightCtx.pages = () => [fakePage];

    const fakeEngine = {
        async launch(spec, opts) {
            engineLaunches.push({ spec, opts });
            // Simulate profile files written inside ephemeral profilesDir
            fs.writeFileSync(path.join(opts.profilesDir, 'storage-state.json'), '{"cookies":[]}');
            return {
                profileId: spec.profileId,
                specHash: 'sha256-test-spec',
                getPlaywrightContext: () => fakePlaywrightCtx,
                async gracefulStop(reason) {
                    gracefulStops.push(reason);
                    return { stateSaved: true, revision: 9 };
                }
            };
        }
    };

    const launcher = createCamoufoxEphemeralLauncher({
        sessionEngine: fakeEngine,
        tmpRoot: tmpBase,
        onCallbackCaptured: (payload) => capturedEvents.push(payload),
        onPromoteSnapshot: async (info) => {
            assert.equal(fs.existsSync(info.profileDir), true, 'ephemeral profileDir must still exist during onPromoteSnapshot');
            promotedRecords.push(info);
            return { revision: 12 };
        }
    });

    const handle = await launcher({
        sessionId: 'sess-eph-01',
        sessionMode: 'ephemeral',
        startUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=demo',
        proxy: 'socks5h://user_x:SUPER@SECRET@PW@198.51.100.10:1080',
        fingerprintPreset: { os: 'windows', country: 'US', locale: 'en-US', timezone: 'America/New_York' },
        captureCallback: {
            urlPattern: 'https://taizi.example.com/oauth/cb*',
            autoCloseOnCallback: true
        },
        promoteOnClose: true
    });

    assert.equal(handle.sessionMode, 'ephemeral');
    assert.ok(handle.ephemeralRoot && fs.existsSync(handle.ephemeralRoot));
    assert.equal(fs.statSync(handle.ephemeralRoot).mode & 0o777, 0o700);
    assert.deepEqual(navCalls, ['https://accounts.google.com/o/oauth2/v2/auth?client_id=demo']);
    assert.equal(engineLaunches.length, 1);
    assert.equal(engineLaunches[0].spec.options.country, 'US');
    // P1-1: timezone maps to client.js timezoneId; P2-2: proxy launch forces geoip:false
    assert.equal(engineLaunches[0].spec.options.timezoneId, 'America/New_York');
    assert.equal(engineLaunches[0].spec.options.timezone, undefined);
    assert.equal(engineLaunches[0].spec.options.geoip, false);
    // P1-5: proxy password containing '@' must NEVER leak any segment in exitSummary
    assert.equal(JSON.stringify(handle.exitSummary).includes('SUPER'), false);
    assert.equal(JSON.stringify(handle.exitSummary).includes('SECRET'), false);
    assert.equal(JSON.stringify(handle.exitSummary).includes('PW'), false);
    assert.equal(handle.exitSummary.proxy, 'socks5h://[REDACTED]@198.51.100.10:1080');

    // Trigger Playwright framenavigated to matching OAuth callback URL (duplicate ignored)
    fakePage.emit('framenavigated', { url: () => 'https://taizi.example.com/oauth/cb?code=OAUTH_CODE_777&state=ST_888' });
    fakePage.emit('framenavigated', { url: () => 'https://taizi.example.com/oauth/cb?code=SECOND_IGNORED&state=ST_999' });
    assert.equal(capturedEvents.length, 1);
    assert.equal(capturedEvents[0].code, 'OAUTH_CODE_777');
    assert.equal(capturedEvents[0].state, 'ST_888');
    assert.equal(capturedEvents[0].autoCloseOnCallback, true);

    const stopRes = await handle.gracefulStop('oauth_callback_captured');
    assert.deepEqual(gracefulStops, ['oauth_callback_captured']);
    assert.equal(promotedRecords.length, 1);
    assert.equal(stopRes.promoted, true);
    assert.equal(stopRes.revision, 12);
    assert.equal(stopRes.ephemeralDestroyed, true);
    assert.equal(fs.existsSync(handle.ephemeralRoot), false, 'ephemeral profile directory MUST be destroyed after gracefulStop');

    // 1d. Loopback HTTP callback listener captures real HTTP GET on 127.0.0.1:<port>
    const loopbackPort = await getFreeTcpPort();
    const loopbackHits = [];
    const loopLauncher = createCamoufoxEphemeralLauncher({
        sessionEngine: {
            async launch(spec) {
                return {
                    profileId: spec.profileId,
                    specHash: 'sha256-loop',
                    getPlaywrightContext: () => null,
                    async gracefulStop() { return { stateSaved: false }; }
                };
            }
        },
        tmpRoot: tmpBase,
        onCallbackCaptured: (p) => loopbackHits.push(p)
    });
    const loopHandle = await loopLauncher({
        sessionId: 'sess-loop-01',
        sessionMode: 'ephemeral',
        captureCallback: {
            loopbackPorts: [loopbackPort],
            autoCloseOnCallback: true
        }
    });
    try {
        const cbRes = await fetch(`http://127.0.0.1:${loopbackPort}/oauth-callback?code=LOOP_CODE_42&state=LOOP_ST`);
        assert.equal(cbRes.status, 200);
        const cbHtml = await cbRes.text();
        assert.ok(cbHtml.includes('授权回调已安全捕获'));
        assert.equal(loopbackHits.length, 1);
        assert.equal(loopbackHits[0].code, 'LOOP_CODE_42');
        assert.equal(loopbackHits[0].state, 'LOOP_ST');
    } finally {
        await loopHandle.gracefulStop('test_done');
        assert.equal(fs.existsSync(loopHandle.ephemeralRoot), false);
    }
});

// ===========================================================================
// 2. Cloud BaaS E2E Ephemeral OAuth Session, HMAC Webhooks & Scoped Redaction
// ===========================================================================
test('cloud-baas-gateway validates ephemeral startUrl, hides proxy password, isolates callback code to S2S+Webhook, and auto-closes gracefully', async () => {
    const rfbMock = await startMockRfbServer();
    const webhookMock = await startMockWebhookServer();
    const tmpDir = makeTempDir('cfx-p31-gw-');
    const s2sToken = 'cfx_s2s_pool_oauth_001';
    const webhookSecret = 'whsec_p31_oauth_hmac_key';

    let capturedLaunchSpec = null;
    const ephemeralDirs = [];
    const stopReasons = [];

    const gw = createCloudBaasGateway({
        dataDir: tmpDir,
        allowPrivateWebhookHosts: true,
        webhookSecret,
        callbackAutoCloseDelayMs: 60,
        s2sTokens: {
            [s2sToken]: {
                tenantId: 'pool-taizi',
                webhookSecret
            }
        },
        sessionLauncher: async (spec) => {
            capturedLaunchSpec = spec;
            const ephDir = fs.mkdtempSync(path.join(tmpDir, 'eph-sess-'));
            ephemeralDirs.push(ephDir);
            return {
                endpoint: { host: '127.0.0.1', port: rfbMock.port },
                async gracefulStop(reason) {
                    stopReasons.push(reason);
                    fs.rmSync(ephDir, { recursive: true, force: true });
                    return { stateSaved: false, revision: null };
                }
            };
        }
    });

    await gw.ensurePluginsReady();
    await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
    const port = gw.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const wsBase = `ws://127.0.0.1:${port}`;

    try {
        // 2a. Reject disallowed startUrl protocols (javascript:, file:, data:) and malformed captureCallback
        for (const badStartUrl of ['javascript:alert(1)', 'file:///etc/passwd', 'data:text/html,<h1>x</h1>', 'not-a-url']) {
            const badRes = await fetch(`${base}/api/cloud/v1/sessions`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${s2sToken}` },
                body: JSON.stringify({
                    tenantId: 'pool-taizi',
                    sessionMode: 'ephemeral',
                    startUrl: badStartUrl
                })
            });
            assert.equal(badRes.status, 400, `Expected 400 for startUrl=${badStartUrl}`);
            assert.equal((await badRes.json()).code, 'invalid_start_url');
        }

        const badModeRes = await fetch(`${base}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${s2sToken}` },
            body: JSON.stringify({ tenantId: 'pool-taizi', sessionMode: 'headless' })
        });
        assert.equal(badModeRes.status, 400);
        assert.equal((await badModeRes.json()).code, 'invalid_session_mode');

        const badCbRes = await fetch(`${base}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${s2sToken}` },
            body: JSON.stringify({ tenantId: 'pool-taizi', sessionMode: 'ephemeral', captureCallback: {} })
        });
        assert.equal(badCbRes.status, 400);
        assert.equal((await badCbRes.json()).code, 'invalid_capture_callback');

        // 2b. Create ephemeral OAuth session (no subjectId -> auto defaults to ephemeral)
        const proxySecret = 'PLAIN_PROXY_SECRET_NEVER_LEAK_991';
        const createRes = await fetch(`${base}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${s2sToken}` },
            body: JSON.stringify({
                tenantId: 'pool-taizi',
                operatorId: 'onboarder-01',
                startUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&client_secret=OAUTH_QUERY_SECRET',
                proxy: {
                    type: 'socks5',
                    host: '198.51.100.77',
                    port: 1080,
                    username: 'pool_u',
                    password: proxySecret
                },
                fingerprintPreset: { os: 'windows', country: 'US' },
                captureCallback: {
                    urlPattern: 'https://taizi.example.com/oauth/callback*',
                    autoCloseOnCallback: true
                },
                embed: true,
                webhookUrl: webhookMock.url
            })
        });
        assert.equal(createRes.status, 201);
        const createdText = await createRes.text();
        assert.equal(createdText.includes(proxySecret), false, 'Proxy password must NEVER appear in POST response');
        assert.equal(createdText.includes('OAUTH_QUERY_SECRET'), false, 'startUrl query params must be stripped in response');
        const created = JSON.parse(createdText);
        assert.equal(created.sessionMode, 'ephemeral');
        assert.equal(created.startUrl, 'https://accounts.google.com/o/oauth2/v2/auth');
        assert.equal(created.callbackCaptureEnabled, true);
        assert.ok(capturedLaunchSpec);
        assert.equal(capturedLaunchSpec.sessionMode, 'ephemeral');
        assert.equal(typeof capturedLaunchSpec.onCallbackCaptured, 'function');

        // 2c. Redeem ticket & connect WSS
        const redeemRes = await fetch(`${base}/api/cloud/v1/sessions/redeem`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify({ ticket: created.launchTicket })
        });
        assert.equal(redeemRes.status, 200);
        const redeemed = await redeemRes.json();
        assert.equal(redeemed.sessionMode, 'ephemeral');
        assert.equal(redeemed.callbackCaptureEnabled, true);
        assert.equal(redeemed.callbackCaptured, false);
        assert.equal(redeemed.callbackEvent, null);

        const ws = await openWsWithSubprotocols(
            `${wsBase}/ws/cloud-vnc/${encodeURIComponent(created.sessionId)}`,
            [CLOUD_VNC_SUBPROTOCOL, `bearer.${redeemed.scopedToken}`],
            { Origin: base }
        );
        const wsClosePromise = new Promise((resolve) => {
            ws.once('close', (code, reasonBuf) => resolve({ code, reason: reasonBuf.toString('utf8') }));
        });

        // 2d. Trigger OAuth callback capture via runtime hook
        const secretOAuthCode = '4/0AcvDMr_SENSITIVE_OAUTH_CODE_XYZ';
        const cbOut = capturedLaunchSpec.onCallbackCaptured({
            url: `https://taizi.example.com/oauth/callback?code=${encodeURIComponent(secretOAuthCode)}&state=st_taizi_42`,
            origin: 'https://taizi.example.com',
            pathname: '/oauth/callback',
            code: secretOAuthCode,
            state: 'st_taizi_42',
            error: null,
            params: { code: secretOAuthCode, state: 'st_taizi_42' },
            capturedAt: new Date().toISOString()
        });
        assert.equal(cbOut.recorded, true);
        assert.equal(cbOut.autoClosing, true);
        assert.equal(cbOut.webhookScheduled, true);

        // 2e. Frontend scopedToken GET receives ONLY redacted callback summary (NEVER raw OAuth code/params!)
        const scopedGetRes = await fetch(`${base}/api/cloud/v1/sessions/${encodeURIComponent(created.sessionId)}`, {
            headers: { Authorization: `Bearer ${redeemed.scopedToken}` }
        });
        assert.equal(scopedGetRes.status, 200);
        const scopedGetRaw = await scopedGetRes.text();
        assert.equal(scopedGetRaw.includes(secretOAuthCode), false, 'scopedToken GET MUST NOT expose raw OAuth code');
        assert.equal(scopedGetRaw.includes(proxySecret), false, 'scopedToken GET MUST NOT expose proxy password');
        const scopedGet = JSON.parse(scopedGetRaw);
        assert.equal(scopedGet.session.callbackCaptured, true);
        assert.equal(scopedGet.session.callbackEvent.captured, true);
        assert.equal(scopedGet.session.callbackEvent.state, 'st_taizi_42');
        assert.equal(scopedGet.session.callbackEvent.pathname, '/oauth/callback');
        assert.equal(scopedGet.session.callbackEvent.hasCode, true);
        assert.equal(scopedGet.session.callbackEvent.autoClosing, true);
        assert.equal(scopedGet.session.callbackEvent.code, undefined);

        // 2f. Backend S2S GET receives FULL callback payload (including code & params) and STILL hides proxy password
        const s2sGetRes = await fetch(`${base}/api/cloud/v1/sessions/${encodeURIComponent(created.sessionId)}`, {
            headers: { Authorization: `Bearer ${s2sToken}` }
        });
        assert.equal(s2sGetRes.status, 200);
        const s2sGetRaw = await s2sGetRes.text();
        assert.equal(s2sGetRaw.includes(proxySecret), false, 'S2S GET MUST NOT echo proxy password');
        const s2sGet = JSON.parse(s2sGetRaw);
        assert.equal(s2sGet.session.callbackEvent.code, secretOAuthCode);
        assert.equal(s2sGet.session.callbackEvent.state, 'st_taizi_42');
        assert.equal(s2sGet.session.callbackEvent.params.code, secretOAuthCode);

        // 2g. Wait for autoCloseOnCallback -> WS closes 4003 ('oauth_callback_captured'), ephemeral dir burned, both Webhooks HMAC-signed
        const closedEv = await wsClosePromise;
        assert.equal(closedEv.code, 4003);
        assert.equal(closedEv.reason, 'oauth_callback_captured');

        // Give stopSession & webhook dispatch a moment to settle
        await new Promise((r) => setTimeout(r, 80));
        await gw.sessionManager.waitForPendingWebhooks();

        assert.deepEqual(stopReasons, ['oauth_callback_captured']);
        assert.equal(fs.existsSync(ephemeralDirs[0]), false, 'Ephemeral session directory must be destroyed after autoCloseOnCallback');

        const cbWebhook = webhookMock.received.find((w) => w.headers['x-camoufox-event'] === 'callback.captured');
        const stopWebhook = webhookMock.received.find((w) => w.headers['x-camoufox-event'] === 'session.stopped');
        assert.ok(cbWebhook, 'Expected callback.captured webhook');
        assert.ok(stopWebhook, 'Expected session.stopped webhook');

        for (const wh of [cbWebhook, stopWebhook]) {
            assert.equal(wh.rawBody.includes(proxySecret), false, 'Webhook must never contain proxy password');
            const expectedSig = `sha256=${crypto
                .createHmac('sha256', webhookSecret)
                .update(`${wh.headers['x-camoufox-timestamp']}.${wh.rawBody}`)
                .digest('hex')}`;
            assert.equal(wh.headers['x-camoufox-signature-256'], expectedSig);
        }
        assert.equal(cbWebhook.json.callback.code, secretOAuthCode);
        assert.equal(cbWebhook.json.callback.state, 'st_taizi_42');
        assert.equal(cbWebhook.json.autoClosing, true);
        assert.equal(stopWebhook.json.reason, 'oauth_callback_captured');
        assert.equal(stopWebhook.json.callbackCaptured, true);
    } finally {
        await gw.close();
        await rfbMock.close();
        await webhookMock.close();
    }
});

// ===========================================================================
// 3. PG Migration 006-generic-tenant-payload.sql & Store Compatibility
// ===========================================================================
test('006-generic-tenant-payload.sql is idempotent and account-vault-store.mjs handles v6 + legacy v5 simulators cleanly', async () => {
    const sqlPath = path.join(REPO_ROOT, 'ops', 'cloud-server', 'migrations', '006-generic-tenant-payload.sql');
    assert.equal(fs.existsSync(sqlPath), true);
    const sql = fs.readFileSync(sqlPath, 'utf8');

    assert.ok(sql.includes('ALTER TABLE vault.accounts'));
    assert.ok(sql.includes("ADD COLUMN IF NOT EXISTS platform_type TEXT NOT NULL DEFAULT 'google'"));
    assert.ok(sql.includes("ADD COLUMN IF NOT EXISTS payload_jsonb JSONB NOT NULL DEFAULT '{}'::jsonb"));
    assert.ok(sql.includes('CREATE INDEX IF NOT EXISTS vault_accounts_tenant_platform_idx'));
    assert.ok(sql.includes('ON vault.accounts (tenant_id, platform_type)'));
    assert.equal(/CREATE\s+EXTENSION/i.test(sql), false, 'PG 16+ migration must have zero contrib extension dependency');
    assert.ok(VAULT_MIGRATION_FILES.includes('006-generic-tenant-payload.sql'));

    const tmpDir = makeTempDir('cfx-p31-mig006-');
    const kekRing = generateKekRing();
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmpDir, 'blobs') });

    // 3a. V6-aware DB: applies 006 when v6_ready=false, then skips & probes on second run
    const executedSqls = [];
    const postProbes = [];
    let v6Ready = false;
    const v6Store = createAccountVaultStore({
        db: {
            async query(rawSql) {
                const norm = String(rawSql || '').replace(/\s+/g, ' ').trim();
                if (norm.includes('AS v6_ready')) {
                    return { rows: [{ v1_ready: true, v2_ready: true, v3_ready: true, v4_ready: true, v5_ready: true, v6_ready: v6Ready }] };
                }
                if (norm.includes('ADD COLUMN IF NOT EXISTS platform_type')) {
                    executedSqls.push('006');
                    v6Ready = true;
                    return { rows: [] };
                }
                if (norm.endsWith('LIMIT 0')) {
                    postProbes.push(norm);
                    return { rows: [] };
                }
                return { rows: [] };
            }
        },
        kekRing,
        blobStore
    });

    const first = await v6Store.runMigrations();
    assert.equal(first.ok, true);
    assert.deepEqual(executedSqls, ['006']);

    const second = await v6Store.runMigrations();
    assert.equal(second.ok, true);
    assert.equal(second.skippedExisting, true);
    assert.ok(postProbes.some((q) => q.includes('platform_type, payload_jsonb')));

    // 3b. Legacy v5-only mock simulator (no v6_ready key in probeRow) remains 100% compatible
    let legacy006Called = false;
    const legacyStore = createAccountVaultStore({
        db: {
            async query(rawSql) {
                const norm = String(rawSql || '').replace(/\s+/g, ' ').trim();
                if (norm.includes('AS v5_ready')) {
                    return { rows: [{ v1_ready: true, v2_ready: true, v3_ready: true, v4_ready: true, v5_ready: true }] };
                }
                if (norm.includes('platform_type')) {
                    legacy006Called = true;
                }
                return { rows: [] };
            }
        },
        kekRing,
        blobStore
    });
    const legacyRes = await legacyStore.runMigrations();
    assert.equal(legacyRes.ok, true);
    assert.equal(legacyRes.skippedExisting, true);
    assert.equal(legacy006Called, false);
});

// ===========================================================================
// 4. viewer.html Static Contract & Dependency Boundary Guard
// ===========================================================================
test('viewer.html supports ephemeral badge & OAuth callback broadcast with zero forbidden markers and zero dep-boundary violations', () => {
    const viewerSrc = fs.readFileSync(path.join(REPO_ROOT, 'ops', 'cloud-server', 'public', 'viewer.html'), 'utf8');

    for (const required of [
        '无痕模式 · 关闭即焚',
        'ephemeralBadge',
        'callbackCaptureEnabled',
        'cfx:oauth-callback',
        'autoClosing',
        'oauth_callback_captured',
        '/api/cloud/v1/sessions/redeem',
        '/ws/vault-vnc/',
        '/ws/vnc/'
    ]) {
        assert.ok(viewerSrc.includes(required), `viewer.html missing required P3.1 feature: ${required}`);
    }

    assert.equal(/\blocalStorage\b/.test(viewerSrc), false);
    assert.equal(/\bsessionStorage\b/.test(viewerSrc), false);
    assert.equal(/\bdocument\.cookie\b/.test(viewerSrc), false);
    for (const marker of ['__TAURI__', '@tauri-apps', '127.0.0.1:17420', 'Camoufox.app', 'AdminGateLogin', '/api/admin/users', '/api/admin/update/upload', 'farm/core']) {
        assert.equal(viewerSrc.includes(marker), false, `viewer.html must not contain forbidden marker: ${marker}`);
    }

    const scan = scanDepBoundaries({ repoRoot: REPO_ROOT });
    const cloudViolations = scan.violations.filter((v) => v.file.startsWith('ops/cloud-server/'));
    assert.deepEqual(cloudViolations, [], `Unexpected dep-boundary violations: ${JSON.stringify(cloudViolations, null, 2)}`);
});

// ===========================================================================
// 5. Audit Hardening Regressions (P0-2 Early Callback Replay, P1-2 Delayed 4003 & Backpressure, P2-2 Non-Blocking Goto)
// ===========================================================================
test('P0-2/P1-2/P2-2: buffers first-hop OAuth callback during startSession, does not block on slow goto, delays ws.terminate after 4003, and applies RFB backpressure', async () => {
    // P0-2: callback firing synchronously inside sessionLauncher BEFORE sessions.set() is buffered & replayed
    const webhookMock = await startMockWebhookServer();
    const s2sToken = 'cfx_s2s_early_cb_01';
    const webhookSecret = 'whsec_early_cb_hmac';
    const stopReasons = [];

    const gw = createCloudBaasGateway({
        dataDir: makeTempDir('cfx-early-cb-'),
        allowPrivateWebhookHosts: true,
        webhookSecret,
        callbackAutoCloseDelayMs: 50,
        s2sTokens: { [s2sToken]: { tenantId: 'pool-early', webhookSecret } },
        sessionLauncher: async (spec) => {
            // Simulate first-hop redirect callback arriving BEFORE startSession returns & BEFORE sessions.set()
            const earlyRes = spec.onCallbackCaptured({
                url: 'https://taizi.example.com/oauth/cb?code=FIRST_HOP_CODE&state=st_early',
                origin: 'https://taizi.example.com',
                pathname: '/oauth/cb',
                code: 'FIRST_HOP_CODE',
                state: 'st_early',
                error: null,
                params: { code: 'FIRST_HOP_CODE', state: 'st_early' },
                capturedAt: new Date().toISOString()
            });
            assert.equal(earlyRes.buffered, true, 'Early callback during startSession must be buffered');
            return {
                endpoint: { host: '127.0.0.1', port: 1 },
                async gracefulStop(reason) {
                    stopReasons.push(reason);
                    return { stateSaved: false };
                }
            };
        }
    });
    await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${gw.server.address().port}`;
    try {
        const res = await fetch(`${base}/api/cloud/v1/sessions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${s2sToken}` },
            body: JSON.stringify({
                tenantId: 'pool-early',
                startUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
                captureCallback: {
                    urlPattern: 'https://taizi.example.com/oauth/cb*',
                    autoCloseOnCallback: true
                },
                webhookUrl: webhookMock.url
            })
        });
        assert.equal(res.status, 201);
        const created = await res.json();

        // Immediately after POST returns, S2S GET must ALREADY see replayed callback payload
        const s2sGet = await (await fetch(`${base}/api/cloud/v1/sessions/${encodeURIComponent(created.sessionId)}`, {
            headers: { Authorization: `Bearer ${s2sToken}` }
        })).json();
        assert.equal(s2sGet.session.callbackCaptured, true);
        assert.equal(s2sGet.session.callbackEvent.code, 'FIRST_HOP_CODE');

        // Wait for autoCloseOnCallback & HMAC webhooks
        await new Promise((r) => setTimeout(r, 120));
        await gw.sessionManager.waitForPendingWebhooks();
        assert.deepEqual(stopReasons, ['oauth_callback_captured']);
        assert.ok(webhookMock.received.some((w) => w.headers['x-camoufox-event'] === 'callback.captured' && w.json.callback.code === 'FIRST_HOP_CODE'));
        assert.ok(webhookMock.received.some((w) => w.headers['x-camoufox-event'] === 'session.stopped'));
    } finally {
        await gw.close();
        await webhookMock.close();
    }

    // P2-2: slow page.goto(startUrl) must NOT block createCamoufoxEphemeralLauncher
    let resolveSlowGoto;
    const slowPage = new EventEmitter();
    slowPage.url = () => 'https://slow.example.com/login';
    slowPage.goto = () => new Promise((resolve) => { resolveSlowGoto = resolve; });
    const slowCtx = new EventEmitter();
    slowCtx.pages = () => [slowPage];

    const slowLauncher = createCamoufoxEphemeralLauncher({
        tmpRoot: makeTempDir('cfx-slow-goto-'),
        sessionEngine: {
            async launch(spec) {
                return {
                    profileId: spec.profileId,
                    specHash: 'slow-hash',
                    getPlaywrightContext: () => slowCtx,
                    async gracefulStop() { return { stateSaved: false }; }
                };
            }
        }
    });
    const t0 = Date.now();
    const slowHandle = await slowLauncher({
        sessionId: 'sess-slow-01',
        sessionMode: 'ephemeral',
        startUrl: 'https://slow.example.com/login'
    });
    const elapsedMs = Date.now() - t0;
    assert.ok(elapsedMs < 500, `launcher must not block waiting on slow goto (took ${elapsedMs}ms)`);
    resolveSlowGoto?.();
    await slowHandle.gracefulStop('done');

    // P1-2: stopSession delays ws.terminate() after ws.close(4003), and attachRfbStream enforces readyState===1 & backpressure
    let fakeRfbPaused = false;
    let fakeRfbResumed = false;
    const fakeRfbSock = new EventEmitter();
    fakeRfbSock.destroyed = false;
    fakeRfbSock.pause = () => { fakeRfbPaused = true; };
    fakeRfbSock.resume = () => { fakeRfbResumed = true; };
    fakeRfbSock.write = () => true;
    fakeRfbSock.destroy = () => { fakeRfbSock.destroyed = true; };

    const bpAdapter = createLocalStreamNodeAdapter({
        useUnixSocket: false,
        openboxSettleMs: 0,
        pathExistsImpl: () => false,
        checkPortFreeImpl: async () => true,
        waitForEndpointImpl: async () => true,
        spawnImpl: () => ({ on: () => {}, once: () => {}, stderr: { on: () => {} }, exitCode: 0, signalCode: null, kill: () => {} }),
        connectRfbImpl: async () => fakeRfbSock
    });
    await bpAdapter.startSession({ sessionId: 'sess-bp-01' });

    const events = [];
    const sendCallbacks = [];
    const fakeWs = new EventEmitter();
    fakeWs.readyState = 1;
    fakeWs.bufferedAmount = RFB_WS_HIGH_WATERMARK + 1024;
    fakeWs.send = (_chunk, _opts, cb) => {
        events.push('send');
        if (typeof cb === 'function') sendCallbacks.push(cb);
    };
    fakeWs.close = (code, reason) => {
        events.push(`close:${code}:${reason}`);
    };
    fakeWs.terminate = () => {
        events.push('terminate');
        fakeWs.readyState = 3;
    };

    const attached = await bpAdapter.attachRfbStream('sess-bp-01', fakeWs);
    assert.equal(attached, true);

    // High watermark pauses rfbSocket; draining bufferedAmount resumes it
    fakeRfbSock.emit('data', Buffer.from('CHUNK_1'));
    assert.equal(fakeRfbPaused, true, 'rfbSocket must pause when ws.bufferedAmount exceeds high watermark');
    fakeWs.bufferedAmount = 0;
    sendCallbacks.shift()?.();
    assert.equal(fakeRfbResumed, true, 'rfbSocket must resume once ws.bufferedAmount drops below low watermark');

    // Closed WS (readyState !== 1) must NOT receive ws.send calls
    const sentBefore = events.filter((e) => e === 'send').length;
    fakeWs.readyState = 3;
    fakeRfbSock.emit('data', Buffer.from('IGNORED_CHUNK'));
    assert.equal(events.filter((e) => e === 'send').length, sentBefore, 'Must not call ws.send when readyState !== 1');

    // Restore open readyState and verify stopSession does NOT call terminate() synchronously with close(4003)
    fakeWs.readyState = 1;
    await bpAdapter.stopSession('sess-bp-01', 'bp_stop');
    assert.ok(events.includes('close:4003:bp_stop'), 'stopSession must send 4003 close frame');
    assert.equal(events.includes('terminate'), false, 'stopSession must NOT synchronously call ws.terminate() before close frame flushes');
    assert.equal(fakeRfbSock.destroyed, true, 'stopSession must immediately destroy underlying rfbSocket');
});
