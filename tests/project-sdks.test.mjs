// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 3 P3.2 unit tests:
//   1. Shared pure-ESM sdk-core (client, HMAC-SHA256 webhook verification, viewer URL, embed helpers & postMessage origin guard)
//   2. Project-dedicated SDK: extensions/pool-platform/sdk/index.mjs (sdk-pool-platform)
//   3. Project-dedicated SDK: extensions/promo-channel/sdk/index.mjs (sdk-promo)
//   4. Cross-project zero-leakage & dependency boundary checks

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
    WEBHOOK_SIGNATURE_HEADER,
    WEBHOOK_TIMESTAMP_HEADER
} from '../fingerprint/shared/sdk-core/client.mjs';
import {
    CLOUD_BROWSER_EVENT_TYPES,
    CloudBrowserSdkError,
    buildViewerUrl,
    createCloudBrowserClient,
    hmacSha256Hex,
    mountCloudBrowserIframe,
    openCloudBrowserModal,
    openCloudBrowserTab,
    signWebhookPayload,
    subscribeCloudBrowserEvents,
    verifyWebhookSignature
} from '../fingerprint/shared/sdk-core/index.mjs';
import * as poolSdkMod from '../extensions/pool-platform/sdk/index.mjs';
import * as promoSdkMod from '../extensions/promo-channel/sdk/index.mjs';
import { loadProductManifest } from '../ops/scripts/product-manifest.mjs';
import { evaluateDepBoundaries } from '../ops/scripts/dep-boundary-guard.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');

function makeMockFetch(responder) {
    const calls = [];
    const fetchImpl = async (url, init = {}) => {
        const body = init.body ? JSON.parse(init.body) : undefined;
        calls.push({ url, method: init.method || 'GET', headers: init.headers || {}, body });
        const reply = await responder({ url, method: init.method || 'GET', headers: init.headers || {}, body });
        const status = reply?.status ?? 200;
        const json = reply?.json ?? { ok: true };
        return {
            ok: status >= 200 && status < 300,
            status,
            text: async () => JSON.stringify(json)
        };
    };
    return { fetchImpl, calls };
}

function makeMockDom() {
    const makeEl = (tag) => {
        const el = {
            tagName: tag.toUpperCase(),
            style: {},
            attrs: {},
            children: [],
            listeners: {},
            parentNode: null,
            textContent: '',
            setAttribute(k, v) { this.attrs[k] = String(v); },
            appendChild(child) {
                child.parentNode = this;
                this.children.push(child);
                return child;
            },
            removeChild(child) {
                const idx = this.children.indexOf(child);
                if (idx >= 0) this.children.splice(idx, 1);
                child.parentNode = null;
            },
            remove() {
                if (this.parentNode) this.parentNode.removeChild(this);
            },
            addEventListener(type, fn) {
                if (!this.listeners[type]) this.listeners[type] = [];
                this.listeners[type].push(fn);
            },
            dispatch(type, evt) {
                for (const fn of this.listeners[type] || []) fn(evt);
            }
        };
        return el;
    };
    const body = makeEl('body');
    const documentObj = {
        body,
        createElement: (tag) => makeEl(tag)
    };
    const winListeners = [];
    const openedTabs = [];
    const windowObj = {
        open(url, name, features) {
            const handle = { url, name, features, closed: false };
            openedTabs.push(handle);
            return handle;
        },
        addEventListener(type, fn) {
            winListeners.push({ type, fn });
        },
        removeEventListener(type, fn) {
            const idx = winListeners.findIndex((item) => item.type === type && item.fn === fn);
            if (idx >= 0) winListeners.splice(idx, 1);
        },
        emitMessage(origin, data) {
            for (const item of [...winListeners]) {
                if (item.type === 'message') item.fn({ origin, data });
            }
        },
        getListenerCount: () => winListeners.length
    };
    return { documentObj, windowObj, body, openedTabs };
}

// ============================================================================
// 1. sdk-core: HMAC-SHA256, Client REST API & Embed Helpers
// ============================================================================

test('P3.2 sdk-core: pure-JS HMAC-SHA256 matches node:crypto and verifyWebhookSignature validates all formats safely', () => {
    const vectors = [
        ['key', 'The quick brown fox jumps over the lazy dog'],
        ['whsec_super_secret_12345', '1735200000.{"event":"callback.captured","code":"abc"}'],
        ['a'.repeat(120), 'unicode-雪狐-payload-🦊-' + 'x'.repeat(200)],
        ['short', '']
    ];
    for (const [secret, payload] of vectors) {
        const expected = crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('hex');
        assert.equal(hmacSha256Hex(secret, payload), expected, 'pure-JS HMAC-SHA256 must match node:crypto');
    }

    const rawBody = JSON.stringify({ event: 'callback.captured', sessionId: 'sess-1', code: 'oauth_code_123' });
    const secret = 'cfx_whsec_test_999';
    const ts = '1735200123';

    // 1. Direct body signature (no timestamp)
    const sigDirect = signWebhookPayload({ rawBody, secret });
    assert.match(sigDirect, /^sha256=[0-9a-f]{64}$/);
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: sigDirect, secret }), true);
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: sigDirect.slice(7), secret }), true);
    assert.equal(verifyWebhookSignature({ rawBody: rawBody + ' ', signatureHeader: sigDirect, secret }), false);
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: sigDirect, secret: 'wrong' }), false);

    // 2. Timestamped signature matching cloud-baas-sessions.mjs (`${timestamp}.${rawBody}`)
    const sigTs = signWebhookPayload({ rawBody, secret, timestamp: ts });
    assert.equal(
        verifyWebhookSignature({ rawBody, signatureHeader: sigTs, timestamp: ts, secret, maxSkewSec: 300, nowSec: 1735200200 }),
        true
    );
    assert.equal(
        verifyWebhookSignature({ rawBody, signatureHeader: sigTs, timestamp: ts, secret, maxSkewSec: 30, nowSec: 1735200500 }),
        false,
        'expired timestamp beyond maxSkewSec must be rejected'
    );

    // 3. Structured t=<ts>,v1=<hex> header
    const structuredHeader = `t=${ts},v1=${sigTs.slice('sha256='.length)}`;
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: structuredHeader, secret }), true);
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: 'malformed', secret }), false);

    // 4. P2-1: header constants & direct headers extraction (plain object + Fetch Headers + toleranceSec)
    assert.equal(WEBHOOK_SIGNATURE_HEADER, 'x-camoufox-signature-256');
    assert.equal(WEBHOOK_TIMESTAMP_HEADER, 'x-camoufox-timestamp');

    const plainHeaders = {
        'X-Camoufox-Signature-256': sigTs,
        'X-Camoufox-Timestamp': ts
    };
    assert.equal(
        verifyWebhookSignature({ rawBody, headers: plainHeaders, secret, toleranceSec: 300, nowSec: 1735200200 }),
        true
    );
    assert.equal(
        verifyWebhookSignature({ rawBody, headers: plainHeaders, secret, toleranceSec: 30, nowSec: 1735200500 }),
        false,
        'toleranceSec skew violation must be rejected when extracting headers'
    );

    const webHeaders = new Headers({
        'X-Camoufox-Signature-256': sigTs,
        'X-Camoufox-Timestamp': ts
    });
    assert.equal(
        verifyWebhookSignature({ rawBody, headers: webHeaders, secret, toleranceSec: 300, nowSec: 1735200200 }),
        true
    );
    assert.equal(
        verifyWebhookSignature({ rawBody, headers: new Headers({ 'X-Camoufox-Signature-256': sigTs }), secret }),
        false,
        'missing timestamp header on timestamp-signed payload must fail cleanly'
    );
});

test('P3.2 sdk-core: createCloudBrowserClient covers session lifecycle and rejects unsafe URLs', async () => {
    const { fetchImpl, calls } = makeMockFetch(({ method, url }) => {
        if (method === 'POST' && url.endsWith('/api/cloud/v1/sessions')) {
            return {
                status: 201,
                json: {
                    sessionId: 'sess-42',
                    launchTicket: 'cfx_tkt_abc',
                    viewerUrl: '/viewer.html?ticket=cfx_tkt_abc&embed=1'
                }
            };
        }
        if (method === 'POST' && url.endsWith('/api/cloud/v1/sessions/sess-42/ticket')) {
            return {
                status: 200,
                json: {
                    launchTicket: 'cfx_tkt_new',
                    viewerUrl: '/viewer.html?ticket=cfx_tkt_new'
                }
            };
        }
        if (method === 'GET' && url.endsWith('/api/cloud/v1/sessions/sess-42')) {
            return { status: 200, json: { sessionId: 'sess-42', status: 'running' } };
        }
        if (method === 'DELETE' && url.includes('/api/cloud/v1/sessions/sess-42')) {
            return { status: 200, json: { stopped: true, reason: 'done' } };
        }
        return { status: 404, json: { code: 'not_found', error: 'Not found' } };
    });

    const client = createCloudBrowserClient({
        baseUrl: 'https://cloud.example.com/',
        s2sToken: 'cfx_s2s_token_1',
        tenantId: 'tenant-a',
        fetchImpl
    });

    assert.equal(
        buildViewerUrl('https://cloud.example.com/', 'cfx_tkt_1', { embed: true }),
        'https://cloud.example.com/viewer.html?ticket=cfx_tkt_1&embed=1'
    );

    const eph = await client.openEphemeral({ startUrl: 'https://accounts.example.com/oauth', operatorId: 'op-1' });
    assert.equal(eph.sessionId, 'sess-42');
    assert.equal(eph.viewerUrl, 'https://cloud.example.com/viewer.html?ticket=cfx_tkt_abc&embed=1');
    assert.equal(calls[0].headers.Authorization, 'Bearer cfx_s2s_token_1');
    assert.equal(calls[0].body.sessionMode, 'ephemeral');
    assert.equal(calls[0].body.executionPolicy, 'cloud_only');

    await assert.rejects(
        () => client.openEphemeral({ startUrl: 'javascript:alert(1)' }),
        (err) => err instanceof CloudBrowserSdkError && err.code === 'invalid_url'
    );
    await assert.rejects(
        () => client.openPersistent({ operatorId: 'op-1' }),
        (err) => err instanceof CloudBrowserSdkError && err.code === 'invalid_subject_id'
    );

    const refreshed = await client.refreshTicket('sess-42', { embed: false });
    assert.equal(refreshed.viewerUrl, 'https://cloud.example.com/viewer.html?ticket=cfx_tkt_new');
    const info = await client.getSession('sess-42');
    assert.equal(info.status, 'running');
    const stopped = await client.stopSession('sess-42', { reason: 'done' });
    assert.equal(stopped.stopped, true);
});

test('P3.2 sdk-core embed: modal/iframe/tab helpers and strict postMessage origin verification', () => {
    const { documentObj, windowObj, body, openedTabs } = makeMockDom();
    const viewerUrl = 'https://cloud.example.com/viewer.html?ticket=cfx_tkt_1&embed=1';

    openCloudBrowserTab(viewerUrl, { windowObj });
    assert.equal(openedTabs.length, 1);
    assert.equal(openedTabs[0].url, viewerUrl);

    const container = documentObj.createElement('div');
    const mounted = mountCloudBrowserIframe(container, viewerUrl, { documentObj });
    assert.equal(container.children.length, 1);
    assert.equal(mounted.iframe.src, viewerUrl);
    mounted.destroy();
    assert.equal(container.children.length, 0);

    let modalClosed = 0;
    const modal = openCloudBrowserModal(viewerUrl, {
        title: 'Test Viewer',
        onClose: () => { modalClosed += 1; },
        documentObj
    });
    assert.equal(body.children.length, 1);
    modal.close();
    modal.close(); // idempotent
    assert.equal(body.children.length, 0);
    assert.equal(modalClosed, 1);

    // Wildcard origin must be rejected
    assert.throws(
        () => subscribeCloudBrowserEvents('*', {}, { windowObj }),
        (err) => err instanceof CloudBrowserSdkError && err.code === 'invalid_allowed_origin'
    );

    const received = [];
    const unsub = subscribeCloudBrowserEvents(
        'https://cloud.example.com',
        {
            onReady: (d) => received.push(['ready', d.type]),
            onConnected: (d) => received.push(['connected', d.type]),
            onDisconnected: (d) => received.push(['disconnected', d.type]),
            onStopped: (d) => received.push(['stopped', d.type]),
            onExpired: (d) => received.push(['expired', d.type]),
            onOAuthCallback: (d) => received.push(['oauth', d.callback?.state])
        },
        { windowObj, sessionId: 'sess-1' }
    );

    // Untrusted origin is dropped
    windowObj.emitMessage('https://evil.example.com', { type: 'cfx:oauth-callback', sessionId: 'sess-1', callback: { state: 'evil' } });
    // Different sessionId is dropped
    windowObj.emitMessage('https://cloud.example.com', { type: 'cfx:connected', sessionId: 'sess-OTHER' });
    // Trusted origin & matching session dispatches all 6 event types
    for (const evtType of CLOUD_BROWSER_EVENT_TYPES) {
        windowObj.emitMessage('https://cloud.example.com', {
            type: evtType,
            sessionId: 'sess-1',
            callback: { state: 'ok-state' }
        });
    }
    assert.deepEqual(received, [
        ['ready', 'cfx:ready'],
        ['connected', 'cfx:connected'],
        ['disconnected', 'cfx:disconnected'],
        ['stopped', 'cfx:stopped'],
        ['expired', 'cfx:expired'],
        ['oauth', 'ok-state']
    ]);

    unsub();
    assert.equal(windowObj.getListenerCount(), 0);
});

// ============================================================================
// 2. Project-Dedicated SDK: sdk-pool-platform
// ============================================================================

test('P3.2 sdk-pool-platform: OAuth ephemeral onboarding, persistent pool account, webhook & modal lifecycle', async () => {
    assert.equal(poolSdkMod.SDK_PRODUCT_ID, 'sdk-pool-platform');

    const { fetchImpl, calls } = makeMockFetch(({ method, url }) => {
        if (method === 'POST' && url.endsWith('/api/cloud/v1/sessions')) {
            return {
                status: 201,
                json: {
                    sessionId: 'pool-sess-1',
                    launchTicket: 'cfx_tkt_pool',
                    viewerUrl: '/viewer.html?ticket=cfx_tkt_pool&embed=1'
                }
            };
        }
        return { status: 200, json: { ok: true } };
    });

    const sdk = poolSdkMod.createPoolPlatformBrowserSdk({
        baseUrl: 'https://baas.pool.example.com',
        s2sToken: 'cfx_s2s_pool',
        tenantId: 'pool-tenant',
        webhookSecret: 'pool_secret_1',
        fetchImpl
    });

    const oauthSess = await sdk.openOAuthOnboarding({
        oauthUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=abc',
        operatorId: 'op-pool-1',
        proxy: { type: 'socks5', host: '203.0.113.10', port: 1080 },
        fingerprintPreset: 'win11-chrome-1080p',
        callbackPattern: '/oauth/callback',
        redirectHosts: ['localhost', '127.0.0.1'],
        loopbackPorts: [51121],
        autoCloseOnCallback: true,
        promoteOnClose: { deviceId: 'dev-promo-1', saveStorageState: true },
        webhookUrl: 'https://pool.example.com/hooks/oauth',
        maxDurationSec: 900
    });
    assert.equal(oauthSess.sessionId, 'pool-sess-1');
    assert.equal(oauthSess.viewerUrl, 'https://baas.pool.example.com/viewer.html?ticket=cfx_tkt_pool&embed=1');
    assert.equal(calls[0].body.sessionMode, 'ephemeral');
    assert.equal(calls[0].body.executionPolicy, 'cloud_only');
    assert.equal(calls[0].body.startUrl, 'https://accounts.google.com/o/oauth2/v2/auth?client_id=abc');
    assert.deepEqual(calls[0].body.captureCallback, {
        autoCloseOnCallback: true,
        urlPattern: '/oauth/callback',
        redirectHosts: ['localhost', '127.0.0.1'],
        loopbackPorts: [51121]
    });
    assert.deepEqual(calls[0].body.promoteOnClose, { deviceId: 'dev-promo-1', saveStorageState: true });
    assert.equal('watermarkText' in calls[0].body, false, 'dead watermarkText parameter must not be emitted');

    // P1-3: omitting callbackPattern/redirectHosts/loopbackPorts MUST NOT send an empty captureCallback object
    await sdk.openOAuthOnboarding({
        oauthUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=no-cb',
        operatorId: 'op-pool-nocb',
        promoteOnClose: true,
        watermarkText: 'should-be-ignored'
    });
    assert.equal('captureCallback' in calls[1].body, false, 'must omit captureCallback when no callback matcher is provided');
    assert.equal(calls[1].body.promoteOnClose, true, 'boolean promoteOnClose remains preserved');
    assert.equal('watermarkText' in calls[1].body, false, 'watermarkText must be omitted even if passed');

    await sdk.openPoolAccount({
        accountId: 'acct-9001',
        operatorId: 'op-pool-2',
        maxDurationSec: 1200,
        embed: false
    });
    assert.equal(calls[2].body.sessionMode, 'persistent');
    assert.equal(calls[2].body.subjectId, 'acct-9001');
    assert.equal('watermarkText' in calls[2].body, false);

    // Webhook verification with explicit timestamp AND convenient headers object / Headers instance
    const rawBody = JSON.stringify({ event: 'callback.captured', code: 'xyz' });
    const sig = signWebhookPayload({ rawBody, secret: 'pool_secret_1', timestamp: '1735200000' });
    assert.equal(sdk.verifyOAuthWebhook({ rawBody, signatureHeader: sig, timestamp: '1735200000' }), true);
    assert.equal(sdk.verifyOAuthWebhook({ rawBody, signatureHeader: sig, timestamp: '1735200999' }), false);
    assert.equal(
        sdk.verifyOAuthWebhook({
            rawBody,
            headers: { 'X-Camoufox-Signature-256': sig, 'X-Camoufox-Timestamp': '1735200000' },
            toleranceSec: 300,
            nowSec: 1735200100
        }),
        true
    );
    assert.equal(
        sdk.verifyOAuthWebhook({
            rawBody,
            headers: new Headers({ 'X-Camoufox-Signature-256': sig, 'X-Camoufox-Timestamp': '1735200000' }),
            toleranceSec: 300,
            nowSec: 1735200100
        }),
        true
    );

    // Modal helper wires OAuth callback + auto-closes on stopped + unsubscribes cleanly
    const { documentObj, windowObj, body } = makeMockDom();
    let oauthCallbackHit = null;
    const modal = poolSdkMod.mountOAuthOnboardingModal(oauthSess.viewerUrl, {
        allowedOrigin: 'https://baas.pool.example.com',
        sessionId: 'pool-sess-1',
        onOAuthCallback: (evt) => { oauthCallbackHit = evt; },
        windowObj,
        documentObj
    });
    assert.equal(body.children.length, 1);
    windowObj.emitMessage('https://baas.pool.example.com', {
        type: 'cfx:oauth-callback',
        sessionId: 'pool-sess-1',
        callback: { captured: true, state: 'st-1' }
    });
    assert.equal(oauthCallbackHit?.callback?.state, 'st-1');
    windowObj.emitMessage('https://baas.pool.example.com', {
        type: 'cfx:stopped',
        sessionId: 'pool-sess-1'
    });
    assert.equal(body.children.length, 0);
    assert.equal(windowObj.getListenerCount(), 0);
    modal.close();
});

// ============================================================================
// 3. Project-Dedicated SDK: sdk-promo
// ============================================================================

test('P3.2 sdk-promo: minimal passthrough skeleton without invented watermark/clipboard/policy restrictions', async () => {
    assert.equal(promoSdkMod.SDK_PRODUCT_ID, 'sdk-promo');
    assert.equal('fetchPromoPolicy' in promoSdkMod, false, 'invented fetchPromoPolicy must be removed');

    const { fetchImpl, calls } = makeMockFetch(({ method, url }) => {
        if (method === 'POST' && url.endsWith('/api/cloud/v1/sessions')) {
            return {
                status: 201,
                json: {
                    sessionId: 'promo-sess-1',
                    launchTicket: 'cfx_tkt_promo',
                    viewerUrl: '/viewer.html?ticket=cfx_tkt_promo&embed=1'
                }
            };
        }
        return { status: 200, json: { ok: true } };
    });

    const sdk = promoSdkMod.createPromoBrowserSdk({
        baseUrl: 'https://promo.example.com',
        s2sToken: 'cfx_s2s_promo',
        tenantId: 'promo-tenant',
        webhookSecret: 'promo_secret_1',
        fetchImpl
    });
    assert.equal('fetchPromoPolicy' in sdk, false, 'sdk-promo skeleton must not expose invented fetchPromoPolicy');

    const sess = await sdk.openPromoBrowser({
        startUrl: 'https://promo-target.example.com/campaign',
        operatorId: 'agent-007',
        maxDurationSec: 7200
    });
    assert.equal(sess.sessionId, 'promo-sess-1');
    const createBody = calls[0].body;
    assert.equal(createBody.executionPolicy, 'cloud_only');
    assert.equal(createBody.sessionMode, 'ephemeral');
    assert.equal(createBody.startUrl, 'https://promo-target.example.com/campaign');
    assert.equal(createBody.operatorId, 'agent-007');
    assert.equal(createBody.embed, true);
    assert.equal(createBody.maxDurationSec, 7200, 'skeleton must not clamp maxDurationSec to hardcoded 3600');
    assert.equal('clipboardMode' in createBody, false, 'skeleton must not force clipboardMode');
    assert.equal('forceWatermark' in createBody, false, 'skeleton must not force watermark');
    assert.equal('watermarkText' in createBody, false, 'skeleton must not invent watermarkText');

    // Persistent passthrough mode works when explicitly requested
    await sdk.openPromoBrowser({
        sessionMode: 'persistent',
        subjectId: 'promo-subj-1',
        operatorId: 'agent-008',
        embed: false
    });
    assert.equal(calls[1].body.sessionMode, 'persistent');
    assert.equal(calls[1].body.subjectId, 'promo-subj-1');
    assert.equal(calls[1].body.embed, false);

    // Webhook verification
    const rawBody = JSON.stringify({ event: 'session.stopped', sessionId: 'promo-sess-1' });
    const sig = signWebhookPayload({ rawBody, secret: 'promo_secret_1' });
    assert.equal(sdk.verifyPromoWebhook({ rawBody, signatureHeader: sig }), true);

    // Modal helper mounts & cleans up on expired
    const { documentObj, windowObj, body } = makeMockDom();
    let expiredHit = false;
    promoSdkMod.mountPromoBrowserModal(sess.viewerUrl, {
        allowedOrigin: 'https://promo.example.com',
        sessionId: 'promo-sess-1',
        onExpired: () => { expiredHit = true; },
        windowObj,
        documentObj
    });
    assert.equal(body.children.length, 1);
    windowObj.emitMessage('https://promo.example.com', { type: 'cfx:expired', sessionId: 'promo-sess-1' });
    assert.equal(expiredHit, true);
    assert.equal(body.children.length, 0);
    assert.equal(windowObj.getListenerCount(), 0);
});

// ============================================================================
// 4. Cross-Project Zero Leakage, Browser Compatibility & Strict Dep Boundaries
// ============================================================================

test('P3.2 isolation: sdk-core has 0 node:* imports; project SDKs have 0 cross-project markers and pass dep-boundary-guard --strict', () => {
    const coreFiles = ['client.mjs', 'embed.mjs', 'index.mjs'];
    const coreCombined = coreFiles
        .map((f) => fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'shared', 'sdk-core', f), 'utf8'))
        .join('\n');
    assert.doesNotMatch(coreCombined, /['"]node:/, 'sdk-core must have zero node:* imports for browser compatibility');

    const poolManifest = loadProductManifest('sdk-pool-platform', { repoRoot: REPO_ROOT });
    const promoManifest = loadProductManifest('sdk-promo', { repoRoot: REPO_ROOT });

    const poolSrc = fs.readFileSync(path.join(REPO_ROOT, 'extensions', 'pool-platform', 'sdk', 'index.mjs'), 'utf8');
    const promoSrc = fs.readFileSync(path.join(REPO_ROOT, 'extensions', 'promo-channel', 'sdk', 'index.mjs'), 'utf8');

    for (const marker of poolManifest.securityGate.forbiddenSdkMarkers) {
        assert.equal(poolSrc.includes(marker), false, `sdk-pool-platform leaked forbidden marker "${marker}"`);
        assert.equal(coreCombined.includes(marker), false, `sdk-core leaked forbidden marker "${marker}"`);
    }
    for (const marker of promoManifest.securityGate.forbiddenSdkMarkers) {
        assert.equal(promoSrc.includes(marker), false, `sdk-promo leaked forbidden marker "${marker}"`);
        assert.equal(coreCombined.includes(marker), false, `sdk-core leaked forbidden marker "${marker}"`);
    }

    for (const exp of poolManifest.securityGate.expectedExports) {
        assert.ok(exp in poolSdkMod, `sdk-pool-platform missing expected export "${exp}"`);
    }
    for (const exp of promoManifest.securityGate.expectedExports) {
        assert.ok(exp in promoSdkMod, `sdk-promo missing expected export "${exp}"`);
    }

    const depReport = evaluateDepBoundaries({ repoRoot: REPO_ROOT, strict: true });
    assert.equal(
        depReport.ok,
        true,
        `dep-boundary-guard --strict must stay at 0 violations, got: ${JSON.stringify(depReport.violations)}`
    );
});
