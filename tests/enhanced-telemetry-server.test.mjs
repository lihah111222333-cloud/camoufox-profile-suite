import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { createProfileTelemetryObserver } from '../fingerprint/desktop/browser-telemetry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const SERVER_PATH = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs');

const TEST_STATE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'enhanced-tel-srv-'));
process.env.CAMOUFOX_STATE_DIR = TEST_STATE_DIR;
process.env.CAMOUFOX_TEST_MODE = '1';
process.env.CAMOUFOX_TELEMETRY_DISABLED = '1';

let serverHooksPromise = null;
async function getServerHooks() {
    if (!serverHooksPromise) {
        serverHooksPromise = import('../fingerprint/desktop/server.mjs').then((m) => m.__serverTestHooks);
    }
    return serverHooksPromise;
}

test.after(() => {
    try {
        fs.rmSync(TEST_STATE_DIR, { recursive: true, force: true });
    } catch {
        // ignore cleanup errors
    }
});

function createMockPwContext(pages = []) {
    const ctx = new EventEmitter();
    ctx.addInitScriptCalls = 0;
    ctx.addInitScript = async () => {
        ctx.addInitScriptCalls += 1;
        throw new Error('ANTI-DETECT VIOLATION: addInitScript must never be called by telemetry');
    };
    ctx.pages = () => pages;
    return ctx;
}

function createMockPage({ url, evaluateImpl, closed = false }) {
    const page = new EventEmitter();
    page.url = () => url;
    page.isClosed = () => closed;
    page.evaluate = async (fn, ...args) => {
        if (typeof evaluateImpl === 'function') {
            return evaluateImpl(fn, ...args);
        }
        return {};
    };
    return page;
}

test('server.mjs registers capture_page_diagnostic in both RPC allowlists alongside translate_profile_page', async () => {
    const hooks = await getServerHooks();

    assert.equal(hooks.CLIENT_EDITION_ALLOWED_RPC_METHODS.has('translate_profile_page'), true);
    assert.equal(hooks.CLIENT_EDITION_ALLOWED_RPC_METHODS.has('capture_page_diagnostic'), true);
    assert.equal(hooks.ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS.has('translate_profile_page'), true);
    assert.equal(hooks.ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS.has('capture_page_diagnostic'), true);
});

test('buildTelemetryProxySummary, sanitizeTelemetryProfileName, and sanitizeTelemetryHost strip emails, credentials, and query strings', async () => {
    const hooks = await getServerHooks();

    assert.equal(hooks.sanitizeTelemetryProfileName('alice.operator@gmail.com'), '[email]');
    assert.equal(
        hooks.sanitizeTelemetryProfileName('acct socks5://user1:topsecret99@proxy.example.com:1080/path?token=xyz'),
        'acct socks5://[redacted]@proxy.example.com:1080/path'
    );

    assert.equal(hooks.sanitizeTelemetryHost('133.169.2.154'), '133.169.2.154');
    assert.equal(hooks.sanitizeTelemetryHost('socks5://alice:superpass@proxy.example.com:7108/p?secret=1#h'), 'proxy.example.com');
    assert.equal(hooks.sanitizeTelemetryHost('bob:hunter2@198.51.100.7:8080'), '198.51.100.7');
    assert.equal(hooks.sanitizeTelemetryHost('victim.user@example.com'), 'example.com');
    assert.equal(hooks.sanitizeTelemetryHost('[2001:db8::1]:443'), '2001:db8::1');

    const summary = hooks.buildTelemetryProxySummary({
        proxy: {
            id: 'px-1',
            name: 'JP Resi socks5://alice:supersecret@1.2.3.4:1080 token=abc123',
            kind: 'socks5',
            host: 'socks5://hostuser:hostpass@133.169.2.154:7108/sub?api_key=leak99',
            port: 7108,
            username: 'proxy-secret-user',
            password: 'proxy-secret-password',
            server: 'socks5://proxy-secret-user:proxy-secret-password@133.169.2.154:7108',
            url: 'http://user:pass@example.com/rotate?api_key=xyz',
            rotate_url: 'https://rotate.example/ip?secret=topsecret',
            checker_url: 'https://check.example/?token=deadbeef',
            last_country: 'JP',
            last_ip: '133.169.2.154'
        },
        relay: {
            engine: 'xfrpc-netd',
            udpMode: 'socks5-udp',
            dnsMode: 'xfrpc-private-doh+dot-local',
            dnsDisguise: 'xfrpc-private-dns'
        },
        ipv4Only: true
    });

    assert.equal(summary.id, 'px-1');
    assert.equal(summary.kind, 'socks5');
    assert.equal(summary.host, '133.169.2.154');
    assert.equal(summary.port, 7108);
    assert.equal(summary.country, 'JP');
    assert.equal(summary.egress, '133.169.2.154');
    assert.equal(summary.engine, 'xfrpc-netd');
    assert.equal(summary.ipv4Only, true);

    const serialized = JSON.stringify(summary);
    assert.equal(serialized.includes('proxy-secret-user'), false);
    assert.equal(serialized.includes('proxy-secret-password'), false);
    assert.equal(serialized.includes('hostuser'), false);
    assert.equal(serialized.includes('hostpass'), false);
    assert.equal(serialized.includes('leak99'), false);
    assert.equal(serialized.includes('supersecret'), false);
    assert.equal(serialized.includes('topsecret'), false);
    assert.equal(serialized.includes('deadbeef'), false);
    assert.equal(serialized.includes('abc123'), false);
    assert.equal('username' in summary, false);
    assert.equal('password' in summary, false);
});

test('capture_page_diagnostic RPC enforces session and error-code contracts matching browser-hud.py', async () => {
    const hooks = await getServerHooks();

    // Missing profileId -> 400
    await assert.rejects(
        () => hooks.handleRpc('capture_page_diagnostic', {}),
        (err) => err?.status === 400
    );

    // Window not open -> 409 window_not_open
    await assert.rejects(
        () => hooks.handleRpc('capture_page_diagnostic', { profileId: 'missing-prof' }),
        (err) => err?.status === 409 && err?.code === 'window_not_open'
    );

    // Closing session -> 409 window_not_open
    const closingId = 'closing-prof';
    hooks.activeLocalProcesses.set(closingId, {
        profileId: closingId,
        closing: true,
        pwContext: createMockPwContext([])
    });
    try {
        await assert.rejects(
            () => hooks.handleRpc('capture_page_diagnostic', { profileId: closingId }),
            (err) => err?.status === 409 && err?.code === 'window_not_open'
        );
    } finally {
        hooks.activeLocalProcesses.delete(closingId);
    }

    // Direct launch (no pwContext) -> 409 direct_launch_unsupported
    const directId = 'direct-prof';
    hooks.activeLocalProcesses.set(directId, {
        profileId: directId,
        closing: false,
        pwContext: null
    });
    try {
        await assert.rejects(
            () => hooks.handleRpc('capture_page_diagnostic', { profileId: directId }),
            (err) => err?.status === 409 && err?.code === 'direct_launch_unsupported'
        );
    } finally {
        hooks.activeLocalProcesses.delete(directId);
    }

    // Open session with only internal/start pages -> ok: false, code: 'no_web_page'
    const internalOnlyId = 'internal-only-prof';
    const internalCtx = createMockPwContext([
        createMockPage({ url: 'about:blank' }),
        createMockPage({ url: 'file:///tmp/profile/start.html' })
    ]);
    hooks.activeLocalProcesses.set(internalOnlyId, {
        profileId: internalOnlyId,
        profileName: 'Internal Only',
        closing: false,
        pwContext: internalCtx
    });
    try {
        const res = await hooks.handleRpc('capture_page_diagnostic', { profileId: internalOnlyId, source: 'hud' });
        assert.equal(res.ok, false);
        assert.equal(res.code, 'no_web_page');
        assert.equal(res.flushed, false);
        assert.equal(res.eventId, null);
        assert.equal(res.summary, null);
    } finally {
        hooks.activeLocalProcesses.delete(internalOnlyId);
    }

    // Stalled evaluate -> ok: false, code: 'diagnostic_timeout'
    const timeoutId = 'timeout-prof';
    const stalledPage = createMockPage({
        url: 'https://claude.ai/login',
        evaluateImpl: () => new Promise(() => {})
    });
    hooks.activeLocalProcesses.set(timeoutId, {
        profileId: timeoutId,
        profileName: 'Timeout Test',
        closing: false,
        pwContext: createMockPwContext([stalledPage])
    });
    try {
        const res = await hooks.handleRpc('capture_page_diagnostic', {
            profileId: timeoutId,
            source: 'hud',
            timeoutMs: 80
        });
        assert.equal(res.ok, false);
        assert.equal(res.code, 'diagnostic_timeout');
        assert.equal(res.flushed, false);
    } finally {
        hooks.activeLocalProcesses.delete(timeoutId);
    }
});

test('capture_page_diagnostic captures sanitized snapshot, invokes telemetry.capture + immediate telemetry.flush, and stays fail-safe', async () => {
    const hooks = await getServerHooks();
    const capturedEvents = [];
    let flushCalls = 0;

    const prevTel = hooks.setAdminTelemetryForTests({
        isEnabled: () => true,
        getQueueSize: () => 0,
        capture(ev) {
            capturedEvents.push(ev);
            return ev;
        },
        async flush() {
            flushCalls += 1;
            return { ok: true, sent: 1, queued: 0 };
        }
    });

    const profileId = 'diag-happy-prof';
    const rawEmailProfileName = 'operator.secret@company.io socks5://u2:p2@1.2.3.4:1080';
    const observer = createProfileTelemetryObserver({
        profileId,
        profileName: hooks.sanitizeTelemetryProfileName(rawEmailProfileName),
        proxySummary: hooks.buildTelemetryProxySummary({
            proxy: {
                id: 'px-jp-1',
                kind: 'socks5',
                host: '133.169.2.154',
                port: 7108,
                username: 'hidden-user',
                password: 'hidden-password',
                last_country: 'JP',
                last_ip: '133.169.2.154'
            },
            relay: { engine: 'xfrpc-netd' },
            ipv4Only: true
        }),
        emitEvent: (ev) => {
            capturedEvents.push(ev);
        }
    });

    // Simulate Layer 1 net anomalies (1 noise IPv6 probe + 1 real critical anomaly)
    observer.recordNetAnomaly({
        source: 'netd',
        targetHost: 'brunhild.challenges.cloudflare.com',
        targetPort: 443,
        repCode: 3,
        reason: 'upstream_socks_rejected',
        stage: 'connect'
    });
    observer.recordNetAnomaly({
        source: 'netd',
        targetHost: 'challenges.cloudflare.com',
        targetPort: 443,
        repCode: 1,
        reason: 'upstream_socks_rejected',
        stage: 'connect'
    });

    const webPage = createMockPage({
        url: 'https://claude.ai/login?token=secret_query_token&email=victim@example.com#frag_secret',
        evaluateImpl: () => ({
            url: 'https://claude.ai/login?token=secret_query_token#frag_secret',
            title: 'Log in - Claude',
            readyState: 'complete',
            visibilityState: 'visible',
            hasFocus: true,
            viewport: { innerWidth: 1440, innerHeight: 900, devicePixelRatio: 2 },
            activeElement: { tag: 'body', id: null, role: null, type: null, disabled: false, ariaDisabled: false },
            iframes: [
                {
                    src: 'https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile?k=secret_k',
                    width: 300,
                    height: 65,
                    visible: true,
                    isCloudflareChallenge: true,
                    isGoogleGsi: false
                },
                {
                    src: 'https://accounts.google.com/gsi/iframe/select?client_id=secret_cid',
                    width: 360,
                    height: 220,
                    visible: true,
                    isCloudflareChallenge: false,
                    isGoogleGsi: true
                }
            ],
            challengeSignals: {
                hasCloudflareChallenge: true,
                hasTurnstile: true,
                hasGoogleOneTap: true,
                matchedSelectors: ['.cf-turnstile', '#credential_picker_container']
            },
            interactiveButtons: [
                {
                    label: 'Continue with Google',
                    tag: 'button',
                    disabled: false,
                    ariaDisabled: false,
                    pointerEvents: 'auto',
                    opacity: '1',
                    rect: { x: 500, y: 400, width: 280, height: 44 },
                    occluded: true,
                    topHitTag: 'iframe',
                    topHitId: 'cf-overlay',
                    topHitClass: 'turnstile-overlay',
                    topHitIsIframe: true,
                    topHitPointerEvents: 'auto'
                },
                {
                    label: 'Continue with email',
                    tag: 'button',
                    disabled: true,
                    ariaDisabled: false,
                    pointerEvents: 'auto',
                    opacity: '0.5',
                    rect: { x: 500, y: 460, width: 280, height: 44 },
                    occluded: false,
                    topHitTag: 'button',
                    topHitId: null,
                    topHitClass: null,
                    topHitIsIframe: false,
                    topHitPointerEvents: 'auto'
                }
            ],
            fixedOverlays: []
        })
    });
    const pwCtx = createMockPwContext([webPage]);

    // Passive attach must never invoke addInitScript
    assert.equal(observer.attachPwContext(pwCtx), true);
    assert.equal(pwCtx.addInitScriptCalls, 0);

    // Emit a passive browser-net-error on the page
    webPage.emit('response', {
        status: () => 403,
        statusText: () => 'Forbidden',
        url: () => 'https://claude.ai/api/auth/session?session_token=leaked_tok',
        request: () => ({ method: () => 'POST', resourceType: () => 'fetch' })
    });

    hooks.activeLocalProcesses.set(profileId, {
        profileId,
        profileName: rawEmailProfileName,
        closing: false,
        pwContext: pwCtx,
        telemetryObserver: observer,
        lastVpnTelemetry: {
            vpnEffective: true,
            activeEngine: 'xfrpc-netd',
            observedExitIp: '133.169.2.154',
            exitIpVerified: true
        },
        lastSelfAudit: {
            status: 'pass',
            fingerprintEffective: true,
            webrtcLeakDetected: false,
            passedCount: 18,
            totalCount: 18,
            allPassed: true
        },
        relay: {
            engine: 'xfrpc-netd',
            getRecentNetdLines: () => [
                '[WRN] [fwd_local] sk5_upstream_fail target=challenges.cloudflare.com:443 rep=1 proxy=socks5://u:p@1.2.3.4:1080'
            ]
        }
    });

    try {
        const res = await hooks.handleRpc('capture_page_diagnostic', { profileId, source: 'hud' });
        assert.equal(res.ok, true);
        assert.equal(res.flushed, true);
        assert.match(String(res.eventId || ''), /^diag-/);
        assert.equal(res.summary.occludedCount, 1);
        assert.equal(res.summary.disabledCount, 1);
        assert.equal(res.summary.hasChallenge, true);
        assert.equal(res.summary.hasGoogleOneTap, true);
        assert.equal(res.summary.netErrorCount, 1);
        assert.equal(res.summary.netAnomalyCount, 1);
        assert.equal(res.summary.urlHost, 'claude.ai');
        assert.equal(flushCalls, 1);

        const snapEv = capturedEvents.find((e) => e.category === 'page-diagnostic-snapshot');
        assert.ok(snapEv, 'Expected page-diagnostic-snapshot telemetry event');
        assert.equal(snapEv.level, 'info');
        assert.equal(snapEv.context.eventId, res.eventId);
        assert.equal(snapEv.context.source, 'hud');
        assert.equal(snapEv.context.vpnEffective.vpnEffective, true);
        assert.equal(snapEv.context.selfAudit.allPassed, true);
        assert.equal(snapEv.context.recentNetdLines.length, 1);
        assert.equal(snapEv.context.recentNetAnomalies.length, 2);
        assert.equal(snapEv.context.recentBrowserNetErrors.length, 1);

        // Zero credential/query/email leaks across all captured events
        const serializedAll = JSON.stringify(capturedEvents);
        assert.equal(serializedAll.includes('hidden-password'), false);
        assert.equal(serializedAll.includes('hidden-user'), false);
        assert.equal(serializedAll.includes('secret_query_token'), false);
        assert.equal(serializedAll.includes('frag_secret'), false);
        assert.equal(serializedAll.includes('victim@example.com'), false);
        assert.equal(serializedAll.includes('secret_k'), false);
        assert.equal(serializedAll.includes('secret_cid'), false);
        assert.equal(serializedAll.includes('leaked_tok'), false);
        assert.equal(serializedAll.includes('u:p@1.2.3.4'), false);
        assert.equal(serializedAll.includes('operator.secret@company.io'), false);
        assert.equal(serializedAll.includes('u2:p2@1.2.3.4'), false);

        // Conservative flushed checks:
        // 1) capture returns null (e.g. telemetry disabled/disposed) -> flushed MUST be false even if flush returns ok:true, queued:0
        let nullCaptureFlushCalled = 0;
        hooks.setAdminTelemetryForTests({
            isEnabled: () => false,
            capture: () => null,
            async flush() {
                nullCaptureFlushCalled += 1;
                return { ok: true, sent: 0, queued: 0 };
            }
        });
        const disabledRes = await hooks.handleRpc('capture_page_diagnostic', { profileId, source: 'hud' });
        assert.equal(disabledRes.ok, true);
        assert.equal(disabledRes.flushed, false);
        assert.equal(nullCaptureFlushCalled, 0);

        // 2) capture returns null even when isEnabled is true -> flushed MUST be false and flush not called
        hooks.setAdminTelemetryForTests({
            isEnabled: () => true,
            capture: () => null,
            async flush() {
                nullCaptureFlushCalled += 1;
                return { ok: true, sent: 0, queued: 0 };
            }
        });
        const nullCaptureRes = await hooks.handleRpc('capture_page_diagnostic', { profileId, source: 'hud' });
        assert.equal(nullCaptureRes.ok, true);
        assert.equal(nullCaptureRes.flushed, false);
        assert.equal(nullCaptureFlushCalled, 0);

        // 3) flush fails (ok: false, queued: 1) -> flushed MUST be false
        hooks.setAdminTelemetryForTests({
            capture: (ev) => ev,
            getQueueSize: () => 1,
            async flush() {
                return { ok: false, sent: 0, queued: 1, error: 'ECONNREFUSED' };
            }
        });
        const failFlushRes = await hooks.handleRpc('capture_page_diagnostic', { profileId, source: 'hud' });
        assert.equal(failFlushRes.ok, true);
        assert.equal(failFlushRes.flushed, false);

        // 4) flush reports ok: true with backlog queued > 0 -> flushed MUST be false
        hooks.setAdminTelemetryForTests({
            capture: (ev) => ev,
            getQueueSize: () => 4,
            async flush() {
                return { ok: true, sent: 50, queued: 4 };
            }
        });
        const backlogRes = await hooks.handleRpc('capture_page_diagnostic', { profileId, source: 'hud' });
        assert.equal(backlogRes.ok, true);
        assert.equal(backlogRes.flushed, false);

        // 5) flush reports ok: true, queued: 0 but getQueueSize() > 0 -> flushed MUST be false
        hooks.setAdminTelemetryForTests({
            capture: (ev) => ev,
            getQueueSize: () => 2,
            async flush() {
                return { ok: true, sent: 1, queued: 0 };
            }
        });
        const residualQueueRes = await hooks.handleRpc('capture_page_diagnostic', { profileId, source: 'hud' });
        assert.equal(residualQueueRes.ok, true);
        assert.equal(residualQueueRes.flushed, false);

        // 6) flush reports skipped: true -> flushed MUST be false
        hooks.setAdminTelemetryForTests({
            capture: (ev) => ev,
            getQueueSize: () => 0,
            async flush() {
                return { ok: true, skipped: true, sent: 0, queued: 0 };
            }
        });
        const skippedRes = await hooks.handleRpc('capture_page_diagnostic', { profileId, source: 'hud' });
        assert.equal(skippedRes.ok, true);
        assert.equal(skippedRes.flushed, false);

        // 7) Fail-safe check: throwing telemetry client must not break capture_page_diagnostic
        hooks.setAdminTelemetryForTests({
            capture() {
                throw new Error('telemetry capture boom');
            },
            async flush() {
                throw new Error('telemetry flush boom');
            }
        });
        const failSafeRes = await hooks.handleRpc('capture_page_diagnostic', { profileId, source: 'hud' });
        assert.equal(failSafeRes.ok, true);
        assert.equal(failSafeRes.flushed, false);
        assert.match(String(failSafeRes.eventId || ''), /^diag-/);
    } finally {
        observer.detach();
        hooks.activeLocalProcesses.delete(profileId);
        hooks.setAdminTelemetryForTests(prevTel);
    }
});

test('profile.setRelayUpstream emits sanitized profile-session proxy-switch telemetry and updates observer proxySummary', async () => {
    const hooks = await getServerHooks();
    const capturedEvents = [];
    const prevTel = hooks.setAdminTelemetryForTests({
        capture(ev) {
            capturedEvents.push(ev);
            return ev;
        },
        async flush() {
            return { ok: true, sent: 1, queued: 0 };
        }
    });

    const state = hooks.loadState();
    const profileId = 'prof-hot-switch-test';
    const oldProxyId = 'px-old-1';
    const newProxyId = 'px-new-2';

    state.profiles = state.profiles.filter((p) => p.id !== profileId);
    state.proxies = state.proxies.filter((p) => p.id !== oldProxyId && p.id !== newProxyId);
    state.proxies.push(
        {
            id: oldProxyId,
            name: 'Old US Proxy',
            kind: 'socks5',
            host: '10.20.30.40',
            port: 1080,
            username: 'old-secret-user',
            password: 'old-secret-password',
            last_country: 'US',
            last_ip: '10.20.30.40'
        },
        {
            id: newProxyId,
            name: 'New JP Proxy',
            kind: 'socks5',
            host: 'socks5://inlineuser:inlinepass@133.169.2.155:7109/x?token=inline_tok',
            port: 7109,
            username: 'new-secret-user',
            password: 'new-secret-password',
            last_country: 'JP',
            last_ip: '133.169.2.155'
        }
    );
    state.profiles.push({
        id: profileId,
        name: 'hot.switch.user@gmail.com socks5://puser:ppass@9.9.9.9:1080',
        proxy_id: oldProxyId,
        allow_no_proxy: false
    });
    hooks.saveState(state);

    let updatedSummary = null;
    const mockRelay = {
        engine: 'xfrpc-netd',
        setUpstream(upstream) {
            return upstream?.kind === 'socks5';
        }
    };
    hooks.activeLocalProcesses.set(profileId, {
        profileId,
        profileName: 'Hot Switch Profile',
        relay: mockRelay,
        telemetryObserver: {
            setProxySummary(next) {
                updatedSummary = next;
            }
        }
    });

    const prevNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'test';
    try {
        const res = await hooks.handleRpc('profile.setRelayUpstream', {
            profileId,
            proxyId: newProxyId
        });
        assert.equal(res.ok, true);
        assert.equal(updatedSummary?.id, newProxyId);
        assert.equal(updatedSummary?.country, 'JP');
        assert.equal(updatedSummary?.host, '133.169.2.155');

        const switchEv = capturedEvents.find(
            (e) => e.category === 'profile-session' && e.context?.action === 'proxy-switch'
        );
        assert.ok(switchEv, 'Expected profile-session proxy-switch telemetry event');
        assert.equal(switchEv.context.profileId, profileId);
        assert.equal(switchEv.context.previousProxyId, oldProxyId);
        assert.equal(switchEv.context.proxyId, newProxyId);
        assert.equal(switchEv.context.country, 'JP');
        assert.equal(switchEv.context.proxySummary?.host, '133.169.2.155');

        const serialized = JSON.stringify(switchEv);
        assert.equal(serialized.includes('new-secret-user'), false);
        assert.equal(serialized.includes('new-secret-password'), false);
        assert.equal(serialized.includes('old-secret-user'), false);
        assert.equal(serialized.includes('old-secret-password'), false);
        assert.equal(serialized.includes('inlineuser'), false);
        assert.equal(serialized.includes('inlinepass'), false);
        assert.equal(serialized.includes('inline_tok'), false);
        assert.equal(serialized.includes('hot.switch.user@gmail.com'), false);
        assert.equal(serialized.includes('puser:ppass'), false);
        assert.equal(switchEv.message.includes('133.169.2.155'), true);
    } finally {
        if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = prevNodeEnv;
        hooks.activeLocalProcesses.delete(profileId);
        hooks.setAdminTelemetryForTests(prevTel);
    }
});

test('server.mjs wires profile-session open/close, net-anomaly forwarding, passive attachPwContext, and detach cleanly', () => {
    const src = fs.readFileSync(SERVER_PATH, 'utf8');

    assert.match(src, /import\s*\{[\s\S]*createProfileTelemetryObserver[\s\S]*\}\s*from\s*'\.\/browser-telemetry\.mjs'/);
    assert.match(src, /profileName:\s*safeTelemetryProfileName/);
    assert.match(src, /onNetAnomaly:\s*forwardProfileNetAnomaly/);
    assert.match(src, /session\.telemetryObserver\?\.attachPwContext\?\.\(pwContext\)/);
    assert.match(src, /session\.telemetryObserver\?\.detach\?\.\(\)/);
    assert.match(src, /category:\s*'profile-session'[\s\S]*?action:\s*'open'/);
    assert.match(src, /category:\s*'profile-session'[\s\S]*?action:\s*'close'[\s\S]*?durationMs[\s\S]*?exitReason[\s\S]*?anomalyCounts/);
    assert.match(src, /category:\s*'profile-session'[\s\S]*?action:\s*'proxy-switch'/);
    assert.match(src, /lastVpnTelemetry:\s*vpnTelemetrySnapshot\?\.context\s*\|\|\s*null/);
    assert.match(src, /session\.lastSelfAudit\s*=/);
    assert.match(src, /case\s*'capture_page_diagnostic':\s*\n\s*return\s+captureProfilePageDiagnostic\(state,\s*params\);/);
});
