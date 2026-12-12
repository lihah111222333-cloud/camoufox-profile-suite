// SPDX-License-Identifier: AGPL-3.0-or-later
// Unit tests for the Ping0 visitor-session collector.
// No browser is ever launched: a fake launcher is injected through the test hooks.

import test from 'node:test';
import assert from 'node:assert/strict';

process.env.PING0_GATE = 'on';

const {
    solvePing0Gate,
    ping0Session,
    ping0GateStats,
    resetPing0Gate,
    closePing0Gate,
    __ping0GateTestHooks
} = await import('../fingerprint/desktop/ping0-gate.mjs');

const clock = { t: 1_000_000 };
__ping0GateTestHooks.now = () => clock.t;
__ping0GateTestHooks.idleCloseMs = 60 * 60 * 1000;
__ping0GateTestHooks.ttlMs = 55_000;

function makeHarness(overrides = {}) {
    const state = {
        launches: 0,
        pageOpens: 0,
        gotos: 0,
        activePages: 0,
        maxConcurrentPages: 0,
        closedPages: 0,
        cookies: [],
        html: '<html><body><div id="captcha-element" class="cf-turnstile"></div></body></html>',
        ua: 'UA-BROWSER-FAKE',
        gotoError: null,
        gotoDelayMs: 0,
        ...overrides
    };

    const page = {
        async goto() {
            state.gotos += 1;
            if (state.gotoDelayMs) await new Promise((r) => setTimeout(r, state.gotoDelayMs));
            if (state.gotoError) throw state.gotoError;
        },
        async waitForLoadState() {},
        async evaluate() { return state.ua; },
        async content() { return state.html; },
        async close() {
            state.activePages = Math.max(0, state.activePages - 1);
            state.closedPages += 1;
        }
    };

    const context = {
        async cookies() { return state.cookies; },
        async newPage() {
            state.pageOpens += 1;
            state.activePages += 1;
            state.maxConcurrentPages = Math.max(state.maxConcurrentPages, state.activePages);
            return page;
        }
    };

    const browser = {
        isConnected: () => true,
        async newContext() { return context; },
        async close() {}
    };

    __ping0GateTestHooks.launch = async () => {
        state.launches += 1;
        return browser;
    };

    return state;
}

test.after(async () => {
    await closePing0Gate();
    __ping0GateTestHooks.launch = null;
});

test('solvePing0Gate returns the visitor session cookie, UA and rendered HTML', async () => {
    resetPing0Gate();
    await closePing0Gate();
    clock.t = 1_000_000;
    const state = makeHarness({
        cookies: [
            { name: 'token', value: 'tok-123', domain: 'ping0.cc' },
            { name: 'tokentype', value: 'cf', domain: 'ping0.cc' }
        ]
    });

    const solved = await solvePing0Gate({ ip: '203.0.113.9' });
    assert.equal(solved.ok, true, JSON.stringify(solved));
    assert.equal(solved.token, 'tok-123');
    assert.equal(solved.tokentype, 'cf');
    assert.equal(solved.ua, 'UA-BROWSER-FAKE');
    assert.match(solved.html, /captcha-element/);
    assert.equal(state.launches, 1);
    assert.equal(state.closedPages, 1, 'page must always be closed');
    await closePing0Gate();
});

test('solvePing0Gate reports no_cookie after the timeout budget and keeps a diagnostic snippet', async () => {
    resetPing0Gate();
    await closePing0Gate();
    clock.t = 2_000_000;
    const state = makeHarness({ cookies: [], html: '<html>guide page</html>' });

    const solved = await solvePing0Gate({ ip: '203.0.113.10', timeoutMs: 600 });
    assert.equal(solved.ok, false);
    assert.equal(solved.reason, 'no_cookie');
    assert.match(solved.lastHtml, /guide page/);
    assert.equal(state.launches, 1);
    await closePing0Gate();
});

test('ping0Session reuses the cached session for 55s and re-collects afterwards', async () => {
    resetPing0Gate();
    await closePing0Gate();
    clock.t = 3_000_000;
    const state = makeHarness({
        cookies: [{ name: 'token', value: 'tok-ttl', domain: 'ping0.cc' }]
    });

    const first = await ping0Session({ ip: '203.0.113.11' });
    assert.equal(first.ok, true);
    assert.equal(first.cached, false);

    clock.t += 30_000;
    const second = await ping0Session({ ip: '203.0.113.12' });
    assert.equal(second.ok, true);
    assert.equal(second.cached, true);
    assert.equal(second.token, 'tok-ttl');
    assert.equal(state.launches, 1, 'cached hit must not relaunch the browser');

    clock.t += 26_000; // past the 55s TTL
    const third = await ping0Session({ ip: '203.0.113.13' });
    assert.equal(third.ok, true);
    assert.equal(third.cached, false);
    assert.equal(state.pageOpens, 2, 'an expired session must trigger a fresh page load');
    assert.equal(state.launches, 1, 'the warm browser process is reused across solves');

    const stats = ping0GateStats();
    assert.equal(stats.solves, 2);
    assert.equal(stats.hits, 1);
    assert.equal(stats.misses, 2);
    await closePing0Gate();
});

test('three consecutive failures put the collector into a 10 minute cooldown', async () => {
    resetPing0Gate();
    await closePing0Gate();
    clock.t = 4_000_000;
    makeHarness({ gotoError: new Error('launch exploded') });

    for (let i = 0; i < 3; i += 1) {
        const failed = await solvePing0Gate({ ip: '203.0.113.20', timeoutMs: 500 });
        assert.equal(failed.ok, false);
        assert.equal(failed.reason, 'launch_failed');
    }

    const during = await solvePing0Gate({ ip: '203.0.113.21', timeoutMs: 500 });
    assert.equal(during.ok, false);
    assert.equal(during.reason, 'cooldown');
    assert.ok(during.retryAfterMs > 0);

    const stats = ping0GateStats();
    assert.equal(stats.failures, 0, 'solve failures are tracked by ping0Session, not by the counter reset');
    assert.ok(stats.cooldownRemainingMs > 0);

    resetPing0Gate({ clearCooldown: true });
    clock.t += 11 * 60 * 1000;
    const recovered = await ping0GateStats();
    assert.equal(recovered.cooldownRemainingMs, 0);
    await closePing0Gate();
});

test('concurrent callers share one serialized page load', async () => {
    resetPing0Gate();
    await closePing0Gate();
    clock.t = 5_000_000;
    const state = makeHarness({
        cookies: [{ name: 'token', value: 'tok-serial', domain: 'ping0.cc' }],
        gotoDelayMs: 60
    });

    const results = await Promise.all([
        solvePing0Gate({ ip: '203.0.113.30' }),
        solvePing0Gate({ ip: '203.0.113.31' }),
        solvePing0Gate({ ip: '203.0.113.32' })
    ]);
    assert.ok(results.every((r) => r.ok), JSON.stringify(results));
    assert.equal(state.maxConcurrentPages, 1, 'page loads must never overlap');
    await closePing0Gate();
});

test('PING0_GATE=off short-circuits both entry points', async () => {
    resetPing0Gate();
    await closePing0Gate();
    const previous = process.env.PING0_GATE;
    process.env.PING0_GATE = 'off';
    try {
        const solved = await solvePing0Gate({ ip: '203.0.113.40' });
        assert.equal(solved.ok, false);
        assert.equal(solved.reason, 'disabled');
        const sessionResult = await ping0Session({ ip: '203.0.113.40' });
        assert.equal(sessionResult.ok, false);
        assert.equal(sessionResult.reason, 'disabled');
    } finally {
        process.env.PING0_GATE = previous ?? 'on';
    }
    await closePing0Gate();
});


test('solvePing0Gate returns the rendered page directly when the site did not gate the request', async () => {
    resetPing0Gate();
    await closePing0Gate();
    clock.t = 6_000_000;
    const detailHtml = '<html><div class="riskbar"><div class="riskitem riskcurrent"><span class="value">12%</span></div></div><span class="label green">家庭宽带 IP</span></html>';
    const state = makeHarness({ cookies: [], html: detailHtml });

    const solved = await solvePing0Gate({ ip: '203.0.113.50', timeoutMs: 3000 });
    assert.equal(solved.ok, true, JSON.stringify(solved));
    assert.equal(solved.token, null);
    assert.match(solved.html, /riskcurrent/);
    assert.equal(state.launches, 1);
    await closePing0Gate();
});
