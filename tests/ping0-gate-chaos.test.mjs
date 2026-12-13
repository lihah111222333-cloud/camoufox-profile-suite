// SPDX-License-Identifier: AGPL-3.0-or-later
// High-Intensity Chaos Suite for Ping0 Gate Isolation, Visitor-Session Concurrency/Faults,
// Zero-Context-Leak / Zero-Cross-IP-Poisoning / Thundering-Herd Coalescing, Adversarial DOM Parsing,
// Scamalytics Residential-vs-Datacenter Contradictions & schemaVersion=2 Disk Cache / Clock Skew.
// 100% isolated: zero external network requests, zero real Xvfb / Camoufox spawns.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// 0. Environment Snapshot & Strict Filesystem / Gate Isolation BEFORE Imports
// ---------------------------------------------------------------------------
const ENV_KEYS = [
    'NODE_ENV',
    'PING0_GATE',
    'PING0_GATE_HEADLESS',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'CAMOUFOX_DISABLE_AUTO_IP_CHECK',
    'GMAIL_CREATOR_STATE_DIR',
    'CAMOUFOX_PROFILES_DIR'
];
const savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));

function restoreEnvSnapshot() {
    for (const key of ENV_KEYS) {
        if (savedEnv[key] === undefined) {
            delete process.env[key];
        } else {
            process.env[key] = savedEnv[key];
        }
    }
}

const tmpRoot = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-ping0-gate-chaos-'))
);
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const {
    solvePing0Gate,
    ping0Session,
    ping0GateStats,
    resetPing0Gate,
    closePing0Gate,
    __ping0GateTestHooks
} = await import('../fingerprint/desktop/ping0-gate.mjs');

const {
    IP_REPUTATION_SCHEMA_VERSION,
    isChallengeHtml,
    buildCurlConfigLines,
    parsePing0Geo,
    parsePing0DetailHtml,
    acquirePing0Session,
    probePing0,
    evaluateIpAdoption,
    checkIpReputation,
    clearIpReputationCache
} = await import('../fingerprint/desktop/ip-reputation.mjs');

const { __serverTestHooks: H } = await import('../fingerprint/desktop/server.mjs');

const origHooks = {
    launch: __ping0GateTestHooks.launch,
    now: __ping0GateTestHooks.now,
    ttlMs: __ping0GateTestHooks.ttlMs,
    cooldownMs: __ping0GateTestHooks.cooldownMs,
    idleCloseMs: __ping0GateTestHooks.idleCloseMs,
    closeTimeoutMs: __ping0GateTestHooks.closeTimeoutMs
};

function restoreGateHooks() {
    __ping0GateTestHooks.launch = origHooks.launch;
    __ping0GateTestHooks.now = origHooks.now;
    __ping0GateTestHooks.ttlMs = origHooks.ttlMs;
    __ping0GateTestHooks.cooldownMs = origHooks.cooldownMs;
    __ping0GateTestHooks.idleCloseMs = origHooks.idleCloseMs;
    __ping0GateTestHooks.closeTimeoutMs = origHooks.closeTimeoutMs;
}

test.after(async () => {
    try { resetPing0Gate({ clearCooldown: true }); } catch {}
    try { await closePing0Gate(); } catch {}
    restoreGateHooks();
    try { clearIpReputationCache(); } catch {}
    try { H.flushPendingStateSync(); } catch {}
    restoreEnvSnapshot();
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
});

// Deterministic Mulberry32 PRNG for reproducible chaos perturbations
function createRng(seed = 0x51A60C4A) {
    let a = seed >>> 0;
    return () => {
        a |= 0;
        a = (a + 0x6D2B79F5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function assertValidReportShape(report, label = '') {
    assert.ok(report && typeof report === 'object', `${label}: report must be object`);
    assert.equal(report.schemaVersion, IP_REPUTATION_SCHEMA_VERSION, `${label}: schemaVersion must be ${IP_REPUTATION_SCHEMA_VERSION}`);
    assert.ok(['adopt', 'caution', 'reject'].includes(report.recommendation), `${label}: invalid recommendation ${report.recommendation}`);
    assert.ok(['A', 'B', 'C', 'D', '?'].includes(report.grade), `${label}: invalid grade ${report.grade}`);
    if (report.overallScore !== null) {
        assert.ok(Number.isFinite(report.overallScore) && report.overallScore >= 0 && report.overallScore <= 100, `${label}: invalid overallScore ${report.overallScore}`);
        assert.equal(report.riskScore, 100 - report.overallScore);
    } else {
        assert.equal(report.riskScore, null);
    }
    assert.ok(report.sourcesAvailable >= 0 && report.sourcesAvailable <= 6);
    assert.equal(report.sourcesTotal, 6);
    assert.ok(Number.isFinite(Date.parse(report.checkedAt)), `${label}: invalid checkedAt ${report.checkedAt}`);
}

const REAL_PING0_DETAIL_DOM = (riskPct = 8, typeLabel = '家庭宽带 IP', nativeLabel = '原生 IP', asn = 'AS4713', riskText = '极度纯净') => `
<!doctype html>
<html><body>
  <a title='"IDC机房IP" 特指机房专用的IP，跨国IDC即为广播 IP，风控值 99% 表示极度危险'>说明</a>
  <span class="label green">${typeLabel}</span>
  <div class="riskbar">
    <div class="riskitem" title="80-100 极度危险"><span class="value">95%</span></div>
    <div class="riskitem riskcurrent" style="background:green" title="0-15 极度纯净">
      <span class="value">${riskPct}%</span><span class="lab"> ${riskText}</span>
    </div>
  </div>
  <span class="label orange">${nativeLabel}</span>
  <a href="https://ping0.cc/as/${asn}">${asn}</a>
</body></html>`;

// ---------------------------------------------------------------------------
// 1. PING0_GATE Isolation Iron Rule & Probe Circuit-Breaker Chaos (v1.0.111)
// ---------------------------------------------------------------------------
test('Chaos #1: PING0_GATE=off variants & dynamic toggles survive 140+ concurrent failing/empty proxy probes with zero browser launches & bounded latency', async () => {
    resetPing0Gate({ clearCooldown: true });
    await closePing0Gate();
    clearIpReputationCache();

    let forbiddenLaunchCount = 0;
    // Tripwire: if gate isolation ever leaks, intercept before import('camoufox') and fail hard
    __ping0GateTestHooks.launch = async () => {
        forbiddenLaunchCount += 1;
        throw new Error('FORBIDDEN_BROWSER_LAUNCH_WHEN_GATE_OFF');
    };

    const offVariants = ['off', 'OFF', 'Off', '  off  ', '\toff\n', ' \r\nOfF\t '];
    const startedAt = Date.now();

    try {
        // 1a. Verify every case/whitespace 'off' variant short-circuits all 3 entry points immediately
        for (const variant of offVariants) {
            process.env.PING0_GATE = variant;
            const [sRes, pRes, aRes] = await Promise.all([
                solvePing0Gate({ ip: '203.0.113.1', timeoutMs: 500 }),
                ping0Session({ ip: '203.0.113.1' }),
                acquirePing0Session({ ip: '203.0.113.1' })
            ]);
            assert.equal(sRes.ok, false, `solvePing0Gate must be disabled for ${JSON.stringify(variant)}`);
            assert.equal(sRes.reason, 'disabled');
            assert.equal(sRes.ms, 0);
            assert.equal(pRes.ok, false);
            assert.equal(pRes.reason, 'disabled');
            assert.equal(aRes.ok, false);
            assert.equal(aRes.reason, 'disabled');
        }
        assert.equal(forbiddenLaunchCount, 0, 'zero browser launches allowed across off variants');
        assert.equal(ping0GateStats().cooldownRemainingMs, 0, 'disabled short-circuits must never accumulate failure cooldown');

        // 1b. 140 concurrent failing proxies + empty/guide/challenge bodies without detail.parsed (v1.0.111 hang regression)
        const rng = createRng(0x1110FF01);
        const totalProbes = 140;
        const tasks = Array.from({ length: totalProbes }, (_, idx) => {
            process.env.PING0_GATE = offVariants[idx % offVariants.length];
            const ip = `198.51.${Math.floor(idx / 200) + 100}.${(idx % 200) + 1}`;
            const proxy = {
                kind: idx % 2 === 0 ? 'socks5' : 'http',
                host: `192.0.2.${(idx % 250) + 1}`,
                port: 10000 + idx
            };
            const mode = idx % 5;

            const fetchFn = async (url) => {
                if (rng() < 0.35) await new Promise((r) => setTimeout(r, 1));
                if (url.includes('ping0.cc/ip/')) {
                    if (mode === 0) return { ok: true, status: 200, headers: '', ms: 5, body: '' }; // empty body -> parsed:false, challenge:false
                    if (mode === 1) return { ok: true, status: 200, headers: '', ms: 5, body: '<html><body>1357-byte guide stub without metrics</body></html>' };
                    if (mode === 2) return { ok: true, status: 200, headers: '', ms: 5, body: '<div id="captcha-element" class="cf-turnstile"></div>' };
                    if (mode === 3) return { ok: true, status: 403, headers: 'cf-mitigated: challenge', ms: 5, body: '<title>Just a moment...</title>' };
                    return { ok: false, status: 0, headers: '', ms: 8, body: '', error: 'proxy connection reset' };
                }
                if (url.includes('ping0.cc/geo')) {
                    return idx % 3 === 0
                        ? { ok: false, status: 502, headers: '', ms: 5, body: '', error: 'HTTP 502' }
                        : { ok: true, status: 200, headers: '', ms: 5, body: `${ip}\n日本 东京\nAS4713\nNTT\n` };
                }
                if (url.includes('google.com/generate_204')) {
                    return { ok: false, status: 0, headers: '', ms: 5, body: '', error: 'proxy unreachable' };
                }
                return { ok: false, status: 503, headers: '', ms: 5, body: '', error: 'upstream failed' };
            };

            if (idx % 2 === 0) {
                return checkIpReputation({
                    ip,
                    proxy,
                    force: true,
                    fetchFn,
                    resolve4Fn: async () => {
                        const err = new Error('ETIMEOUT');
                        err.code = 'ETIMEOUT';
                        throw err;
                    }
                }).then((rep) => ({ kind: 'full', rep, idx, mode }));
            }
            return probePing0({ ip, proxy, fetchFn, timeoutSec: 2 }).then((p0) => ({ kind: 'ping0', p0, idx, mode }));
        });

        const outcomes = await Promise.all(tasks);
        const elapsedMs = Date.now() - startedAt;

        assert.equal(forbiddenLaunchCount, 0, '140 failing/unparsed probes under PING0_GATE=off must trigger 0 browser launches');
        assert.ok(elapsedMs < 5000, `140 concurrent probes must complete rapidly without hanging, took ${elapsedMs}ms`);

        for (const item of outcomes) {
            if (item.kind === 'full') {
                assertValidReportShape(item.rep, `probe#${item.idx}`);
                assert.equal(item.rep.recommendation, 'reject', 'Google unreachable failing proxy must be rejected');
                assert.ok(['partial', 'challenge', 'error'].includes(item.rep.providers.ping0.status));
            } else {
                assert.equal(item.p0.id, 'ping0');
                assert.equal(item.p0.score, null);
                assert.ok(['partial', 'challenge', 'error'].includes(item.p0.status));
                if (item.p0.status === 'partial') {
                    assert.equal(item.p0.details.gate, 'token_required');
                }
                // Empty response (mode===0) when /geo also failed (idx%3===0) must report 'error', never false 'challenge'
                if (item.mode === 0 && item.idx % 3 === 0) {
                    assert.equal(item.p0.status, 'error', 'empty HTTP 200 body with failed /geo must be error, not challenge');
                }
            }
        }

        // 1c. Dynamic runtime toggle: OFF -> ON (direct DOM + simultaneous Set-Cookie token preserved!) -> OFF
        let mockLaunches = 0;
        let mockContextOpens = 0;
        let mockContextCloses = 0;
        __ping0GateTestHooks.launch = async () => {
            mockLaunches += 1;
            return {
                isConnected: () => true,
                async newContext() {
                    mockContextOpens += 1;
                    return {
                        async cookies() {
                            return [{ name: 'token', value: 'tok-dyn-on', domain: 'ping0.cc' }];
                        },
                        async newPage() {
                            return {
                                async goto() {},
                                async waitForLoadState() {},
                                async evaluate() { return 'UA-DYN'; },
                                async content() { return REAL_PING0_DETAIL_DOM(9); },
                                async close() {}
                            };
                        },
                        async close() { mockContextCloses += 1; }
                    };
                },
                async close() {}
            };
        };

        process.env.PING0_GATE = 'on';
        const onSession = await acquirePing0Session({ ip: '203.0.113.88' });
        assert.equal(onSession.ok, true, 'simultaneous direct DOM + issued cookie must preserve ok=true');
        assert.equal(onSession.token, 'tok-dyn-on', 'solvePing0Gate must preserve issued token cookie even when looksReal() matches');
        assert.equal(mockLaunches, 1);
        assert.equal(mockContextCloses, mockContextOpens, 'BrowserContext must be closed in finally');

        // Toggle back to '  OFF ' -> must immediately block even though a warm session was cached!
        process.env.PING0_GATE = '  OFF ';
        const cachedBlocked = await ping0Session({ ip: '203.0.113.89' });
        assert.equal(cachedBlocked.ok, false);
        assert.equal(cachedBlocked.reason, 'disabled');
        const acquireBlocked = await acquirePing0Session({ ip: '203.0.113.89' });
        assert.equal(acquireBlocked.ok, false);
        assert.equal(acquireBlocked.reason, 'disabled');
        assert.equal(mockLaunches, 1, 'toggling back to OFF must not touch launcher');
    } finally {
        process.env.PING0_GATE = 'off';
        resetPing0Gate({ clearCooldown: true });
        await closePing0Gate();
        restoreGateHooks();
    }
});

// ---------------------------------------------------------------------------
// 2A. Visitor Session Gate Concurrency, Cold-Cache Thundering-Herd Coalescing,
//     Context/Page Leak Guard, Widget Solve, 512KB Cap, TTL & Clock Rollback
// ---------------------------------------------------------------------------
test('Chaos #2A: High-concurrency visitor session contention coalesces cold-cache stampedes, closes BrowserContexts 1:1, enforces 1-page mutex & invalidates on TTL/clock-rollback', async () => {
    resetPing0Gate({ clearCooldown: true });
    await closePing0Gate();

    const clock = { t: 10_000_000 };
    __ping0GateTestHooks.now = () => clock.t;
    __ping0GateTestHooks.ttlMs = 55_000;
    __ping0GateTestHooks.idleCloseMs = 60 * 60 * 1000;

    let tokenSeq = 0;
    const harness = {
        launches: 0,
        browserCloses: 0,
        contextOpens: 0,
        contextCloses: 0,
        activeContexts: 0,
        pageOpens: 0,
        pageCloses: 0,
        activePages: 0,
        maxConcurrentPages: 0,
        gotos: 0,
        widgetClicks: 0,
        requireWidgetClick: true,
        oversizedPaddingBytes: 600 * 1024 // > 512KB cap
    };

    __ping0GateTestHooks.launch = async () => {
        harness.launches += 1;
        return {
            isConnected: () => true,
            async newContext() {
                harness.contextOpens += 1;
                harness.activeContexts += 1;
                let issuedCookie = harness.requireWidgetClick
                    ? null
                    : { token: `tok-v${++tokenSeq}`, tokentype: 'cf' };
                let layoutReady = false;
                let reloadedWithCookie = !harness.requireWidgetClick;

                const page = {
                    async goto() {
                        harness.gotos += 1;
                        await new Promise((r) => setTimeout(r, 6));
                        layoutReady = true;
                        if (issuedCookie) reloadedWithCookie = true;
                    },
                    async waitForLoadState() {},
                    locator(sel) {
                        assert.equal(sel, '#captcha-element');
                        return {
                            async count() { return layoutReady ? 1 : 0; },
                            async boundingBox() {
                                return layoutReady ? { x: 40, y: 80, width: 300, height: 70 } : { x: 0, y: 0, width: 0, height: 0 };
                            }
                        };
                    },
                    mouse: {
                        async move() {},
                        async click(cx, cy) {
                            assert.equal(cx, 190);
                            assert.equal(cy, 115);
                            harness.widgetClicks += 1;
                            issuedCookie = { token: `tok-v${++tokenSeq}`, tokentype: 'cf' };
                        }
                    },
                    async evaluate() { return `UA-CAMOUFOX-${tokenSeq}`; },
                    async content() {
                        if (!issuedCookie || !reloadedWithCookie) {
                            return '<html><body><div id="captcha-element" class="cf-turnstile"></div></body></html>';
                        }
                        return REAL_PING0_DETAIL_DOM(11, '家庭宽带 IP', '原生 IP', 'AS2516') + '<!--' + 'P'.repeat(harness.oversizedPaddingBytes) + '-->';
                    },
                    async close() {
                        harness.activePages = Math.max(0, harness.activePages - 1);
                        harness.pageCloses += 1;
                    }
                };

                return {
                    async cookies() {
                        return issuedCookie
                            ? [
                                { name: 'token', value: issuedCookie.token, domain: 'ping0.cc' },
                                { name: 'tokentype', value: issuedCookie.tokentype, domain: 'ping0.cc' }
                            ]
                            : [];
                    },
                    async newPage() {
                        harness.pageOpens += 1;
                        harness.activePages += 1;
                        harness.maxConcurrentPages = Math.max(harness.maxConcurrentPages, harness.activePages);
                        return page;
                    },
                    async close() {
                        harness.activeContexts = Math.max(0, harness.activeContexts - 1);
                        harness.contextCloses += 1;
                    }
                };
            },
            async close() {
                harness.browserCloses += 1;
            }
        };
    };

    process.env.PING0_GATE = 'on';
    try {
        // Phase 1: Cold-cache concurrent thundering herd of 25 simultaneous ping0Session callers!
        // Must coalesce onto a SINGLE interactive widget solve (1 page open, 1 widget click) instead of 25 solves!
        const coldStampede = await Promise.all(
            Array.from({ length: 25 }, (_, i) => ping0Session({ ip: `203.0.113.${10 + i}` }))
        );
        assert.ok(coldStampede.every((r) => r.ok === true && r.token === 'tok-v1' && r.tokentype === 'cf' && r.ua === 'UA-CAMOUFOX-1'));
        assert.equal(coldStampede[0].cached, false);
        assert.ok(coldStampede.slice(1).every((r) => r.cached === true && r.html === null), 'cross-IP cached hits must strip ip-specific html');
        assert.equal(harness.launches, 1, 'cold stampede must launch only 1 browser');
        assert.equal(harness.pageOpens, 1, 'cold stampede with reusable token must coalesce to 1 page solve');
        assert.equal(harness.widgetClicks, 1, 'must click laid-out #captcha-element once');
        assert.equal(coldStampede[0].html.length, 512 * 1024, 'oversized rendered HTML must be hard-capped to 512 KiB');
        assert.ok(harness.gotos >= 2, 'guide HTML after cookie issuance must trigger detail reload goto');
        assert.equal(harness.contextCloses, harness.contextOpens, 'BrowserContext must not leak after solve');
        assert.equal(harness.activeContexts, 0);

        // Phase 2: 50 concurrent probePing0 lookups across 50 distinct IPs within 55s TTL window
        clock.t += 20_000;
        const seenRetryCookies = [];
        const batch50 = await Promise.all(
            Array.from({ length: 50 }, (_, i) => {
                const targetIp = `203.0.113.${(i % 200) + 40}`;
                return probePing0({
                    ip: targetIp,
                    proxy: { kind: 'socks5', host: '198.51.100.10', port: 1080 },
                    fetchFn: async (url, opts = {}) => {
                        if (url.includes('/ip/')) {
                            if (opts.cookie && opts.cookie.includes('token=tok-v1')) {
                                seenRetryCookies.push({ cookie: opts.cookie, ua: opts.userAgent });
                                return {
                                    ok: true,
                                    status: 200,
                                    headers: '',
                                    ms: 8,
                                    body: REAL_PING0_DETAIL_DOM(5 + (i % 20), '家庭宽带 IP', '原生 IP', 'AS4713')
                                };
                            }
                            return { ok: true, status: 200, headers: '', ms: 5, body: '<div class="cf-turnstile"></div>' };
                        }
                        return { ok: true, status: 200, headers: '', ms: 5, body: `${targetIp}\nJP\nAS4713\nNTT\n` };
                    }
                });
            })
        );

        assert.equal(seenRetryCookies.length, 50, 'all 50 concurrent probePing0 calls must replay cached token');
        assert.ok(seenRetryCookies.every((c) => c.cookie === 'token=tok-v1; tokentype=cf' && c.ua === 'UA-CAMOUFOX-1'));
        assert.ok(batch50.every((r, i) => r.status === 'ok' && r.riskScore === 5 + (i % 20) && r.details.gate === 'none'));
        assert.equal(harness.pageOpens, 1, '50 hits within TTL must open 0 new pages');

        // Phase 3: Exact TTL boundary (54,999ms = still hit; 55,000ms = expired -> rotates to tok-v2)
        harness.requireWidgetClick = false;
        harness.oversizedPaddingBytes = 0;

        clock.t = 10_000_000 + 54_999;
        const stillFresh = await ping0Session({ ip: '203.0.113.200' });
        assert.equal(stillFresh.cached, true);
        assert.equal(stillFresh.token, 'tok-v1');

        clock.t = 10_000_000 + 55_000;
        const rotated = await ping0Session({ ip: '203.0.113.201' });
        assert.equal(rotated.ok, true);
        assert.equal(rotated.cached, false);
        assert.equal(rotated.token, 'tok-v2');
        assert.equal(harness.launches, 1, 'TTL rotation reuses warm browser process');
        assert.equal(harness.pageOpens, 2);

        // Phase 4: Clock rollback (now() < session.at -> negative elapsed) MUST invalidate stale token & rotate to tok-v3!
        clock.t -= 120_000; // rollback 2 minutes into the past
        const afterRollback = await ping0Session({ ip: '203.0.113.202' });
        assert.equal(afterRollback.ok, true);
        assert.equal(afterRollback.cached, false, 'negative elapsed time on clock rollback must never count as valid TTL hit');
        assert.equal(afterRollback.token, 'tok-v3');

        // Phase 5: 20 concurrent solvePing0Gate calls contending directly on serialized queue
        const concurrentSolves = await Promise.all(
            Array.from({ length: 20 }, (_, idx) => solvePing0Gate({ ip: `198.51.100.${idx + 1}`, timeoutMs: 2000 }))
        );
        assert.ok(concurrentSolves.every((r) => r.ok === true && r.token && r.token.startsWith('tok-v')));
        assert.equal(harness.maxConcurrentPages, 1, 'serialized enqueue mutex must never allow >1 active page');
        assert.equal(harness.activePages, 0, 'all pages must be closed after burst');
        assert.equal(harness.activeContexts, 0, 'all BrowserContexts must be closed after burst');
        assert.equal(harness.pageCloses, harness.pageOpens, '1:1 page open/close invariant');
        assert.equal(harness.contextCloses, harness.contextOpens, '1:1 BrowserContext open/close invariant');
    } finally {
        process.env.PING0_GATE = 'off';
        resetPing0Gate({ clearCooldown: true });
        await closePing0Gate();
        restoreGateHooks();
    }
});

// ---------------------------------------------------------------------------
// 2B. Crash Storm, Disconnect Recovery, 3-Failure Circuit Breaker & Idle Reaper
// ---------------------------------------------------------------------------
test('Chaos #2B: Mid-session crashes, disconnects, timeouts, 3-failure cooldown & idle browser reaper leave zero leaked pages/contexts or zombies', async () => {
    resetPing0Gate({ clearCooldown: true });
    await closePing0Gate();

    const clock = { t: 20_000_000 };
    __ping0GateTestHooks.now = () => clock.t;
    __ping0GateTestHooks.cooldownMs = 10 * 60 * 1000;
    __ping0GateTestHooks.idleCloseMs = 35; // fast idle reaper verification

    let connected = true;
    let launchCount = 0;
    let browserCloseCount = 0;
    let openedContexts = 0;
    let closedContexts = 0;
    let openedPages = 0;
    let closedPages = 0;
    let nextFault = 'none';

    __ping0GateTestHooks.launch = async () => {
        if (nextFault === 'launch_throw') {
            throw new Error('Xvfb display :99 spawn failed');
        }
        launchCount += 1;
        connected = true;
        return {
            isConnected: () => connected,
            async newContext() {
                if (nextFault === 'context_closed') {
                    connected = false;
                    throw new Error('Target page, context or browser has been closed');
                }
                openedContexts += 1;
                return {
                    async cookies() {
                        if (nextFault === 'cookies_throw') throw new Error('Browser disconnected during cookies()');
                        if (nextFault === 'no_cookie') return [];
                        return [{ name: 'token', value: `tok-rec-${launchCount}`, domain: 'ping0.cc' }];
                    },
                    async newPage() {
                        openedPages += 1;
                        return {
                            url: () => 'https://ping0.cc/ip/203.0.113.77',
                            async goto() {
                                if (nextFault === 'goto_timeout') {
                                    const err = new Error('Navigation timeout of 20000ms exceeded');
                                    err.name = 'TimeoutError';
                                    throw err;
                                }
                                if (nextFault === 'mid_disconnect') {
                                    connected = false;
                                    throw new Error('Browser pipe broken (EPIPE)');
                                }
                            },
                            async waitForLoadState() {
                                if (nextFault === 'loadstate_throw') throw new Error('frame detached');
                            },
                            async evaluate() {
                                if (nextFault === 'eval_throw') throw new Error('Execution context destroyed');
                                return 'UA-RECOVERED';
                            },
                            async content() {
                                if (nextFault === 'no_cookie') {
                                    return '<html><body>Guide Diagnostics ' + 'X'.repeat(4096) + '</body></html>';
                                }
                                return REAL_PING0_DETAIL_DOM(14, 'IDC机房 IP', '广播 IP', 'AS13335');
                            },
                            async close() {
                                closedPages += 1;
                                if (nextFault === 'close_throw') {
                                    throw new Error('Target page already closed');
                                }
                            }
                        };
                    },
                    async close() {
                        closedContexts += 1;
                        if (nextFault === 'close_throw') {
                            throw new Error('BrowserContext already closed');
                        }
                    }
                };
            },
            async close() {
                connected = false;
                browserCloseCount += 1;
            }
        };
    };

    process.env.PING0_GATE = 'on';
    try {
        // 1. Two failures followed by a recovery MUST reset consecutiveFailures (no false cooldown)
        nextFault = 'goto_timeout';
        const f1 = await solvePing0Gate({ ip: '203.0.113.70', timeoutMs: 300 });
        assert.equal(f1.ok, false);
        assert.equal(f1.reason, 'timeout');

        nextFault = 'mid_disconnect';
        const f2 = await solvePing0Gate({ ip: '203.0.113.71', timeoutMs: 300 });
        assert.equal(f2.ok, false);
        assert.equal(f2.reason, 'launch_failed');
        assert.equal(ping0GateStats().cooldownRemainingMs, 0, '2 failures must not trip 3-failure threshold');

        // Disconnected browserHandle must automatically relaunch on next call; close_throw must be swallowed cleanly!
        nextFault = 'close_throw';
        const okAfterDisconnect = await solvePing0Gate({ ip: '203.0.113.72', timeoutMs: 500 });
        assert.equal(okAfterDisconnect.ok, true);
        assert.equal(launchCount, 2, 'disconnected browser must trigger clean relaunch');
        assert.equal(okAfterDisconnect.token, 'tok-rec-2');

        // 2. Three consecutive mixed failures (launch_throw -> no_cookie -> goto_timeout) MUST trip 10m cooldown
        await closePing0Gate();
        nextFault = 'launch_throw';
        const c1 = await ping0Session({ ip: '203.0.113.73' });
        assert.equal(c1.ok, false);
        assert.equal(c1.reason, 'launch_failed');

        nextFault = 'no_cookie';
        const c2 = await solvePing0Gate({ ip: '203.0.113.74', timeoutMs: 320 });
        assert.equal(c2.ok, false);
        assert.equal(c2.reason, 'no_cookie');
        assert.equal(c2.lastHtml.length, 2048, 'diagnostic lastHtml must be truncated to 2048 chars');

        nextFault = 'goto_timeout';
        const c3 = await ping0Session({ ip: '203.0.113.75' });
        assert.equal(c3.ok, false);
        assert.equal(c3.reason, 'timeout');

        const statsDuringCooldown = ping0GateStats();
        assert.equal(statsDuringCooldown.cooldownRemainingMs, 10 * 60 * 1000);
        assert.equal(statsDuringCooldown.lastReason, 'timeout');

        // Storm of 30 concurrent calls during cooldown must fast-fail in ~0ms with 0 launches/pageOpens
        const launchesBeforeStorm = launchCount;
        const pagesBeforeStorm = openedPages;
        const cooldownStorm = await Promise.all(
            Array.from({ length: 30 }, (_, i) => solvePing0Gate({ ip: `203.0.113.${80 + i}`, timeoutMs: 300 }))
        );
        assert.ok(cooldownStorm.every((r) => r.ok === false && r.reason === 'cooldown' && r.retryAfterMs === 10 * 60 * 1000));
        assert.equal(launchCount, launchesBeforeStorm, 'cooldown must block all browser launches');
        assert.equal(openedPages, pagesBeforeStorm, 'cooldown must block all page allocations');

        // Verify probePing0 maps cooldown -> details.gate === 'token_required' and degrades cleanly to /geo
        const degradedCooldown = await probePing0({
            ip: '203.0.113.99',
            fetchFn: async (url) => url.includes('/ip/')
                ? { ok: true, status: 200, headers: '', ms: 5, body: '<div class="cf-turnstile"></div>' }
                : { ok: true, status: 200, headers: '', ms: 5, body: '203.0.113.99\nUS\nAS15169\nGoogle\n' }
        });
        assert.equal(degradedCooldown.status, 'partial');
        assert.equal(degradedCooldown.details.gate, 'token_required');

        // 3. Advance clock past 10m cooldown -> circuit recovers automatically
        clock.t += 10 * 60 * 1000 + 1;
        nextFault = 'eval_throw'; // evaluate() failing must still succeed with ua: null
        const recovered = await solvePing0Gate({ ip: '203.0.113.100', timeoutMs: 500 });
        assert.equal(recovered.ok, true);
        assert.equal(recovered.ua, null);
        assert.equal(ping0GateStats().cooldownRemainingMs, 0);
        assert.equal(ping0GateStats().lastReason, null);
        assert.equal(closedPages, openedPages, 'every opened page must be closed across all crash paths');
        assert.equal(closedContexts, openedContexts, 'every opened BrowserContext must be closed across all crash paths');

        // 4. Idle timer automatically closes warm browser without zombie leaks
        const closesBeforeIdle = browserCloseCount;
        await new Promise((r) => setTimeout(r, 90));
        assert.ok(browserCloseCount > closesBeforeIdle, 'idle reaper must close warm browser after idleCloseMs');
    } finally {
        process.env.PING0_GATE = 'off';
        resetPing0Gate({ clearCooldown: true });
        await closePing0Gate();
        restoreGateHooks();
    }
});

// ---------------------------------------------------------------------------
// 2C. Adversarial & Malformed Ping0 DOM / Curl Stdin Injection Fuzzing
// ---------------------------------------------------------------------------
test('Chaos #2C: Adversarial Ping0 DOM structures, tooltip traps, empty-vs-challenge semantics, oversized payloads & curl config injection hardening', () => {
    // 1. Tooltip pollution trap (v1.0.103): FAQ title attributes mention IDC/Broadcast/99% while real badges are Residential/Native/7%
    const tooltipTrap = parsePing0DetailHtml(REAL_PING0_DETAIL_DOM(7, '家庭宽带 IP', '原生 IP', 'as2497', '极度纯净'));
    assert.equal(tooltipTrap.challenge, false);
    assert.equal(tooltipTrap.parsed, true);
    assert.equal(tooltipTrap.riskPercent, 7);
    assert.equal(tooltipTrap.riskLabel, '极度纯净');
    assert.equal(tooltipTrap.ipType, 'residential');
    assert.equal(tooltipTrap.isNative, true);
    assert.equal(tooltipTrap.asn, 'AS2497');

    // 2. Riskbar present without badge spans: footer/body prose mentioning keywords must NOT hallucinate ipType or isNative
    const riskbarWithoutBadges = parsePing0DetailHtml(`
        <html><body>
          <div class="riskbar"><div class="riskitem riskcurrent"><span class="value">42%</span></div></div>
          <footer>本站提供家庭宽带 IP、IDC机房 IP、原生 IP 与广播 IP 查询服务</footer>
        </body></html>
    `);
    assert.equal(riskbarWithoutBadges.parsed, true);
    assert.equal(riskbarWithoutBadges.riskPercent, 42);
    assert.equal(riskbarWithoutBadges.ipType, null, 'prose keywords must be ignored when .riskbar DOM is present');
    assert.equal(riskbarWithoutBadges.isNative, null);

    // 3. All badge variants & out-of-bounds percentage clamping (0%, 100%, 999% -> 100)
    const badgeCases = [
        { badge: 'IDC机房 IP', native: '广播 IP', pct: '999%', expectType: 'datacenter', expectNative: false, expectPct: 100 },
        { badge: '商业宽带 IP', native: 'Native IP', pct: '0%', expectType: 'business', expectNative: true, expectPct: 0 },
        { badge: '移动蜂窝网络 IP', native: 'Broadcast IP', pct: '100%', expectType: 'mobile', expectNative: false, expectPct: 100 }
    ];
    for (const c of badgeCases) {
        const res = parsePing0DetailHtml(`
            <div class="riskbar"><div class="riskitem riskcurrent"><span class="value">${c.pct}</span></div></div>
            <span class="label">${c.badge}</span>
            <span class="label">${c.native}</span>
        `);
        assert.equal(res.parsed, true);
        assert.equal(res.ipType, c.expectType);
        assert.equal(res.isNative, c.expectNative);
        assert.equal(res.riskPercent, c.expectPct);
    }

    // 4. Genuine challenge pages vs empty / whitespace / garbled / NaN / Infinity / 2MB oversized DOM
    const challengePayloads = [
        '<div class="cf-turnstile"></div>',
        '<html><head><title>  Just a moment... </title></head><body></body></html>',
        '<script>window.AliyunCaptchaConfig = { region: "cn" };</script>',
        '<iframe src="https://challenges.cloudflare.com/turnstile/v0/api.js"></iframe>'
    ];
    for (const html of challengePayloads) {
        const parsed = parsePing0DetailHtml(html);
        assert.equal(parsed.challenge, true, `expected challenge=true for ${html.slice(0, 40)}`);
    }
    assert.equal(isChallengeHtml('<html>Captcha | Sukka</html>', 403, ''), true);
    assert.equal(isChallengeHtml('<html>plain 200</html>', 200, 'CF-Mitigated: challenge\r\n'), true);

    // Empty string '' and pure whitespace must BOTH return { challenge: false, parsed: false } (never false challenge!)
    const unparsedPayloads = [
        '',
        '   \r\n\t  ',
        '<html><body><span class="value">NaN%</span><span class="value">Infinity%</span><span class="value">-15%</span><span class="value">12345%</span></body></html>',
        '\u0000\ufffd<<<<unclosed<div>risk: NaN%</div>',
        '<div>' + 'A'.repeat(2 * 1024 * 1024) + '</div>'
    ];
    for (const html of unparsedPayloads) {
        const parsed = parsePing0DetailHtml(html);
        assert.equal(parsed.challenge, false, `empty/unparsed HTML must not set challenge=true (len=${html.length})`);
        assert.equal(parsed.parsed, false);
    }

    // 5. parsePing0Geo edge cases (IPv4, IPv6, command-injection garbage)
    assert.equal(parsePing0Geo(''), null);
    assert.equal(parsePing0Geo('999.999.999.999\nTokyo\nAS1'), null);
    const v6Geo = parsePing0Geo('\r\n2001:4860:4860::8888\r\nUS California\r\nAS15169\r\nGoogle LLC\r\n');
    assert.equal(v6Geo.ip, '2001:4860:4860::8888');
    assert.equal(v6Geo.asn, 'AS15169');

    // 6. buildCurlConfigLines newline/quote breakout injection defense
    const injectedLines = buildCurlConfigLines('https://ping0.cc/ip/1.1.1.1"\noutput = "/tmp/pwned', {
        proxy: {
            kind: 'socks5h',
            host: '[2001:db8::1]',
            port: 1080,
            username: 'user"\nproxy = "http://evil:1',
            password: 'pw\\"\r\n'
        },
        userAgent: 'UA"\r\nconfig = "/etc/passwd',
        cookie: 'token=abc"\r\noutput = "/tmp/evil; tokentype=cf',
        extraHeaders: {
            'X-Test': 'val"\r\nheader = "Evil: 1',
            'X-Skip-Null': null,
            'X-Skip-Undef': undefined
        }
    });
    for (const line of injectedLines) {
        assert.equal(/[\r\n]/.test(line), false, `curl config line must never contain CR/LF: ${line}`);
    }
    assert.equal(injectedLines.some((l) => l.startsWith('output =') || l.startsWith('config =')), false);
    assert.ok(injectedLines.includes('socks5-hostname = "[2001:db8::1]:1080"'));
});

// ---------------------------------------------------------------------------
// 2D. Tokenless Direct-DOM End-to-End Delivery, Anti-Cross-IP-Cache-Poisoning,
//     Mid-Poll Render, Proxy->Direct Fallback & Hostile sessionFn Faults
// ---------------------------------------------------------------------------
test('Chaos #2D: Ungated tokenless browser HTML flows through acquirePing0Session -> probePing0 without cross-IP cache poisoning', async () => {
    resetPing0Gate({ clearCooldown: true });
    await closePing0Gate();

    const clock = { t: 30_000_000 };
    __ping0GateTestHooks.now = () => clock.t;
    __ping0GateTestHooks.ttlMs = 55_000;

    // 1. Ungated browser path (token: null, per-IP rendered detail HTML):
    //    - Must deliver full metrics to probePing0 for ipA (residential 6% AS4713)
    //    - Immediately querying ipB (datacenter 88% AS9009) 1s later MUST NOT hit ipA's cached HTML!
    const visitedUrls = [];
    __ping0GateTestHooks.launch = async () => ({
        isConnected: () => true,
        async newContext() {
            let currentUrl = '';
            return {
                async cookies() { return []; }, // site did not gate browser -> no token cookie
                async newPage() {
                    return {
                        async goto(u) {
                            currentUrl = u;
                            visitedUrls.push(u);
                        },
                        async evaluate() { return 'UA-UNGATED'; },
                        async content() {
                            if (currentUrl.includes('203.0.113.161')) {
                                return REAL_PING0_DETAIL_DOM(6, '家庭宽带 IP', '原生 IP', 'AS4713', '极度纯净');
                            }
                            if (currentUrl.includes('198.51.100.162')) {
                                return REAL_PING0_DETAIL_DOM(88, 'IDC机房 IP', '广播 IP', 'AS9009', '极度风险');
                            }
                            return '<html><body>empty</body></html>';
                        },
                        async close() {}
                    };
                },
                async close() {}
            };
        },
        async close() {}
    });

    process.env.PING0_GATE = 'on';
    try {
        // curl hits cf-turnstile -> falls back to acquirePing0Session -> ping0Session -> solvePing0Gate
        const gatedCurl = async (url) => {
            if (url.includes('/ip/')) {
                return { ok: true, status: 200, headers: '', ms: 5, body: '<div class="cf-turnstile"></div>' };
            }
            return { ok: true, status: 200, headers: '', ms: 5, body: '203.0.113.161\nJP\nAS4713\nNTT\n' };
        };

        const repIpA = await probePing0({ ip: '203.0.113.161', fetchFn: gatedCurl });
        assert.equal(repIpA.status, 'ok', 'tokenless rendered detail DOM must succeed through acquirePing0Session -> probePing0');
        assert.equal(repIpA.riskScore, 6);
        assert.equal(repIpA.score, 94);
        assert.equal(repIpA.details.ipType, 'residential');
        assert.equal(repIpA.details.isNative, true);
        assert.equal(repIpA.details.asn, 'AS4713');
        assert.equal(repIpA.details.gate, 'none');

        // 1 second later (within 55s TTL): query dirty datacenter ipB -> must NEVER be poisoned by ipA's HTML!
        clock.t += 1_000;
        const repIpB = await probePing0({ ip: '198.51.100.162', fetchFn: gatedCurl });
        assert.equal(repIpB.status, 'ok');
        assert.equal(repIpB.riskScore, 88, 'ipB must never inherit ipA cached tokenless HTML');
        assert.equal(repIpB.score, 12);
        assert.equal(repIpB.details.ipType, 'datacenter');
        assert.equal(repIpB.details.isNative, false);
        assert.equal(repIpB.details.asn, 'AS9009');
        assert.equal(visitedUrls.length, 2, 'tokenless solves must navigate per distinct IP');

        // Also test concurrent cold stampede of 2 different IPs when browser is ungated (token: null):
        // ipA and ipB requested concurrently MUST NOT receive each other's HTML!
        resetPing0Gate({ clearCooldown: true });
        const [concA, concB] = await Promise.all([
            probePing0({ ip: '203.0.113.161', fetchFn: gatedCurl }),
            probePing0({ ip: '198.51.100.162', fetchFn: gatedCurl })
        ]);
        assert.equal(concA.riskScore, 6);
        assert.equal(concA.details.ipType, 'residential');
        assert.equal(concB.riskScore, 88);
        assert.equal(concB.details.ipType, 'datacenter');

        // 2. Mid-poll looksReal() transition (starts on loading skeleton without cookie, JS renders .riskbar on poll #1)
        await closePing0Gate();
        let contentReads = 0;
        __ping0GateTestHooks.launch = async () => ({
            isConnected: () => true,
            async newContext() {
                return {
                    async cookies() { return []; },
                    async newPage() {
                        return {
                            async goto() {},
                            async evaluate() { return 'UA-MIDPOLL'; },
                            async content() {
                                contentReads += 1;
                                if (contentReads === 1) return '<html><body>loading skeleton...</body></html>';
                                return REAL_PING0_DETAIL_DOM(19, '商业宽带 IP', '原生 IP', 'AS2497', '纯净');
                            },
                            async close() {}
                        };
                    },
                    async close() {}
                };
            },
            async close() {}
        });
        const midPoll = await solvePing0Gate({ ip: '203.0.113.150', timeoutMs: 2000 });
        assert.equal(midPoll.ok, true);
        assert.equal(midPoll.token, null);
        assert.match(midPoll.html, /riskcurrent/);

        // 3. Hostile sessionFn return shapes & non-Error throws in acquirePing0Session
        for (const badFn of [
            async () => { throw 'raw-string-boom'; },
            async () => null,
            async () => ({ ok: true, token: '', html: '' }),
            async () => ({ ok: false })
        ]) {
            const res = await acquirePing0Session({ ip: '203.0.113.151', sessionFn: badFn });
            assert.equal(res.ok, false);
            assert.equal(typeof res.reason, 'string');
        }

        // 4. probePing0 with unknown exit IP (ip: null) discovers via /geo, and proxy->direct fallback recovers metrics
        const routeTrace = [];
        const recoveredViaDirect = await probePing0({
            ip: null,
            proxy: { kind: 'socks5', host: '198.51.100.55', port: 1080 },
            sessionFn: async () => ({ ok: false, reason: 'no_cookie', ms: 10 }),
            fetchFn: async (url, opts = {}) => {
                routeTrace.push({ url, viaProxy: Boolean(opts.proxy) });
                if (url.includes('ping0.cc/geo')) {
                    return { ok: true, status: 200, headers: '', ms: 5, body: '203.0.113.155\n日本 大阪\nAS4713\nNTT West\n' };
                }
                if (url.includes('ping0.cc/ip/203.0.113.155')) {
                    if (opts.proxy) {
                        return { ok: false, status: 0, headers: '', ms: 5, body: '', error: 'proxy timeout' };
                    }
                    return { ok: true, status: 200, headers: '', ms: 6, body: REAL_PING0_DETAIL_DOM(12, '家庭宽带 IP', '原生 IP', 'AS4713') };
                }
                return { ok: false, status: 404, headers: '', ms: 2, body: '', error: '404' };
            }
        });
        assert.equal(recoveredViaDirect.status, 'ok');
        assert.equal(recoveredViaDirect.riskScore, 12);
        assert.equal(recoveredViaDirect.details.gate, 'none');
        assert.ok(routeTrace.some((r) => r.url.includes('/ip/203.0.113.155') && r.viaProxy === false));

        // 5. Unknown exit IP (ip: null) when both proxy & direct /ip/<ip> stay gated -> partial with geoIsSelf=true
        const selfGeoDegraded = await probePing0({
            ip: null,
            proxy: { kind: 'socks5', host: '198.51.100.56', port: 1080 },
            sessionFn: async () => ({ ok: false, reason: 'launch_failed', ms: 5 }),
            fetchFn: async (url) => {
                if (url.includes('ping0.cc/geo')) {
                    return { ok: true, status: 200, headers: '', ms: 5, body: '203.0.113.156\n新加坡\nAS13335\nCloudflare\n' };
                }
                return { ok: true, status: 200, headers: '', ms: 5, body: '<div class="cf-turnstile"></div>' };
            }
        });
        assert.equal(selfGeoDegraded.status, 'partial');
        assert.equal(selfGeoDegraded.details.geoIsSelf, true);
        assert.equal(selfGeoDegraded.details.gate, 'solver_failed');
    } finally {
        process.env.PING0_GATE = 'off';
        resetPing0Gate({ clearCooldown: true });
        await closePing0Gate();
        restoreGateHooks();
    }
});

// ---------------------------------------------------------------------------
// 3A. Scamalytics High-Score vs Native Residential vs Disguised Datacenter Matrix (v1.0.103 / v1.0.102)
// ---------------------------------------------------------------------------
test('Chaos #3A: evaluateIpAdoption boundary perturbations never false-kill native residential ISPs and strictly cap disguised datacenters <= 85', () => {
    const cleanSpamhaus = { id: 'spamhaus', name: 'Spamhaus', url: 'https://check.spamhaus.org/', status: 'ok', score: 100, riskScore: 0, details: { listed: false, pblOnly: true } };
    const cleanWhoer = { id: 'whoer', name: 'Whoer', url: 'https://whoer.net/', status: 'partial', score: 100, riskScore: 0, details: { tzMismatch: false } };
    const cleanSkk = { id: 'skk', name: 'ip.skk.moe', url: 'https://ip.skk.moe/', status: 'ok', score: 98, riskScore: 2, details: { googleReachable: true, splitRoutingMismatch: false } };

    const makeScam = (fraudScore, server = true, extraFlags = {}) => ({
        id: 'scamalytics',
        name: 'Scamalytics',
        url: 'https://scamalytics.com/ip/133.169.2.154',
        status: 'ok',
        score: 100 - fraudScore,
        riskScore: fraudScore,
        details: {
            fraudScore,
            isBlacklistedExternal: false,
            flags: { server, vpn: false, tor: false, publicProxy: false, webProxy: false, ...extraFlags }
        }
    });

    // 1. Native Residential Fiber + Scamalytics Server=Yes false-positive sweep across riskScore = 0..100
    for (const fraud of [0, 5, 18, 29, 30, 39, 40, 74, 75, 95]) {
        const rep = evaluateIpAdoption({
            ip: '133.169.2.154',
            providers: {
                ippure: { id: 'ippure', name: 'IPPure', status: 'ok', score: 96, riskScore: 4, details: { isResidential: true, isNative: true } },
                ping0: { id: 'ping0', name: 'Ping0', status: 'ok', score: 92, riskScore: 8, details: { ipType: 'residential', isNative: true, riskPercent: 8 } },
                scamalytics: makeScam(fraud, true),
                spamhaus: cleanSpamhaus,
                whoer: cleanWhoer,
                skk: cleanSkk
            }
        });
        assertValidReportShape(rep, `native-resi-fraud-${fraud}`);

        if (fraud < 30) {
            assert.equal(rep.flags.isDatacenter, false, `fraud=${fraud}: must suppress Scamalytics Server=Yes false positive`);
            assert.equal(rep.flags.isResidential, true);
            assert.equal(rep.recommendation, 'adopt', `fraud=${fraud}: native residential must be adopt`);
            assert.match(rep.shortReasonZh, /原生住宅/);
        } else if (fraud < 75) {
            assert.equal(rep.flags.isDatacenter, true, `fraud=${fraud}: Server=Yes must engage at riskScore >= 30`);
            assert.equal(rep.recommendation, 'caution');
            assert.ok(rep.overallScore <= 85, `fraud=${fraud}: datacenter caution score must be capped <= 85, got ${rep.overallScore}`);
        } else {
            assert.equal(rep.recommendation, 'reject');
        }
    }

    // 2. Disguised Datacenter ASN contradictions: if EITHER IPPure or Ping0 flags datacenter,
    //    isDatacenter takes priority -> never gets +4 residential bonus, capped <= 85 (or <= 78 broadcast), recommendation === 'caution'!
    const disguisedCases = [
        {
            name: 'IPPure=datacenter vs Ping0=residential + Scamalytics=0/Server:Yes',
            ippure: { id: 'ippure', name: 'IPPure', status: 'ok', score: 98, riskScore: 2, details: { isResidential: false, isNative: true } },
            ping0: { id: 'ping0', name: 'Ping0', status: 'ok', score: 98, riskScore: 2, details: { ipType: 'residential', isNative: true } },
            scam: makeScam(0, true),
            maxScore: 85
        },
        {
            name: 'IPPure=residential vs Ping0=datacenter + Scamalytics=0/Server:No',
            ippure: { id: 'ippure', name: 'IPPure', status: 'ok', score: 98, riskScore: 2, details: { isResidential: true, isNative: true } },
            ping0: { id: 'ping0', name: 'Ping0', status: 'ok', score: 96, riskScore: 4, details: { ipType: 'datacenter', isNative: true } },
            scam: makeScam(0, false),
            maxScore: 85
        },
        {
            name: 'IPPure & Ping0 gated/null + Scamalytics=0/Server:Yes (no 100+caution contradiction)',
            ippure: { id: 'ippure', name: 'IPPure', status: 'challenge', score: null, riskScore: null, details: { challenge: true } },
            ping0: { id: 'ping0', name: 'Ping0', status: 'partial', score: null, riskScore: null, details: { gate: 'token_required' } },
            scam: makeScam(0, true),
            maxScore: 85
        },
        {
            name: 'Broadcast Datacenter with conflicting residential hint & clean fraud score',
            ippure: { id: 'ippure', name: 'IPPure', status: 'ok', score: 98, riskScore: 2, details: { isResidential: false, isNative: false, isBroadcast: true } },
            ping0: { id: 'ping0', name: 'Ping0', status: 'ok', score: 95, riskScore: 5, details: { ipType: 'residential', isNative: false } },
            scam: makeScam(0, true),
            maxScore: 78
        }
    ];

    for (const dc of disguisedCases) {
        const rep = evaluateIpAdoption({
            ip: '198.51.100.200',
            providers: {
                ippure: dc.ippure,
                ping0: dc.ping0,
                scamalytics: dc.scam,
                spamhaus: cleanSpamhaus,
                whoer: cleanWhoer,
                skk: cleanSkk
            }
        });
        assertValidReportShape(rep, dc.name);
        assert.equal(rep.flags.isDatacenter, true, `${dc.name}: must detect datacenter`);
        assert.equal(rep.flags.isResidential === true && rep.flags.isDatacenter === true, false, `${dc.name}: flags must not simultaneously assert residential and datacenter`);
        assert.equal(rep.recommendation, 'caution', `${dc.name}: disguised datacenter must never pass as adopt`);
        assert.ok(rep.overallScore <= dc.maxScore, `${dc.name}: overallScore ${rep.overallScore} exceeded datacenter cap ${dc.maxScore}`);
        assert.match(rep.shortReasonZh, /机房IP/);
    }
});

// ---------------------------------------------------------------------------
// 3B. Disk Cache schemaVersion=2 Migration, Truncated desktop-state.json,
//     Clock Rollback Storm & Concurrent Batch Auto-Check + High-Freq RPC Polling
// ---------------------------------------------------------------------------
test('Chaos #3B: Disk cache invalidates schemaVersion=1/corrupt/clock-rolled-back entries, surfaces truncated desktop-state.json cleanly & preserves consistency under batch auto-check + RPC polling storm', async () => {
    const stateFile = path.join(isolatedStateDir, 'desktop-state.json');
    const freshIso = new Date().toISOString();
    const expiredIso = new Date(Date.now() - 25 * 60 * 1000).toISOString();
    const futureRollbackIso = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString(); // 2h in the future -> simulates 2h backward clock jump

    const makeFreshV2Report = (ip, score = 92) => ({
        schemaVersion: 2,
        ip,
        overallScore: score,
        riskScore: 100 - score,
        grade: 'A',
        recommendation: 'adopt',
        verdictLabelZh: '建议采用',
        verdictLabelEn: 'Adopt IP',
        shortReasonZh: '原生住宅 · 干净',
        shortReasonEn: 'Native Resi · Clean',
        verdictReasonZh: '原生住宅，适合采用',
        verdictReasonEn: 'Clean residential IP',
        sourcesAvailable: 6,
        sourcesTotal: 6,
        checkedAt: new Date().toISOString(),
        providers: {}
    });

    // 1. In-memory checkIpReputation cache clock-rollback invalidation (Date.now() rolls back 10m)
    clearIpReputationCache();
    const realDateNow = Date.now;
    let fakeWallNow = realDateNow();
    Date.now = () => fakeWallNow;
    try {
        let ippureCalls = 0;
        const stubFetch = async (url) => {
            if (url.includes('my.ippure.com')) {
                ippureCalls += 1;
                return { ok: true, status: 200, headers: '', ms: 3, body: JSON.stringify({ ip: '203.0.113.210', fraudScore: ippureCalls * 5, isResidential: true, isBroadcast: false }) };
            }
            if (url.includes('google.com/generate_204')) return { ok: true, status: 204, headers: '', ms: 3, body: '' };
            return { ok: false, status: 503, headers: '', ms: 2, body: '', error: 'stub' };
        };
        const r1 = await checkIpReputation({ ip: '203.0.113.210', fetchFn: stubFetch, resolve4Fn: async () => [] });
        assert.equal(ippureCalls, 1);
        assert.equal(r1.providers.ippure.riskScore, 5);

        // Normal +30s -> cache hit
        fakeWallNow += 30_000;
        const rHit = await checkIpReputation({ ip: '203.0.113.210', fetchFn: stubFetch, resolve4Fn: async () => [] });
        assert.equal(ippureCalls, 1);
        assert.equal(rHit.providers.ippure.riskScore, 5);

        // Clock rolls backward by 10 minutes -> negative elapsed MUST invalidate cache and re-probe!
        fakeWallNow -= 10 * 60 * 1000;
        const rAfterSkew = await checkIpReputation({ ip: '203.0.113.210', fetchFn: stubFetch, resolve4Fn: async () => [] });
        assert.equal(ippureCalls, 2, 'clock rollback (Date.now() < hit.ts) must invalidate checkIpReputation cache');
        assert.equal(rAfterSkew.providers.ippure.riskScore, 10);
    } finally {
        Date.now = realDateNow;
    }

    // 2. Half-truncated desktop-state.json on disk must throw deterministic SyntaxError rather than silently wiping user data
    const baselineState = H.loadState();
    H.saveState(baselineState, { immediate: true });
    const validBackupJson = JSON.stringify(baselineState, null, 2);

    fs.writeFileSync(stateFile, '{"proxies":[{"id":"px-trunc","host":"198.51.100.1","last_reputation":{"schemaVersion":2', { mode: 0o600 });
    const futureTime = new Date(Date.now() + 5000);
    fs.utimesSync(stateFile, futureTime, futureTime);

    assert.throws(
        () => H.loadState(),
        (err) => err instanceof SyntaxError,
        'half-truncated desktop-state.json must throw deterministic SyntaxError rather than silently wiping user data'
    );

    // 3. Seed desktop-state.json with schemaVersion=1, missing schemaVersion, malformed fields, IP drift, expired v2, clock-rollback future timestamp & valid fresh v2
    const seededDiskState = {
        ...JSON.parse(validBackupJson),
        proxies: [
            {
                id: 'px-v1-legacy',
                name: 'Legacy v1',
                kind: 'socks5',
                host: '198.51.100.11',
                port: 1080,
                last_ip: '203.0.113.11',
                last_country: 'JP',
                last_timezone: 'Asia/Tokyo',
                last_reputation: { schemaVersion: 1, ip: '203.0.113.11', overallScore: 99, recommendation: 'adopt', checkedAt: freshIso }
            },
            {
                id: 'px-no-schema',
                name: 'Pre-v1.0.103 Missing Schema',
                kind: 'socks5',
                host: '198.51.100.12',
                port: 1080,
                last_ip: '203.0.113.12',
                last_country: 'JP',
                last_timezone: 'Asia/Tokyo',
                last_reputation: { ip: '203.0.113.12', overallScore: 97, recommendation: 'adopt', checkedAt: freshIso }
            },
            {
                id: 'px-bad-fields',
                name: 'Malformed Cached Fields',
                kind: 'socks5',
                host: '198.51.100.13',
                port: 1080,
                last_ip: '203.0.113.13',
                last_country: 'JP',
                last_timezone: 'Asia/Tokyo',
                last_reputation: { schemaVersion: 2, ip: '203.0.113.13', overallScore: 'NaN', checkedAt: 'not-an-iso-timestamp' }
            },
            {
                id: 'px-ip-drift',
                name: 'IP Drifted From Cache',
                kind: 'socks5',
                host: '198.51.100.14',
                port: 1080,
                last_ip: '203.0.113.14',
                last_country: 'JP',
                last_timezone: 'Asia/Tokyo',
                last_reputation: { ...makeFreshV2Report('203.0.113.250', 95), checkedAt: freshIso }
            },
            {
                id: 'px-expired-v2',
                name: 'Expired TTL Storm',
                kind: 'socks5',
                host: '198.51.100.15',
                port: 1080,
                last_ip: '203.0.113.15',
                last_country: 'JP',
                last_timezone: 'Asia/Tokyo',
                last_reputation: { ...makeFreshV2Report('203.0.113.15', 91), checkedAt: expiredIso }
            },
            {
                id: 'px-clock-rollback',
                name: 'Future checkedAt From Clock Rollback',
                kind: 'socks5',
                host: '198.51.100.16',
                port: 1080,
                last_ip: '203.0.113.16',
                last_country: 'JP',
                last_timezone: 'Asia/Tokyo',
                last_reputation: { ...makeFreshV2Report('203.0.113.16', 93), checkedAt: futureRollbackIso }
            },
            {
                id: 'px-fresh-v2',
                name: 'Valid Fresh v2',
                kind: 'socks5',
                host: '198.51.100.17',
                port: 1080,
                last_ip: '203.0.113.17',
                last_country: 'JP',
                last_timezone: 'Asia/Tokyo',
                last_reputation: { ...makeFreshV2Report('203.0.113.17', 94), checkedAt: freshIso }
            }
        ]
    };
    for (let k = 18; k <= 23; k++) {
        seededDiskState.proxies.push({
            id: `px-batch-${k}`,
            name: `Batch Proxy ${k}`,
            kind: 'socks5',
            host: `198.51.100.${k}`,
            port: 1080,
            last_ip: `203.0.113.${k}`,
            last_country: 'JP',
            last_timezone: 'Asia/Tokyo',
            last_reputation: null
        });
    }

    fs.writeFileSync(stateFile, JSON.stringify(seededDiskState, null, 2) + '\n', { mode: 0o600 });
    const bumpTime = new Date(Date.now() + 10_000);
    fs.utimesSync(stateFile, bumpTime, bumpTime);

    const state = H.loadState();
    assert.equal(state.proxies.length, 13);

    // Verify ensureProxyIpReputationBeforeLaunch invalidates v1, missing schema, bad fields, IP drift, expired v2 & clock-rollback,
    // while hitting cache ONLY for px-fresh-v2!
    const refreshedIds = [];
    for (const px of state.proxies.slice(0, 7)) {
        const res = await H.ensureProxyIpReputationBeforeLaunch(px, state, {
            reputationFn: async ({ ip }) => {
                refreshedIds.push(px.id);
                return makeFreshV2Report(ip, 88);
            }
        });
        assert.equal(res.schemaVersion, 2, `${px.id} must resolve to schemaVersion=2`);
        assert.equal(res.ip, px.last_ip, `${px.id} reputation IP must match proxy last_ip`);
    }
    assert.deepEqual(
        refreshedIds,
        ['px-v1-legacy', 'px-no-schema', 'px-bad-fields', 'px-ip-drift', 'px-expired-v2', 'px-clock-rollback'],
        'must refresh all v1/malformed/drifted/expired/clock-rollback entries and skip only valid fresh v2'
    );

    // 4. Interleaved 3-worker Batch Auto-Detection + High-Frequency RPC Status Polling + Mid-Flight Endpoint Edit (v1.0.102)
    const queue = state.proxies.filter((p) => p.id.startsWith('px-batch-')).map((p) => p.id);
    const diagnosedCountById = new Map();
    let pollRounds = 0;
    let stopPolling = false;

    const makeMock6SourceFetch = (ip) => async (url) => {
        await new Promise((r) => setTimeout(r, 15));
        if (url.includes('my.ippure.com')) {
            return { ok: true, status: 200, headers: '', ms: 5, body: JSON.stringify({ ip, fraudScore: 6, isResidential: true, isBroadcast: false }) };
        }
        if (url.includes('ping0.cc/ip/')) {
            return { ok: true, status: 200, headers: '', ms: 5, body: REAL_PING0_DETAIL_DOM(9, '家庭宽带 IP', '原生 IP', 'AS4713') };
        }
        if (url.includes('scamalytics.com/ip/')) {
            return { ok: true, status: 200, headers: '', ms: 5, body: `<pre>"ip":"${ip}","score":"4","risk":"low","is_blacklisted_external":false</pre>` };
        }
        if (url.includes('whoer.net/resolve')) {
            return { ok: true, status: 200, headers: '', ms: 5, body: ip };
        }
        if (url.includes('ip.skk.moe/cdn-cgi/trace')) {
            return { ok: true, status: 200, headers: '', ms: 5, body: `ip=${ip}\ncolo=NRT\nloc=JP\nwarp=off\n` };
        }
        if (url.includes('google.com/generate_204')) {
            return { ok: true, status: 204, headers: '', ms: 12, body: '' };
        }
        if (url.includes('api-ipv4.ip.sb')) {
            return { ok: true, status: 200, headers: '', ms: 5, body: ip };
        }
        return { ok: false, status: 404, headers: '', ms: 2, body: '', error: '404' };
    };

    const worker = async () => {
        while (queue.length > 0) {
            const proxyId = queue.shift();
            if (!proxyId) break;
            const px = state.proxies.find((x) => x.id === proxyId);
            const targetIp = px.last_ip || '203.0.113.199';
            await H.diagnoseProxyTarget(
                state,
                { url: '', proxyId },
                {
                    tcpProbeFn: async () => ({ ok: true, ms: 3 }),
                    probeFn: async () => ({ kind: 'socks5', ip: targetIp, country: 'JP', timezone: 'Asia/Tokyo' }),
                    mmdbFn: async () => null,
                    reputationFn: ({ ip, proxy, exitTimezone }) => checkIpReputation({
                        ip,
                        proxy,
                        exitTimezone,
                        force: true,
                        fetchFn: makeMock6SourceFetch(ip),
                        resolve4Fn: async () => []
                    })
                }
            );
            diagnosedCountById.set(proxyId, (diagnosedCountById.get(proxyId) || 0) + 1);
        }
    };

    const poller = async () => {
        while (!stopPolling || pollRounds < 12) {
            pollRounds += 1;
            const [rpcProxies, rpcProfiles] = await Promise.all([
                H.handleRpc('proxies', {}),
                H.handleRpc('profiles', {})
            ]);
            assert.ok(Array.isArray(rpcProxies) && rpcProxies.length === 13);
            assert.ok(Array.isArray(rpcProfiles));
            for (const item of rpcProxies) {
                if (item.last_reputation) {
                    assert.equal(item.last_reputation.schemaVersion, 2, `polled ${item.id} must never expose stale v1 reputation`);
                }
            }
            await new Promise((r) => setImmediate(r));
        }
    };

    const pollPromise = poller();
    await Promise.all([worker(), worker(), worker()]);
    stopPolling = true;
    await pollPromise;

    assert.ok(pollRounds >= 12, `expected >=12 concurrent status polling rounds, got ${pollRounds}`);
    assert.equal(diagnosedCountById.size, 6, 'all 6 queued batch proxies must complete without being interrupted by polling');

    // Mutate one checked proxy's endpoint via save_proxy -> must immediately clear stale last_reputation
    await H.handleRpc('save_proxy', {
        proxy: {
            id: 'px-batch-23',
            name: 'Batch Proxy 23 Edited',
            kind: 'socks5',
            host: '198.51.100.223', // changed host
            port: 1080
        }
    });

    H.flushPendingStateSync();
    const persistedDisk = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(persistedDisk.proxies.length, 13);

    for (const px of persistedDisk.proxies) {
        if (px.id === 'px-batch-23') {
            assert.equal(px.last_reputation, null, 'mutated proxy endpoint must persist null last_reputation');
            assert.equal(px.last_ip, null);
        } else {
            assertValidReportShape(px.last_reputation, `disk:${px.id}`);
            assert.equal(px.last_reputation.ip, px.last_ip);
        }
    }
});

// ---------------------------------------------------------------------------
// 4. ProxyKey Browser Isolation, Zombie-Cooldown Resurrection Guard, Enqueue
//    Cooldown Short-Circuit, Hung close() Timeout Eviction, Null-IP Warmup HTML
//    Guard, Token+HTML Fallback & Truncated/CSS-Trap DOM Hardening (P1-9/P1-10/P2-5)
// ---------------------------------------------------------------------------
test('Chaos #4: ProxyKey browser isolation, zombie-cooldown immunity, hung-close eviction, null-IP warmup guard, token+HTML fallback & truncated DOM traps', async () => {
    resetPing0Gate({ clearCooldown: true });
    await closePing0Gate();

    const clock = { t: 50_000_000 };
    __ping0GateTestHooks.now = () => clock.t;
    __ping0GateTestHooks.cooldownMs = 10 * 60 * 1000;
    __ping0GateTestHooks.idleCloseMs = 60 * 60 * 1000;
    __ping0GateTestHooks.closeTimeoutMs = 45;

    process.env.PING0_GATE = 'on';
    try {
        // 4a. ProxyKey isolation: failing bad.px MUST NOT poison subsequent good.px or password-rotated proxy!
        const launchedProxies = [];
        let closedBrowsers = 0;
        __ping0GateTestHooks.launch = async ({ proxy }) => {
            const tag = proxy ? `${proxy.kind || 'socks5'}://${proxy.host}:${proxy.port}|${proxy.username || ''}|${proxy.password || ''}` : 'direct';
            launchedProxies.push(tag);
            return {
                isConnected: () => true,
                async newContext() {
                    return {
                        async cookies() {
                            return [{ name: 'token', value: `tok-${launchedProxies.length}`, domain: 'ping0.cc' }];
                        },
                        async newPage() {
                            return {
                                async goto() {
                                    if (proxy?.host === 'bad.px') {
                                        const err = new Error('proxy timeout');
                                        err.name = 'TimeoutError';
                                        throw err;
                                    }
                                },
                                async waitForLoadState() {},
                                async evaluate() { return 'UA-PROXY-ISO'; },
                                async content() { return REAL_PING0_DETAIL_DOM(7, '家庭宽带 IP', '原生 IP', 'AS4713'); },
                                async close() {}
                            };
                        },
                        async close() {}
                    };
                },
                async close() { closedBrowsers += 1; }
            };
        };

        const badRes = await solvePing0Gate({
            ip: '203.0.113.1',
            proxy: { kind: 'socks5', host: 'bad.px', port: 1080 },
            timeoutMs: 300
        });
        assert.equal(badRes.ok, false);
        assert.equal(badRes.reason, 'timeout');

        const goodRes = await solvePing0Gate({
            ip: '203.0.113.2',
            proxy: { kind: 'socks5', host: 'good.px', port: 1080, username: 'u', password: 'p1' },
            timeoutMs: 500
        });
        assert.equal(goodRes.ok, true, 'switching from dead bad.px to good.px must close old browser and succeed');
        assert.equal(closedBrowsers, 1, 'stale proxy browser must be closed before launching new proxy');

        // Same proxy key -> reuses warm browser without extra launch
        const sameProxyRes = await solvePing0Gate({
            ip: '203.0.113.3',
            proxy: { kind: 'socks5', host: 'good.px', port: 1080, username: 'u', password: 'p1' },
            timeoutMs: 500
        });
        assert.equal(sameProxyRes.ok, true);
        assert.equal(launchedProxies.length, 2, 'identical proxyKey must reuse warm browser');

        // Rotating sticky-session password -> closes p1 browser and launches p2 browser
        const rotatedPwRes = await solvePing0Gate({
            ip: '203.0.113.4',
            proxy: { kind: 'socks5', host: 'good.px', port: 1080, username: 'u', password: 'p2' },
            timeoutMs: 500
        });
        assert.equal(rotatedPwRes.ok, true);
        assert.equal(launchedProxies.length, 3, 'changed proxy password must isolate browser instance');

        // 4b. Null-IP / invalid-IP warmup must return html: null so homepage DOM is never mistaken for target IP
        const warmupSolve = await solvePing0Gate({ ip: null, proxy: { kind: 'socks5', host: 'good.px', port: 1080, username: 'u', password: 'p2' } });
        assert.equal(warmupSolve.ok, true);
        assert.ok(warmupSolve.token);
        assert.equal(warmupSolve.html, null, 'null-IP warmup solve must strip homepage html');

        resetPing0Gate({ clearCooldown: true });
        const warmupSession = await ping0Session({ ip: 'not-an-ip', proxy: { kind: 'socks5', host: 'good.px', port: 1080, username: 'u', password: 'p2' } });
        assert.equal(warmupSession.ok, true);
        assert.equal(warmupSession.html, null, 'invalid-IP ping0Session must never expose homepage html');

        // 4c. Concurrent solvePing0Gate failure storm (12 simultaneous callers) must trip cooldown on #3
        //     and immediately short-circuit #4..#12 inside enqueue without opening pages 4..12!
        resetPing0Gate({ clearCooldown: true });
        await closePing0Gate();
        let stormPageOpens = 0;
        let shouldFail = true;
        __ping0GateTestHooks.launch = async () => ({
            isConnected: () => true,
            async newContext() {
                return {
                    async cookies() { return [{ name: 'token', value: 'tok-recovered', domain: 'ping0.cc' }]; },
                    async newPage() {
                        stormPageOpens += 1;
                        return {
                            async goto() {
                                if (shouldFail) throw new Error('ECONNRESET');
                            },
                            async waitForLoadState() {},
                            async evaluate() { return 'UA-STORM'; },
                            async content() { return REAL_PING0_DETAIL_DOM(8); },
                            async close() {}
                        };
                    },
                    async close() {}
                };
            },
            async close() {}
        });

        const failStorm = await Promise.all(
            Array.from({ length: 12 }, (_, idx) => solvePing0Gate({ ip: `203.0.113.${50 + idx}`, timeoutMs: 300 }))
        );
        assert.equal(stormPageOpens, 3, 'concurrent failing solvePing0Gate storm must stop opening pages once 3rd failure trips cooldown');
        assert.deepEqual(
            failStorm.slice(0, 3).map((r) => r.reason),
            ['launch_failed', 'launch_failed', 'launch_failed']
        );
        assert.ok(failStorm.slice(3).every((r) => r.ok === false && r.reason === 'cooldown'));

        // 4d. Zombie cooldown resurrection test: expire cooldown -> succeed -> roll clock backward 20m -> must NOT resurrect cooldown!
        clock.t += 10 * 60 * 1000 + 1;
        shouldFail = false;
        const okAfterExpiry = await solvePing0Gate({ ip: '203.0.113.90', timeoutMs: 500 });
        assert.equal(okAfterExpiry.ok, true);
        assert.equal(ping0GateStats().cooldownRemainingMs, 0);

        clock.t -= 20 * 60 * 1000; // NTP steps clock backward 20 minutes into the past
        assert.equal(ping0GateStats().cooldownRemainingMs, 0, 'expired cooldown must never resurrect after clock rollback');
        const afterClockStepBack = await solvePing0Gate({ ip: '203.0.113.91', timeoutMs: 500 });
        assert.equal(afterClockStepBack.ok, true, 'solvePing0Gate must not hit zombie cooldown after clock rollback');

        // 4e. Hung page.close() must time out cleanly, still execute context.close(), evict wedged browser, and never deadlock queue!
        await closePing0Gate();
        let hangPageClose = true;
        let ctxCloseAttempts = 0;
        let browserEvictions = 0;
        __ping0GateTestHooks.launch = async () => ({
            isConnected: () => true,
            async newContext() {
                return {
                    async cookies() { return [{ name: 'token', value: 'tok-hung-close', domain: 'ping0.cc' }]; },
                    async newPage() {
                        return {
                            async goto() {},
                            async waitForLoadState() {},
                            async evaluate() { return 'UA-HUNG'; },
                            async content() { return REAL_PING0_DETAIL_DOM(10) + '<!-- cf-turnstile dormant comment -->'; },
                            close() {
                                if (hangPageClose) return new Promise(() => {}); // hangs forever!
                                return Promise.resolve();
                            }
                        };
                    },
                    async close() { ctxCloseAttempts += 1; }
                };
            },
            async close() { browserEvictions += 1; }
        });

        const hungCloseStart = Date.now();
        const resWithHungClose = await solvePing0Gate({ ip: '203.0.113.95', timeoutMs: 500 });
        assert.equal(resWithHungClose.ok, true, 'active riskcurrent DOM with dormant cf-turnstile comment must succeed via looksReal()');
        assert.equal(ctxCloseAttempts, 1, 'context.close() must still execute even when page.close() hangs');
        assert.ok(Date.now() - hungCloseStart < 1500, 'hung page.close() must abort via closeTimeoutMs');

        hangPageClose = false;
        const nextAfterHung = await solvePing0Gate({ ip: '203.0.113.96', timeoutMs: 500 });
        assert.equal(nextAfterHung.ok, true, 'queue must not deadlock after hung page.close()');
        assert.ok(browserEvictions >= 1, 'wedged browser handle must be evicted after close timeout');

        // 4f. P1-10: probePing0 with { ok: true, token: 'tok-1', html: REAL_PING0_DETAIL_DOM(7) } must fallback to session.html
        //     when curl cookie replay hits TLS/Turnstile challenge, and report 'token_rejected' when html is absent
        const fallbackFromSessionHtml = await probePing0({
            ip: '203.0.113.97',
            fetchFn: async (url) => url.includes('/ip/')
                ? { ok: true, status: 200, headers: '', ms: 5, body: '<div class="cf-turnstile"></div>' }
                : { ok: true, status: 200, headers: '', ms: 5, body: '203.0.113.97\nJP\nAS4713\nNTT\n' },
            sessionFn: async () => ({
                ok: true,
                token: 'tok-issued-1',
                tokentype: 'cf',
                ua: 'UA-SOLVER',
                html: REAL_PING0_DETAIL_DOM(7, '家庭宽带 IP', '原生 IP', 'AS4713', '极度纯净'),
                ms: 12
            })
        });
        assert.equal(fallbackFromSessionHtml.status, 'ok', 'probePing0 must recover metrics from same-IP session.html when curl replay stays gated');
        assert.equal(fallbackFromSessionHtml.riskScore, 7);
        assert.equal(fallbackFromSessionHtml.details.ipType, 'residential');

        const tokenRejectedNoHtml = await probePing0({
            ip: '203.0.113.98',
            fetchFn: async (url) => url.includes('/ip/')
                ? { ok: true, status: 200, headers: '', ms: 5, body: '<div class="cf-turnstile"></div>' }
                : { ok: true, status: 200, headers: '', ms: 5, body: '203.0.113.98\nJP\nAS4713\nNTT\n' },
            sessionFn: async () => ({
                ok: true,
                token: 'tok-issued-2',
                tokentype: 'cf',
                ua: 'UA-SOLVER',
                html: null,
                ms: 0
            })
        });
        assert.equal(tokenRejectedNoHtml.status, 'partial');
        assert.equal(tokenRejectedNoHtml.details.gate, 'token_rejected', 'gated curl replay with valid solver token must report token_rejected, not solver_failed');

        // 4g. P2-5: Truncated .riskbar, CSS width:100% trap & standalone #captcha-element detection
        const truncRiskbar = parsePing0DetailHtml('<div class="riskbar"><div class="riskitem"><span class="value">95%</span></div><div class="riskitem riskcur');
        assert.deepEqual(truncRiskbar, { challenge: false, parsed: false }, 'truncated .riskbar must never extract static 95% legend item');

        const cssWidthTrap = parsePing0DetailHtml('<html><head><title>Ping0 Risk</title><style>.box{width:100%}</style></head><body>Server busy</body></html>');
        assert.deepEqual(cssWidthTrap, { challenge: false, parsed: false }, 'CSS width:100% after <title>Risk must never parse as 100% risk');

        const standaloneCaptchaEl = parsePing0DetailHtml('<html><body><div id="captcha-element"></div></body></html>');
        assert.equal(standaloneCaptchaEl.challenge, true, 'standalone #captcha-element guide page must be recognized as challenge');
    } finally {
        process.env.PING0_GATE = 'off';
        resetPing0Gate({ clearCooldown: true });
        await closePing0Gate();
        restoreGateHooks();
    }
});
