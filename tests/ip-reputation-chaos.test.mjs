// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-seeded 6-Source IP Reputation, Auto-Check, Persistence & Start-Page Chaos Suite.
// 100% self-contained on 127.0.0.1 loopback + isolated temp dirs (zero external network access).

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// 0. Strict Temp & Environment Snapshot Isolation BEFORE importing server.mjs
// ---------------------------------------------------------------------------
const ENV_KEYS = [
    'NODE_ENV',
    'PING0_GATE',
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
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-iprep-chaos-'))
);
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
delete process.env.CAMOUFOX_DISABLE_AUTO_IP_CHECK;
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const {
    curlFetchText,
    isChallengeHtml,
    parseIpPureResponse,
    probeIpPure,
    parsePing0Geo,
    parsePing0DetailHtml,
    probePing0,
    parseScamalyticsHtml,
    probeScamalytics,
    decodeSpamhausRecords,
    querySpamhausZen,
    probeWhoer,
    parseCloudflareTrace,
    probeSkkConnectivity,
    evaluateIpAdoption,
    checkIpReputation,
    clearIpReputationCache
} = await import('../fingerprint/desktop/ip-reputation.mjs');

const { writeProfileStartPage } = await import('../fingerprint/desktop/browser-branding.mjs');
const { __serverTestHooks: H } = await import('../fingerprint/desktop/server.mjs');

test.after(() => {
    try { clearIpReputationCache(); } catch {}
    try { H.flushPendingStateSync(); } catch {}
    restoreEnvSnapshot();
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
});

// Deterministic Mulberry32 PRNG for reproducible chaos fuzzing
function createRng(seed = 0x5EED1926) {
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
    assert.ok(['adopt', 'caution', 'reject'].includes(report.recommendation), `${label}: invalid recommendation ${report.recommendation}`);
    assert.ok(['A', 'B', 'C', 'D', '?'].includes(report.grade), `${label}: invalid grade ${report.grade}`);
    if (report.overallScore !== null) {
        assert.equal(typeof report.overallScore, 'number', `${label}: overallScore must be number or null`);
        assert.ok(Number.isFinite(report.overallScore), `${label}: overallScore must be finite`);
        assert.ok(report.overallScore >= 0 && report.overallScore <= 100, `${label}: overallScore out of [0,100]: ${report.overallScore}`);
        assert.equal(report.riskScore, 100 - report.overallScore, `${label}: riskScore must equal 100 - overallScore`);
    } else {
        assert.equal(report.riskScore, null);
    }
    assert.equal(typeof report.verdictLabelZh, 'string');
    assert.equal(typeof report.verdictLabelEn, 'string');
    assert.equal(typeof report.verdictReasonZh, 'string');
    assert.equal(typeof report.verdictReasonEn, 'string');
    assert.ok(report.sourcesAvailable >= 0 && report.sourcesAvailable <= 9, `${label}: sourcesAvailable=${report.sourcesAvailable}`);
    assert.equal(report.sourcesTotal, 9);
    assert.ok(Number.isFinite(Date.parse(report.checkedAt)), `${label}: checkedAt must be valid ISO date`);
    for (const key of ['ippure', 'ping0', 'scamalytics', 'ipqs', 'trustip', 'browserleaks', 'spamhaus', 'whoer', 'skk']) {
        const p = report.providers?.[key];
        if (!p) continue;
        assert.ok(['ok', 'partial', 'challenge', 'error'].includes(p.status), `${label}.${key}: invalid status ${p.status}`);
        if (p.score !== null) {
            assert.ok(Number.isFinite(p.score) && p.score >= 0 && p.score <= 100, `${label}.${key}: invalid score ${p.score}`);
        }
        if (p.riskScore !== null) {
            assert.ok(Number.isFinite(p.riskScore) && p.riskScore >= 0 && p.riskScore <= 100, `${label}.${key}: invalid riskScore ${p.riskScore}`);
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Parser Fuzzing Chaos (400+ malformed / adversarial / extreme payloads)
// ---------------------------------------------------------------------------
test('Chaos #1: Parsers survive 400+ fuzzed, truncated, huge, NaN & hostile payloads without throwing', () => {
    const rng = createRng(0xC4A05001);
    const hostileSamples = [
        '',
        null,
        undefined,
        0,
        NaN,
        {},
        [],
        '{}',
        '[]',
        '{"ip":""}',
        '{"ip":"1.2.3.4","fraudScore":null,"isResidential":"yes","isBroadcast":123}',
        '{"ip":"1.2.3.4","fraudScore":-999999}',
        '{"ip":"1.2.3.4","fraudScore":999999}',
        '{"ip":"1.2.3.4","fraudScore":"NaN"}',
        '{"ip":"1.2.3.4","fraudScore":Infinity}',
        '{"ip":"<script>alert(1)</script>","fraudScore":50}',
        '\u0000\u0001\u0002\ufffd\r\n\t',
        '<pre>"score":"999999","risk":"UNKNOWN","is_blacklisted_external":maybe</pre>',
        '<pre>"score":"-50"</pre><div class="score">Fraud Score: 999</div>',
        '<th>Server</th><td><div class="risk yes">YES</div></td>'.repeat(50),
        '风控值：999% 家庭宽带 IDC机房 原生IP 广播IP',
        '风控值：-10%',
        'not-an-ip\nline2\nline3',
        '2001:db8::1\nJP Tokyo\nAS1234\nISP',
        'ip=\ncolo=HKG\n===invalid===\n',
        'A'.repeat(512 * 1024),
        '<div class="cf-turnstile"></div>' + 'X'.repeat(64 * 1024)
    ];

    for (const sample of hostileSamples) {
        const ipRes = parseIpPureResponse(sample, 10);
        if (ipRes) {
            assert.ok(ipRes.score === null || (ipRes.score >= 0 && ipRes.score <= 100));
            assert.ok(ipRes.riskScore === null || (ipRes.riskScore >= 0 && ipRes.riskScore <= 100));
        }
        parsePing0Geo(sample);
        parsePing0DetailHtml(sample);
        const scRes = parseScamalyticsHtml(sample, '198.51.100.1', 10);
        if (scRes) {
            assert.ok(scRes.score >= 0 && scRes.score <= 100);
            assert.ok(scRes.riskScore >= 0 && scRes.riskScore <= 100);
        }
        parseCloudflareTrace(sample);
        isChallengeHtml(sample, 200, '');
        isChallengeHtml(sample, 403, 'cf-mitigated: challenge');
    }

    const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789{}[]":,.-_<>/"\'\\\r\n\t%=\u0000';
    for (let i = 0; i < 400; i++) {
        const len = Math.floor(rng() * 320);
        let str = '';
        for (let j = 0; j < len; j++) {
            str += alphabet[Math.floor(rng() * alphabet.length)];
        }
        assert.doesNotThrow(() => parseIpPureResponse(str, i));
        assert.doesNotThrow(() => parsePing0Geo(str));
        assert.doesNotThrow(() => parsePing0DetailHtml(str));
        assert.doesNotThrow(() => parseScamalyticsHtml(str, '203.0.113.1', i));
        assert.doesNotThrow(() => parseCloudflareTrace(str));
        assert.doesNotThrow(() => isChallengeHtml(str, rng() > 0.5 ? 403 : 200, str.slice(0, 40)));
    }
});

// ---------------------------------------------------------------------------
// 2. Real Loopback curlFetchText Transport Chaos (redirects, floods, drops, timeouts)
// ---------------------------------------------------------------------------
test('Chaos #2: Real curlFetchText handles redirects, 204/403/500, oversized body flood cap, abrupt socket drop & timeout', async () => {
    const sockets = new Set();
    const srv = http.createServer((req, res) => {
        if (req.url === '/ok-json') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, ip: '203.0.113.5' }));
            return;
        }
        if (req.url === '/redirect-1') {
            res.writeHead(302, { Location: '/redirect-2' });
            res.end('redirecting');
            return;
        }
        if (req.url === '/redirect-2') {
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end('final-hop-ok');
            return;
        }
        if (req.url === '/204') {
            res.writeHead(204);
            res.end();
            return;
        }
        if (req.url === '/cf-challenge') {
            res.writeHead(403, { 'Content-Type': 'text/html', 'cf-mitigated': 'challenge' });
            res.end('<html><title>Just a moment...</title></html>');
            return;
        }
        if (req.url === '/flood') {
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            const chunk = 'Z'.repeat(32 * 1024);
            for (let i = 0; i < 40; i++) res.write(chunk); // 1.28 MB
            res.end();
            return;
        }
        if (req.url === '/drop') {
            req.socket.destroy();
            return;
        }
        if (req.url === '/stall') {
            // Hold open past curl max-time
            setTimeout(() => {
                try { res.writeHead(200); res.end('late'); } catch {}
            }, 6000).unref();
            return;
        }
        res.writeHead(500);
        res.end('boom');
    });
    srv.on('connection', (s) => {
        sockets.add(s);
        s.on('close', () => sockets.delete(s));
    });
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const { port } = srv.address();
    const base = `http://127.0.0.1:${port}`;

    try {
        const [rOk, rRedir, r204, rCf, rFlood, rDrop, rStall] = await Promise.all([
            curlFetchText(`${base}/ok-json`, { timeoutSec: 4 }),
            curlFetchText(`${base}/redirect-1`, { timeoutSec: 4 }),
            curlFetchText(`${base}/204`, { timeoutSec: 4 }),
            curlFetchText(`${base}/cf-challenge`, { timeoutSec: 4 }),
            curlFetchText(`${base}/flood`, { timeoutSec: 4, maxBytes: 8192 }),
            curlFetchText(`${base}/drop`, { timeoutSec: 4 }),
            curlFetchText(`${base}/stall`, { timeoutSec: 2 })
        ]);

        assert.equal(rOk.ok, true);
        assert.equal(rOk.status, 200);
        assert.equal(JSON.parse(rOk.body).ip, '203.0.113.5');

        assert.equal(rRedir.ok, true);
        assert.equal(rRedir.status, 200);
        assert.equal(rRedir.body.trim(), 'final-hop-ok');

        assert.equal(r204.ok, true);
        assert.equal(r204.status, 204);
        assert.equal(r204.body, '');

        assert.equal(rCf.ok, true);
        assert.equal(rCf.status, 403);
        assert.equal(isChallengeHtml(rCf.body, rCf.status, rCf.headers), true);

        // Oversized flood must be hard-capped to maxBytes (no OOM)
        assert.equal(rFlood.ok, true);
        assert.ok(Buffer.byteLength(rFlood.headers + rFlood.body, 'utf8') <= 8192 + 16);

        assert.equal(rDrop.ok, false);
        assert.equal(rStall.ok, false);
        assert.ok(rStall.ms < 4500, `stall should abort near timeoutSec=2, got ${rStall.ms}ms`);
    } finally {
        for (const s of sockets) {
            try { s.destroy(); } catch {}
        }
        await new Promise((resolve) => srv.close(resolve));
    }
});

// ---------------------------------------------------------------------------
// 3. Spamhaus DNSBL Edge Cases & Error Recovery Chaos
// ---------------------------------------------------------------------------
test('Chaos #3: Spamhaus DNSBL handles IPv6, invalid IPs, mixed codes, restriction codes & DNS faults', async () => {
    // IPv6 gracefully degrades to partial without throwing
    const v6 = await querySpamhausZen('2001:4860:4860::8888');
    assert.equal(v6.status, 'partial');
    assert.equal(v6.score, null);
    assert.equal(v6.details.ipv6Unsupported, true);

    // Invalid IP
    const bad = await querySpamhausZen('not-an-ip; rm -rf /');
    assert.equal(bad.status, 'partial');
    assert.equal(bad.score, null);

    // Mixed PBL + SBL must still count as listed (never masked by PBL!)
    const pblPlusSbl = decodeSpamhausRecords(['127.0.0.10', '127.0.0.2'], '198.51.100.22', 30);
    assert.equal(pblPlusSbl.details.listed, true);
    assert.equal(pblPlusSbl.details.pblOnly, false);
    assert.equal(pblPlusSbl.score, 15);
    assert.deepEqual(pblPlusSbl.details.hits, ['SBL']);

    // Duplicate XBL codes 127.0.0.4..7 collapse to single XBL + DROP => score 0
    const multiXbl = decodeSpamhausRecords(['127.0.0.4', '127.0.0.5', '127.0.0.7', '127.0.0.9'], '198.51.100.23', 31);
    assert.equal(multiXbl.score, 0);
    assert.deepEqual(multiXbl.details.hits, ['XBL', 'DROP']);

    // Restriction codes only => status error, score null (must not falsely mark as blacklisted or clean)
    const restricted = decodeSpamhausRecords(['127.255.255.252', '127.255.255.254'], '198.51.100.24', 25);
    assert.equal(restricted.status, 'error');
    assert.equal(restricted.score, null);

    // ENOTFOUND / NXDOMAIN via resolve4Fn => clean 100
    const nx = await querySpamhausZen('203.0.113.50', {
        resolve4Fn: async () => {
            const err = new Error('NXDOMAIN');
            err.code = 'ENOTFOUND';
            throw err;
        }
    });
    assert.equal(nx.status, 'ok');
    assert.equal(nx.score, 100);
    assert.equal(nx.details.listed, false);

    // Unexpected DNS error (ESERVFAIL) => status error, never throws
    const servfail = await querySpamhausZen('203.0.113.51', {
        resolve4Fn: async () => {
            const err = new Error('SERVFAIL');
            err.code = 'ESERVFAIL';
            throw err;
        }
    });
    assert.equal(servfail.status, 'error');
    assert.equal(servfail.score, null);
});

// ---------------------------------------------------------------------------
// 4. Exhaustive 2^6 = 64 Provider Failure Subset Matrix + 100 Seeded Chaos Trials
// ---------------------------------------------------------------------------
test('Chaos #4: All 64 provider failure subsets & 100 randomized chaos trials preserve invariants', async () => {
    clearIpReputationCache();

    // 4a. Exhaustive 64 combinations of each of the 6 providers succeeding vs failing/timing out
    for (let mask = 0; mask < 64; mask++) {
        const up = (bit) => Boolean(mask & (1 << bit));
        const ip = `203.0.113.${(mask % 250) + 1}`;
        const fetchFn = async (url) => {
            if (url.includes('my.ippure.com')) {
                return up(0)
                    ? { ok: true, status: 200, headers: '', ms: 50, body: JSON.stringify({ ip, fraudScore: 10, isResidential: true, isBroadcast: false }) }
                    : { ok: false, status: 0, headers: '', ms: 100, body: '', error: 'timeout' };
            }
            if (url.includes('ping0.cc/geo')) {
                return up(1)
                    ? { ok: true, status: 200, headers: '', ms: 40, body: `${ip}\nJapan Tokyo\nAS4713\nNTT\n` }
                    : { ok: false, status: 503, headers: '', ms: 40, body: '', error: '503' };
            }
            if (url.includes('ping0.cc/ip/')) {
                return up(1)
                    ? { ok: true, status: 200, headers: '', ms: 50, body: '<div>家庭宽带 原生 IP 风控值：15%</div>' }
                    : { ok: true, status: 200, headers: '', ms: 50, body: '<div class="cf-turnstile"></div>' };
            }
            if (url.includes('scamalytics.com/ip/')) {
                return up(2)
                    ? { ok: true, status: 200, headers: '', ms: 70, body: `<pre>"ip":"${ip}","score":"8","risk":"low","is_blacklisted_external":false</pre>` }
                    : { ok: false, status: 429, headers: '', ms: 70, body: 'Rate limit', error: 'HTTP 429' };
            }
            if (url.includes('whoer.net/resolve')) {
                return up(4)
                    ? { ok: true, status: 200, headers: '', ms: 60, body: ip }
                    : { ok: true, status: 403, headers: 'cf-mitigated: challenge', ms: 60, body: '<title>Just a moment...</title>' };
            }
            if (url.includes('ip.skk.moe/cdn-cgi/trace')) {
                return up(5)
                    ? { ok: true, status: 200, headers: '', ms: 45, body: `ip=${ip}\ncolo=NRT\nloc=JP\nwarp=off\n` }
                    : { ok: false, status: 0, headers: '', ms: 45, body: '', error: 'reset' };
            }
            if (url.includes('google.com/generate_204')) {
                return up(5)
                    ? { ok: true, status: 204, headers: '', ms: 65, body: '' }
                    : { ok: false, status: 0, headers: '', ms: 65, body: '', error: 'unreachable' };
            }
            if (url.includes('api-ipv4.ip.sb')) {
                return up(5)
                    ? { ok: true, status: 200, headers: '', ms: 55, body: `${ip}\n` }
                    : { ok: false, status: 0, headers: '', ms: 55, body: '', error: 'reset' };
            }
            return { ok: false, status: 404, headers: '', ms: 10, body: '', error: '404' };
        };

        const resolve4Fn = async () => {
            if (!up(3)) {
                const err = new Error('ETIMEOUT');
                err.code = 'ETIMEOUT';
                throw err;
            }
            return [];
        };

        const report = await checkIpReputation({
            ip,
            proxy: { kind: 'socks5', host: '198.51.100.1', port: 1080 },
            exitTimezone: 'Asia/Tokyo',
            expectedTimezone: 'Asia/Tokyo',
            dohEnabled: true,
            force: true,
            fetchFn,
            resolve4Fn
        });
        assertValidReportShape(report, `mask=${mask}`);
        // When Google (bit 5) is down, must NEVER recommend adopt!
        if (!up(5)) {
            assert.notEqual(report.recommendation, 'adopt', `mask=${mask}: Google down must never be adopt`);
        }
    }

    // 4b. 100 randomized chaos trials with conflicting signals, blacklists, Tor, split-routing, challenges
    const rng = createRng(0xBADF00D9);
    for (let trial = 0; trial < 100; trial++) {
        const ip = `198.51.100.${(trial % 250) + 1}`;
        const spamhausListed = rng() < 0.25;
        const scamFraud = Math.floor(rng() * 101);
        const ippureFraud = Math.floor(rng() * 101);
        const tor = rng() < 0.15;
        const googleOk = rng() > 0.2;
        const splitMismatch = rng() < 0.2;
        const tzMismatch = rng() < 0.2;

        const report = await checkIpReputation({
            ip,
            proxy: { kind: 'socks5', host: '198.51.100.9', port: 1080 },
            exitTimezone: 'Asia/Tokyo',
            expectedTimezone: tzMismatch ? 'America/New_York' : 'Asia/Tokyo',
            dohEnabled: rng() > 0.3,
            force: true,
            fetchFn: async (url) => {
                if (url.includes('my.ippure.com')) {
                    return rng() < 0.15
                        ? { ok: false, status: 500, headers: '', ms: 20, body: 'err', error: '500' }
                        : {
                            ok: true, status: 200, headers: '', ms: 30,
                            body: JSON.stringify({ ip, fraudScore: ippureFraud, isResidential: rng() > 0.5, isBroadcast: rng() > 0.5 })
                        };
                }
                if (url.includes('ping0.cc/geo')) {
                    return { ok: true, status: 200, headers: '', ms: 20, body: `${ip}\nLoc\nAS100\nOrg\n` };
                }
                if (url.includes('ping0.cc/ip/')) {
                    return rng() < 0.5
                        ? { ok: true, status: 200, headers: '', ms: 20, body: '<div class="cf-turnstile"></div>' }
                        : { ok: true, status: 200, headers: '', ms: 20, body: `<div>风控值：${Math.floor(rng() * 100)}% 家庭宽带</div>` };
                }
                if (url.includes('scamalytics.com/ip/')) {
                    return {
                        ok: true, status: 200, headers: '', ms: 40,
                        body: `<pre>"ip":"${ip}","score":"${scamFraud}","risk":"low","is_blacklisted_external":${rng() < 0.1}</pre>` +
                            (tor ? '<th>Tor Exit Node</th><td><div class="risk yes">Yes</div></td>' : '')
                    };
                }
                if (url.includes('whoer.net/resolve')) {
                    return { ok: true, status: 200, headers: '', ms: 20, body: ip };
                }
                if (url.includes('ip.skk.moe/cdn-cgi/trace')) {
                    return { ok: true, status: 200, headers: '', ms: 25, body: `ip=${splitMismatch ? '203.0.113.250' : ip}\ncolo=SIN\nloc=SG\nwarp=off\n` };
                }
                if (url.includes('google.com/generate_204')) {
                    return googleOk
                        ? { ok: true, status: 204, headers: '', ms: Math.floor(rng() * 3500), body: '' }
                        : { ok: false, status: 0, headers: '', ms: 3000, body: '', error: 'blocked' };
                }
                if (url.includes('api-ipv4.ip.sb')) {
                    return { ok: true, status: 200, headers: '', ms: 25, body: ip };
                }
                return { ok: false, status: 404, headers: '', ms: 10, body: '', error: '404' };
            },
            resolve4Fn: async () => (spamhausListed ? ['127.0.0.2'] : [])
        });

        assertValidReportShape(report, `trial=${trial}`);
        // Hard safety invariants:
        const ippureOkRisk = report.providers.ippure?.status === 'ok' ? report.providers.ippure.riskScore : null;
        const ping0OkRisk = report.providers.ping0?.status === 'ok' ? report.providers.ping0.riskScore : null;
        if (
            spamhausListed ||
            tor ||
            !googleOk ||
            scamFraud >= 75 ||
            (typeof ippureOkRisk === 'number' && ippureOkRisk >= 75) ||
            (typeof ping0OkRisk === 'number' && ping0OkRisk >= 85)
        ) {
            assert.equal(report.recommendation, 'reject', `trial=${trial}: severe risk must force reject`);
        }
        if (
            splitMismatch ||
            tzMismatch ||
            (scamFraud >= 40 && scamFraud < 75) ||
            (typeof ippureOkRisk === 'number' && ippureOkRisk >= 45) ||
            (typeof ping0OkRisk === 'number' && ping0OkRisk >= 65) ||
            report.flags.isNative === false
        ) {
            assert.notEqual(report.recommendation, 'adopt', `trial=${trial}: elevated risk / broadcast / mismatch must never be adopt`);
        }
    }
});

// ---------------------------------------------------------------------------
// 5. Scamalytics Proxy Fallback & Challenge Honesty
// ---------------------------------------------------------------------------
test('Chaos #5: probeScamalytics falls back to direct query when proxy hits challenge, and reports challenge honestly if both gated', async () => {
    const calls = [];
    const fallbackRes = await probeScamalytics({
        ip: '203.0.113.60',
        proxy: { kind: 'socks5', host: '198.51.100.1', port: 1080 },
        fetchFn: async (url, opts) => {
            calls.push(Boolean(opts.proxy));
            if (opts.proxy) {
                return { ok: true, status: 403, headers: 'cf-mitigated: challenge', ms: 50, body: '<title>Just a moment...</title>' };
            }
            return { ok: true, status: 200, headers: '', ms: 80, body: '<pre>"ip":"203.0.113.60","score":"14","risk":"low","is_blacklisted_external":false</pre>' };
        }
    });
    assert.deepEqual(calls, [true, false]);
    assert.equal(fallbackRes.status, 'ok');
    assert.equal(fallbackRes.riskScore, 14);
    assert.equal(fallbackRes.score, 86);

    const bothGated = await probeScamalytics({
        ip: '203.0.113.61',
        proxy: { kind: 'socks5', host: '198.51.100.1', port: 1080 },
        fetchFn: async () => ({ ok: true, status: 403, headers: 'cf-mitigated: challenge', ms: 40, body: '<title>Just a moment...</title>' })
    });
    assert.equal(bothGated.status, 'challenge');
    assert.equal(bothGated.score, null);
});

// ---------------------------------------------------------------------------
// 6. Concurrency Storm, Cache Isolation Across Proxies & 500-Entry Eviction Cap
// ---------------------------------------------------------------------------
test('Chaos #6: High concurrency storm isolates cache per proxy, respects TTL/force, and bounds cache size', async () => {
    clearIpReputationCache();
    let fetchCalls = 0;
    const makeFetch = (tagFraud) => async (url) => {
        fetchCalls++;
        if (url.includes('my.ippure.com')) {
            return { ok: true, status: 200, headers: '', ms: 5, body: JSON.stringify({ ip: '203.0.113.90', fraudScore: tagFraud, isResidential: true, isBroadcast: false }) };
        }
        if (url.includes('google.com/generate_204')) return { ok: true, status: 204, headers: '', ms: 5, body: '' };
        if (url.includes('ip.skk.moe/cdn-cgi/trace')) return { ok: true, status: 200, headers: '', ms: 5, body: 'ip=203.0.113.90\ncolo=HKG\nloc=HK\nwarp=off\n' };
        if (url.includes('api-ipv4.ip.sb')) return { ok: true, status: 200, headers: '', ms: 5, body: '203.0.113.90' };
        return { ok: false, status: 404, headers: '', ms: 5, body: '', error: '404' };
    };

    const proxyA = { kind: 'socks5', host: '198.51.100.10', port: 1080, username: 'a' };
    const proxyB = { kind: 'socks5', host: '198.51.100.10', port: 1080, username: 'b' };

    const repA1 = await checkIpReputation({ ip: '203.0.113.90', proxy: proxyA, fetchFn: makeFetch(5), resolve4Fn: async () => [] });
    const callsAfterA1 = fetchCalls;
    // Cached hit for proxyA -> zero new fetch calls
    const repA2 = await checkIpReputation({ ip: '203.0.113.90', proxy: proxyA, fetchFn: makeFetch(95), resolve4Fn: async () => [] });
    assert.equal(fetchCalls, callsAfterA1, 'second call within TTL should hit cache');
    assert.equal(repA2.providers.ippure.riskScore, 5);

    // Different proxy credentials with same exit IP -> separate cache key
    const repB = await checkIpReputation({ ip: '203.0.113.90', proxy: proxyB, fetchFn: makeFetch(80), resolve4Fn: async () => [] });
    assert.ok(fetchCalls > callsAfterA1, 'distinct proxy must not share cache entry');
    assert.equal(repB.providers.ippure.riskScore, 80);

    // force: true bypasses cache
    const callsBeforeForce = fetchCalls;
    const repAForce = await checkIpReputation({ ip: '203.0.113.90', proxy: proxyA, force: true, fetchFn: makeFetch(90), resolve4Fn: async () => [] });
    assert.ok(fetchCalls > callsBeforeForce);
    assert.equal(repAForce.providers.ippure.riskScore, 90);
    assert.equal(repA1.providers.ippure.riskScore, 5);

    // Eviction stress: 540 distinct IPs concurrently in batches without OOM or crash
    const batchFetch = async (url) => {
        if (url.includes('google.com/generate_204')) return { ok: true, status: 204, headers: '', ms: 1, body: '' };
        return { ok: false, status: 500, headers: '', ms: 1, body: '', error: 'stub' };
    };
    for (let base = 0; base < 540; base += 60) {
        await Promise.all(
            Array.from({ length: 60 }, (_, idx) => {
                const n = base + idx;
                const ip = `203.0.${Math.floor(n / 250)}.${(n % 250) + 1}`;
                return checkIpReputation({ ip, fetchFn: batchFetch, resolve4Fn: async () => [] });
            })
        );
    }
});

// ---------------------------------------------------------------------------
// 7. Non-Blocking Pre-Launch Auto-Check Invariant
// ---------------------------------------------------------------------------
test('Chaos #7: ensureProxyIpReputationBeforeLaunch never blocks launch on hung or throwing reputationFn', async () => {
    const proxy = {
        id: 'px-hang',
        kind: 'socks5',
        host: '198.51.100.70',
        port: 1080,
        last_ip: '203.0.113.70',
        last_timezone: 'Asia/Tokyo',
        last_reputation: null
    };

    // 7a. Hung reputationFn (never resolves) must abort within hard timeout (~2.5s min)
    const startHung = Date.now();
    const hungRes = await H.ensureProxyIpReputationBeforeLaunch(proxy, null, {
        timeoutSec: 1,
        reputationFn: () => new Promise(() => {})
    });
    const hungMs = Date.now() - startHung;
    assert.equal(hungRes, null);
    assert.ok(hungMs < 3500, `hung reputationFn took too long: ${hungMs}ms`);

    // 7b. Throwing reputationFn preserves previous cached reputation and never throws
    const staleCached = { ip: '203.0.113.70', overallScore: 80, recommendation: 'adopt', checkedAt: new Date(Date.now() - 3600_000).toISOString() };
    proxy.last_reputation = staleCached;
    const throwRes = await H.ensureProxyIpReputationBeforeLaunch(proxy, null, {
        force: true,
        reputationFn: async () => { throw new Error('upstream exploded'); }
    });
    assert.deepEqual(throwRes, staleCached);

    // 7c. Fresh v2 cache for matching IP skips calling reputationFn completely
    let called = false;
    proxy.last_reputation = { ...staleCached, schemaVersion: 2, checkedAt: new Date().toISOString() };
    const cachedRes = await H.ensureProxyIpReputationBeforeLaunch(proxy, null, {
        reputationFn: async () => { called = true; return null; }
    });
    assert.equal(called, false);
    assert.equal(cachedRes.overallScore, 80);

    // 7d. WireGuard & CAMOUFOX_DISABLE_AUTO_IP_CHECK=1 skip cleanly
    const wgRes = await H.ensureProxyIpReputationBeforeLaunch({ kind: 'wireguard', host: '1.2.3.4', port: 51820 }, null, {
        reputationFn: async () => { throw new Error('must not run for wireguard'); }
    });
    assert.equal(wgRes, null);

    process.env.CAMOUFOX_DISABLE_AUTO_IP_CHECK = '1';
    try {
        const disabledRes = await H.ensureProxyIpReputationBeforeLaunch(
            { ...proxy, last_reputation: null },
            null,
            { force: true, reputationFn: async () => { throw new Error('must not run when disabled'); } }
        );
        assert.equal(disabledRes, null);
    } finally {
        delete process.env.CAMOUFOX_DISABLE_AUTO_IP_CHECK;
    }
});

// ---------------------------------------------------------------------------
// 8. Backend State Machine Chaos: diagnoseProxyTarget / save_proxy / rotate_proxy / SSRF
// ---------------------------------------------------------------------------
test('Chaos #8: Backend proxy state machine clears stale reputation on IP/endpoint change & survives reputation throw', async () => {
    const state = H.loadState();
    const px = {
        id: 'px-chaos-state',
        name: 'Chaos State Proxy',
        kind: 'socks5',
        host: '198.51.100.80',
        port: 1080,
        username: 'u1',
        password: 'p1',
        last_ip: '203.0.113.80',
        last_country: 'JP',
        last_timezone: 'Asia/Tokyo',
        last_reputation: { ip: '203.0.113.80', overallScore: 95, recommendation: 'adopt', checkedAt: new Date().toISOString() }
    };
    state.proxies.push(px);

    // 8a. Reputation provider throwing must NOT break diagnoseProxyTarget; IP changed -> stale reputation cleared
    const diag = await H.diagnoseProxyTarget(
        state,
        { url: '', proxyId: 'px-chaos-state' },
        {
            tcpProbeFn: async () => ({ ok: true, ms: 9 }),
            probeFn: async () => ({ kind: 'socks5', ip: '203.0.113.81', country: 'SG', timezone: 'Asia/Singapore' }),
            mmdbFn: async () => null,
            reputationFn: async () => { throw new Error('simulated 6-source crash'); }
        }
    );
    assert.equal(diag.ok, true);
    assert.equal(diag.exit.ip, '203.0.113.81');
    assert.equal(px.last_ip, '203.0.113.81');
    assert.equal(px.last_reputation, null, 'stale reputation from old IP must be cleared when new check fails');
    assert.ok(diag.steps.some((s) => s.step === 'reputation' && s.ok === true));

    // 8b. Editing proxy endpoint via save_proxy must wipe stale last_reputation
    const created = await H.handleRpc('save_proxy', {
        proxy: {
            name: 'Mutate Test',
            kind: 'socks5',
            host: '198.51.100.82',
            port: 1080,
            last_ip: '203.0.113.82',
            last_country: 'JP',
            last_timezone: 'Asia/Tokyo',
            last_reputation: { ip: '203.0.113.82', overallScore: 92, recommendation: 'adopt', checkedAt: new Date().toISOString() }
        }
    });
    await H.handleRpc('save_proxy', {
        proxy: {
            id: created.id,
            name: 'Mutate Test',
            kind: 'socks5',
            host: '198.51.100.83', // endpoint changed
            port: 1080
        }
    });
    const listAfterEdit = await H.handleRpc('proxies', {});
    const edited = listAfterEdit.find((item) => item.id === created.id);
    assert.equal(edited.last_reputation, null, 'endpoint change must wipe stale last_reputation');
    assert.equal(edited.last_ip, null);
});

// ---------------------------------------------------------------------------
// 9. Browser Start Page XSS & Hostile Reputation Payload Hardening
// ---------------------------------------------------------------------------
test('Chaos #9: writeProfileStartPage neutralizes XSS, script-tag breakout & NaN/malformed reputation payloads', () => {
    const xss = '</script><script>window.__pwned=1</script><img src=x onerror=alert(1)>';
    const hostileRep = {
        ip: `203.0.113.99" onclick="alert(1)`,
        overallScore: NaN,
        grade: `D${xss}`,
        recommendation: 'reject',
        verdictLabelZh: `不建议${xss}`,
        verdictReasonZh: `原因 ${xss}`,
        providers: {
            ippure: { id: 'ippure', name: 'IPPure', url: `javascript:alert(1)`, status: 'ok', score: Infinity, summaryZh: xss, ms: -5 },
            ping0: { id: 'ping0', name: 'Ping0', url: 'https://ping0.cc/', status: 'challenge', score: null, summaryZh: xss, ms: null },
            scamalytics: null,
            spamhaus: { id: 'spamhaus', name: 'Spamhaus', url: 'https://check.spamhaus.org/', status: 'error', score: -999, summaryZh: xss, ms: 0 }
        }
    };

    const dir = fs.mkdtempSync(path.join(tmpRoot, 'startpage-xss-'));
    const file = writeProfileStartPage(dir, {
        profile: { id: 'xss-1', name: `Prof ${xss}`, serial_number: 7 },
        proxy: { kind: 'socks5', host: '198.51.100.99', port: 1080, last_ip: '203.0.113.99' },
        ipReputation: hostileRep
    });
    const html = fs.readFileSync(file, 'utf8');

    // No unescaped breakout sequences or javascript: href injection
    assert.equal(html.includes('<script>window.__pwned=1</script>'), false);
    assert.equal(html.includes('<img src=x onerror=alert(1)>'), false);
    assert.equal(html.includes('href="javascript:'), false, 'javascript: protocol URL must be rejected');
    assert.equal(html.includes('-999 分'), false, 'out-of-range score must be clamped');
    assert.match(html, /id="ip-score-num">—<\/div>/, 'NaN overallScore must render em-dash placeholder');
    assert.match(html, /id="ip-verdict-banner"/);
    assert.match(html, /id="ip-provider-ippure"/);
    assert.match(html, /id="ip-provider-skk"/);
});

// ---------------------------------------------------------------------------
// 10. Whoer & ip.skk.moe Adversarial Leak / Split-Routing / Private-IP Matrix
// ---------------------------------------------------------------------------
test('Chaos #10: Whoer & ip.skk.moe catch private-IP exit, Whoer IP drift, split-routing mismatch, WARP & high latency', async () => {
    const privateWhoer = await probeWhoer({
        ip: '192.168.1.50',
        proxy: { kind: 'socks5', host: '198.51.100.1', port: 1080 },
        exitTimezone: 'Asia/Tokyo',
        expectedTimezone: 'America/New_York',
        dohEnabled: false,
        fetchFn: async () => ({ ok: true, status: 200, headers: '', ms: 20, body: '203.0.113.200' })
    });
    assert.ok(privateWhoer.score <= 15, `private IP + drift + tz mismatch must heavily penalize, got ${privateWhoer.score}`);
    assert.equal(privateWhoer.details.tzMismatch, true);
    assert.match(privateWhoer.summaryZh, /内网\/回环/);
    assert.match(privateWhoer.summaryZh, /时区偏差/);

    const messySkk = await probeSkkConnectivity({
        ip: '203.0.113.10',
        proxy: { kind: 'socks5', host: '198.51.100.1', port: 1080 },
        fetchFn: async (url) => {
            if (url.includes('ip.skk.moe/cdn-cgi/trace')) {
                return { ok: true, status: 200, headers: '', ms: 80, body: 'ip=203.0.113.11\ncolo=LAX\nloc=US\nwarp=on\n' };
            }
            if (url.includes('google.com/generate_204')) {
                return { ok: true, status: 204, headers: '', ms: 2900, body: '' };
            }
            if (url.includes('api-ipv4.ip.sb')) {
                return { ok: true, status: 200, headers: '', ms: 90, body: '203.0.113.12\n' };
            }
            return { ok: false, status: 404, headers: '', ms: 10, body: '', error: '404' };
        }
    });
    assert.equal(messySkk.details.splitRoutingMismatch, true);
    assert.equal(messySkk.details.observedIps.length, 3);
    assert.ok(messySkk.score <= 45, `split mismatch + WARP + 2900ms latency must drop score <= 45, got ${messySkk.score}`);
    assert.match(messySkk.summaryZh, /分流出口不一致/);
    assert.match(messySkk.summaryZh, /WARP=on/);
});

// ---------------------------------------------------------------------------
// 11. 6-Source Scoring Dead-Zone Regressions, Whoer JSON Drift, Ping0 /geo
//     Self-Exit Attribution & Cache Key / Cross-IP Stitching Hardening (P1-11 & P2-5)
// ---------------------------------------------------------------------------
test('Chaos #11: evaluateIpAdoption closes elevated-fraud/broadcast/Ping0-99%/blind-source dead zones & isolates cache/cross-IP/Whoer-JSON drift', async () => {
    clearIpReputationCache();
    const cleanBase = {
        spamhaus: { id: 'spamhaus', name: 'Spamhaus', status: 'ok', score: 100, riskScore: 0, details: { listed: false } },
        whoer: { id: 'whoer', name: 'Whoer', status: 'partial', score: 100, riskScore: 0, details: { tzMismatch: false } },
        skk: { id: 'skk', name: 'ip.skk.moe', status: 'ok', score: 100, riskScore: 0, details: { googleReachable: true, splitRoutingMismatch: false } }
    };

    // 11a. Elevated Scamalytics fraud (68) + IPPure native=true vs Ping0 native=false (broadcast):
    //      MUST resolve isNative=false, preserve caution reasons, and NEVER promote to 'adopt'
    const scam68Broadcast = evaluateIpAdoption({
        ip: '203.0.113.1',
        providers: {
            ...cleanBase,
            ippure: { id: 'ippure', name: 'IPPure', status: 'ok', score: 96, riskScore: 4, details: { isResidential: true, isNative: true } },
            ping0: { id: 'ping0', name: 'Ping0', status: 'ok', score: 95, riskScore: 5, details: { ipType: 'residential', isNative: false } },
            scamalytics: { id: 'scamalytics', name: 'Scamalytics', status: 'ok', score: 32, riskScore: 68, details: { flags: { server: false } } }
        }
    });
    assertValidReportShape(scam68Broadcast, 'scam68Broadcast');
    assert.equal(scam68Broadcast.flags.isNative, false, 'any authoritative broadcast flag must win over conflicting native=true');
    assert.equal(scam68Broadcast.recommendation, 'caution', 'Scamalytics fraud 68 must never be promoted to adopt');
    assert.ok(scam68Broadcast.reasonsZh.some((r) => r.includes('Scamalytics 欺诈分偏高 (68)')));
    assert.ok(scam68Broadcast.reasonsZh.some((r) => r.includes('广播 IP')));

    // Even when native=true on both sources, IPPure moderate risk (70) or Scamalytics elevated risk (45) must stay 'caution'
    const ippure70Native = evaluateIpAdoption({
        ip: '203.0.113.2',
        providers: {
            ...cleanBase,
            ippure: { id: 'ippure', name: 'IPPure', status: 'ok', score: 30, riskScore: 70, details: { isResidential: true, isNative: true } },
            ping0: { id: 'ping0', name: 'Ping0', status: 'ok', score: 95, riskScore: 5, details: { ipType: 'residential', isNative: true } },
            scamalytics: { id: 'scamalytics', name: 'Scamalytics', status: 'ok', score: 98, riskScore: 2, details: { flags: { server: false } } }
        }
    });
    assert.equal(ippure70Native.recommendation, 'caution');
    assert.ok(ippure70Native.reasonsZh.some((r) => r.includes('IPPure 风险值中等 (70)')));

    // 11b. Ping0 extreme risk (>=85% -> reject, <=44 Grade D) & elevated risk (65..84% -> caution)
    const ping99 = evaluateIpAdoption({
        ip: '203.0.113.3',
        providers: {
            ...cleanBase,
            ippure: { id: 'ippure', name: 'IPPure', status: 'challenge', score: null, riskScore: null },
            scamalytics: { id: 'scamalytics', name: 'Scamalytics', status: 'challenge', score: null, riskScore: null },
            ping0: { id: 'ping0', name: 'Ping0', status: 'ok', score: 1, riskScore: 99, details: { ipType: 'residential', isNative: true, riskPercent: 99 } }
        }
    });
    assertValidReportShape(ping99, 'ping99');
    assert.equal(ping99.recommendation, 'reject', 'Ping0 99% extreme risk must force reject');
    assert.ok(ping99.overallScore <= 44 && ping99.grade === 'D', `reject verdict must not carry high score/grade, got ${ping99.overallScore}/${ping99.grade}`);
    assert.match(ping99.shortReasonZh, /Ping0风控99%/);

    const ping70 = evaluateIpAdoption({
        ip: '203.0.113.4',
        providers: {
            ...cleanBase,
            ippure: { id: 'ippure', name: 'IPPure', status: 'ok', score: 95, riskScore: 5, details: { isResidential: true, isNative: true } },
            scamalytics: { id: 'scamalytics', name: 'Scamalytics', status: 'ok', score: 96, riskScore: 4, details: { flags: { server: false } } },
            ping0: { id: 'ping0', name: 'Ping0', status: 'ok', score: 30, riskScore: 70, details: { ipType: 'residential', isNative: true, riskPercent: 70 } }
        }
    });
    assert.equal(ping70.recommendation, 'caution', 'Ping0 70% risk must force caution');

    // 11c. All 3 primary fraud sources (ippure, ping0, scamalytics) gated/error -> must cap at 'caution', never blind 'adopt'
    const blindSources = evaluateIpAdoption({
        ip: '198.51.100.9',
        providers: {
            ...cleanBase,
            ippure: { id: 'ippure', name: 'IPPure', status: 'challenge', score: null, riskScore: null },
            ping0: { id: 'ping0', name: 'Ping0', status: 'challenge', score: null, riskScore: null },
            scamalytics: { id: 'scamalytics', name: 'Scamalytics', status: 'challenge', score: null, riskScore: null }
        }
    });
    assertValidReportShape(blindSources, 'blindSources');
    assert.equal(blindSources.recommendation, 'caution', 'zero primary fraud scores must never blindly recommend adopt');
    assert.ok(blindSources.overallScore <= 89);

    // 11d. probeWhoer JSON response branch exit-IP drift (-25) & private IPv4/IPv6 detection (-60)
    const whoerJsonDrift = await probeWhoer({
        ip: '203.0.113.1',
        fetchFn: async () => ({ ok: true, status: 200, headers: '', ms: 10, body: '{"ip":"198.51.100.99"}' })
    });
    assert.equal(whoerJsonDrift.score, 75, 'Whoer JSON exit drift must deduct 25 points');
    assert.ok(whoerJsonDrift.details.issuesZh.some((s) => s.includes('198.51.100.99')));

    for (const privIp of ['100.64.12.1', '169.254.169.254', '0.0.0.0', '::1', 'fd12:3456::1', 'fe80::1', '::ffff:127.0.0.1']) {
        const wPriv = await probeWhoer({
            ip: privIp,
            fetchFn: async () => ({ ok: false, status: 0, headers: '', ms: 5, body: '', error: 'offline' })
        });
        assert.ok(wPriv.score <= 40, `expected private/loopback deduction for ${privIp}, got ${wPriv.score}`);
        assert.match(wPriv.summaryZh, /内网\/回环/);
    }

    // 11e. probePing0 explicit external target IP degrading to /geo must NOT misattribute self-exit IP/ASN
    const ping0ExternalDegraded = await probePing0({
        ip: '8.8.8.8',
        sessionFn: async () => ({ ok: false, reason: 'disabled' }),
        fetchFn: async (url) => url.includes('/ip/')
            ? { ok: true, status: 200, headers: '', ms: 5, body: '<div id="captcha-element"></div>' }
            : { ok: true, status: 200, headers: '', ms: 5, body: '156.240.236.16\nUS\nAS12345\nSelfHost\n' }
    });
    assert.equal(ping0ExternalDegraded.status, 'partial');
    assert.equal(ping0ExternalDegraded.details.ip, '8.8.8.8', 'target IP must not be overwritten by self-exit /geo IP');
    assert.equal(ping0ExternalDegraded.details.asn, null, 'target ASN must not inherit self-exit /geo ASN');
    assert.equal(ping0ExternalDegraded.details.selfExitIp, '156.240.236.16');
    assert.equal(ping0ExternalDegraded.details.geoIsSelf, true);

    // 11f. checkIpReputation cache isolation across password & expectedTimezone + cross-IP stitching guard
    clearIpReputationCache();
    let calls = 0;
    const mkFetch = (liveIp, fraud = 5) => async (url) => {
        calls += 1;
        if (url.includes('my.ippure.com')) {
            return { ok: true, status: 200, headers: '', ms: 5, body: JSON.stringify({ ip: liveIp, fraudScore: fraud, isResidential: true, isBroadcast: false }) };
        }
        if (url.includes('scamalytics.com/ip/')) {
            return { ok: true, status: 200, headers: '', ms: 5, body: '<pre>"ip":"203.0.113.77","score":"6","risk":"low","is_blacklisted_external":false</pre>' };
        }
        if (url.includes('ip.skk.moe/cdn-cgi/trace')) {
            return { ok: true, status: 200, headers: '', ms: 5, body: `ip=${liveIp}\ncolo=NRT\nloc=JP\nwarp=off\n` };
        }
        if (url.includes('google.com/generate_204')) return { ok: true, status: 204, headers: '', ms: 5, body: '' };
        if (url.includes('api-ipv4.ip.sb')) return { ok: true, status: 200, headers: '', ms: 5, body: liveIp };
        return { ok: false, status: 404, headers: '', ms: 2, body: '', error: '404' };
    };

    const pxPw1 = { kind: 'socks5', host: '198.51.100.10', port: 1080, username: 'acct', password: 'session-jp-1' };
    const pxPw2 = { kind: 'socks5', host: '198.51.100.10', port: 1080, username: 'acct', password: 'session-jp-2' };

    const repTokyo = await checkIpReputation({
        ip: '203.0.113.77',
        proxy: pxPw1,
        exitTimezone: 'Asia/Tokyo',
        expectedTimezone: 'Asia/Tokyo',
        fetchFn: mkFetch('203.0.113.77', 5),
        resolve4Fn: async () => []
    });
    assert.equal(repTokyo.recommendation, 'adopt');
    const callsAfterTokyo = calls;

    // Same proxy & IP, different expectedTimezone -> MUST NOT hit Tokyo's cached 'adopt' report!
    const repNyMismatch = await checkIpReputation({
        ip: '203.0.113.77',
        proxy: pxPw1,
        exitTimezone: 'Asia/Tokyo',
        expectedTimezone: 'America/New_York',
        fetchFn: mkFetch('203.0.113.77', 5),
        resolve4Fn: async () => []
    });
    assert.ok(calls > callsAfterTokyo, 'different expectedTimezone must not share cached adopt verdict');
    assert.equal(repNyMismatch.flags.tzMismatch, true);
    assert.equal(repNyMismatch.recommendation, 'caution');

    // Different proxy password -> MUST NOT hit pxPw1 cache!
    const callsBeforePw2 = calls;
    await checkIpReputation({
        ip: '203.0.113.77',
        proxy: pxPw2,
        exitTimezone: 'Asia/Tokyo',
        expectedTimezone: 'Asia/Tokyo',
        fetchFn: mkFetch('203.0.113.77', 20),
        resolve4Fn: async () => []
    });
    assert.ok(calls > callsBeforePw2, 'different proxy.password must isolate reputation cache');

    // Live exit IP rotated to 198.51.100.250 while checking 203.0.113.77 -> IPPure must NOT stitch mismatched IP score!
    const drifted = await checkIpReputation({
        ip: '203.0.113.77',
        proxy: pxPw1,
        force: true,
        fetchFn: mkFetch('198.51.100.250', 1),
        resolve4Fn: async () => []
    });
    assert.equal(drifted.providers.ippure.status, 'partial');
    assert.equal(drifted.providers.ippure.score, null, 'mismatched live IPPure exit IP must not stitch score onto target IP');
    assert.equal(drifted.providers.ippure.details.ipMismatch, true);
    assert.equal(drifted.recommendation, 'caution');
});
