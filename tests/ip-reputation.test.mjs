import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
    parseIpPureResponse,
    parsePing0Geo,
    parsePing0DetailHtml,
    parseScamalyticsHtml,
    parseIpqsResponse,
    parseTrustIpResponse,
    parseBrowserLeaksHtml,
    decodeSpamhausRecords,
    parseCloudflareTrace,
    evaluateIpAdoption,
    checkIpReputation,
    clearIpReputationCache,
    isChallengeHtml,
    probePing0,
    acquirePing0Session,
    buildCurlConfigLines
} from '../fingerprint/desktop/ip-reputation.mjs';
const tmpStateRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-iprep-state-'));
process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = path.join(tmpStateRoot, 'state');
process.env.CAMOUFOX_PROFILES_DIR = path.join(tmpStateRoot, 'profiles');
fs.mkdirSync(process.env.GMAIL_CREATOR_STATE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.CAMOUFOX_PROFILES_DIR, { recursive: true, mode: 0o700 });

const { writeProfileStartPage } = await import('../fingerprint/desktop/browser-branding.mjs');
const { __serverTestHooks: H } = await import('../fingerprint/desktop/server.mjs');

test.after(() => {
    try { H.flushPendingStateSync(); } catch {}
    try { fs.rmSync(tmpStateRoot, { recursive: true, force: true }); } catch {}
});

test('parseIpPureResponse parses purity, residential and native flags', () => {
    const raw = JSON.stringify({
        ip: '203.0.113.42',
        asn: 12345,
        asOrganization: 'Example Fiber Broadband',
        countryCode: 'JP',
        city: 'Tokyo',
        timezone: 'Asia/Tokyo',
        fraudScore: 12,
        isResidential: true,
        isBroadcast: false
    });
    const res = parseIpPureResponse(raw, 180);
    assert.equal(res.id, 'ippure');
    assert.equal(res.status, 'ok');
    assert.equal(res.riskScore, 12);
    assert.equal(res.score, 88);
    assert.equal(res.details.isResidential, true);
    assert.equal(res.details.isNative, true);
    assert.match(res.summaryZh, /住宅IP/);
    assert.match(res.summaryZh, /原生IP/);
});

test('parseScamalyticsHtml extracts fraud score, risk and server/proxy flags', () => {
    const html = `
      <div class="score">Fraud Score: 82</div>
      <pre>
        "ip":"198.51.100.7",
        "score":"82",
        "risk":"very high",
        "is_blacklisted_external": true,
      </pre>
      <table>
        <tr><th>Anonymizing VPN</th><td><div class="risk yes">Yes</div></td></tr>
        <tr><th>Tor Exit Node</th><td><div class="risk no">No</div></td></tr>
        <tr><th>Server</th><td><div class="risk yes">Yes</div></td></tr>
        <tr><th>Public Proxy</th><td><div class="risk yes">Yes</div></td></tr>
        <tr><th>Web Proxy</th><td><div class="risk no">No</div></td></tr>
        <tr><th>Search Engine Robot</th><td><div class="risk no">No</div></td></tr>
      </table>
    `;
    const res = parseScamalyticsHtml(html, '198.51.100.7', 310);
    assert.equal(res.status, 'ok');
    assert.equal(res.riskScore, 82);
    assert.equal(res.score, 18);
    assert.equal(res.details.isBlacklistedExternal, true);
    assert.equal(res.details.flags.vpn, true);
    assert.equal(res.details.flags.publicProxy, true);
    assert.equal(res.details.flags.tor, false);
});

test('decodeSpamhausRecords distinguishes SBL/XBL hits from residential PBL-only ranges', () => {
    const clean = decodeSpamhausRecords([], '203.0.113.10', 40);
    assert.equal(clean.status, 'ok');
    assert.equal(clean.score, 100);
    assert.equal(clean.details.listed, false);

    const pblOnly = decodeSpamhausRecords(['127.0.0.10'], '203.0.113.11', 42);
    assert.equal(pblOnly.status, 'ok');
    assert.equal(pblOnly.score, 100);
    assert.equal(pblOnly.details.listed, false);
    assert.equal(pblOnly.details.pblOnly, true);

    const listed = decodeSpamhausRecords(['127.0.0.2', '127.0.0.4'], '198.51.100.9', 55);
    assert.equal(listed.status, 'ok');
    assert.equal(listed.score, 0);
    assert.equal(listed.details.listed, true);
    assert.deepEqual(listed.details.hits, ['SBL', 'XBL']);

    const restricted = decodeSpamhausRecords(['127.255.255.254'], '198.51.100.9', 50);
    assert.equal(restricted.status, 'error');
    assert.equal(restricted.score, null);
});

test('parsePing0Geo, parsePing0DetailHtml, parseCloudflareTrace and challenge detection', () => {
    const geo = parsePing0Geo('203.0.113.8\n日本 东京\nAS4713\nNTT Communications\n');
    assert.equal(geo.ip, '203.0.113.8');
    assert.equal(geo.asn, 'AS4713');

    const detail = parsePing0DetailHtml('<div>原生 IP</div><div>家庭宽带</div><div>风控值：18%</div>');
    assert.equal(detail.parsed, true);
    assert.equal(detail.riskPercent, 18);
    assert.equal(detail.ipType, 'residential');
    assert.equal(detail.isNative, true);

    // Real Ping0 DOM with explanatory title="..." tooltips mentioning IDC/Broadcast must NOT pollute real badges
    const realPing0Dom = `
      <a title='"IDC机房IP" 特指机房专用的IP，除此外均标记为 "家庭宽带IP"'>faq</a>
      <span class="label green">家庭宽带 IP</span>
      <div class="riskbar">
        <div class="riskitem riskcurrent" style="background:green" title="0-15 极度纯净"><span class="value">8%</span><span class="lab"> 极度纯净</span></div>
      </div>
      <a title="跨国IDC即为广播 IP">faq</a>
      <span class="label orange">原生 IP</span>
      <a href="https://ping0.cc/as/AS2497">AS2497</a>
    `;
    const realParsed = parsePing0DetailHtml(realPing0Dom);
    assert.equal(realParsed.parsed, true);
    assert.equal(realParsed.riskPercent, 8);
    assert.equal(realParsed.riskLabel, '极度纯净');
    assert.equal(realParsed.ipType, 'residential');
    assert.equal(realParsed.isNative, true);
    assert.equal(realParsed.asn, 'AS2497');

    assert.equal(isChallengeHtml('<div class="cf-turnstile"></div>', 200), true);
    assert.equal(isChallengeHtml('<html><title>Just a moment...</title></html>', 403), true);

    const trace = parseCloudflareTrace('fl=23f\nh=ip.skk.moe\nip=203.0.113.8\ncolo=NRT\nloc=JP\nwarp=off\n');
    assert.equal(trace.ip, '203.0.113.8');
    assert.equal(trace.colo, 'NRT');
});

test('checkIpReputation aggregates all 6 sources into adopt vs reject recommendations', async () => {
    clearIpReputationCache();
    const cleanFetch = async (url) => {
        if (url.includes('my.ippure.com')) {
            return {
                ok: true, status: 200, headers: '', ms: 90,
                body: JSON.stringify({
                    ip: '203.0.113.88', asn: 4713, asOrganization: 'NTT Home',
                    countryCode: 'JP', city: 'Tokyo', timezone: 'Asia/Tokyo',
                    fraudScore: 8, isResidential: true, isBroadcast: false
                })
            };
        }
        if (url.includes('ping0.cc/geo')) {
            return { ok: true, status: 200, headers: '', ms: 70, body: '203.0.113.88\n日本 东京\nAS4713\nNTT\n' };
        }
        if (url.includes('ping0.cc/ip/')) {
            return { ok: true, status: 200, headers: '', ms: 80, body: '<div class="cf-turnstile"></div>' };
        }
        if (url.includes('scamalytics.com/ip/')) {
            return {
                ok: true, status: 200, headers: '', ms: 120,
                body: '<pre>"ip":"203.0.113.88","score":"5","risk":"low","is_blacklisted_external":false</pre>'
            };
        }
        if (url.includes('whoer.net/resolve')) {
            return { ok: true, status: 200, headers: '', ms: 110, body: '203.0.113.88' };
        }
        if (url.includes('ip.skk.moe/cdn-cgi/trace')) {
            return { ok: true, status: 200, headers: '', ms: 60, body: 'ip=203.0.113.88\ncolo=NRT\nloc=JP\nwarp=off\n' };
        }
        if (url.includes('google.com/generate_204')) {
            return { ok: true, status: 204, headers: '', ms: 95, body: '' };
        }
        if (url.includes('api-ipv4.ip.sb')) {
            return { ok: true, status: 200, headers: '', ms: 85, body: '203.0.113.88\n' };
        }
        return { ok: false, status: 404, headers: '', ms: 10, body: '', error: 'not mocked' };
    };

    const cleanReport = await checkIpReputation({
        ip: '203.0.113.88',
        proxy: { kind: 'socks5', host: '198.51.100.1', port: 1080 },
        exitTimezone: 'Asia/Tokyo',
        expectedTimezone: 'Asia/Tokyo',
        dohEnabled: true,
        force: true,
        fetchFn: cleanFetch,
        resolve4Fn: async () => ['127.0.0.10']
    });
    assert.equal(cleanReport.recommendation, 'adopt');
    assert.ok(cleanReport.overallScore >= 85);
    assert.ok(cleanReport.shortReasonZh && cleanReport.shortReasonZh.length > 0);
    assert.equal(cleanReport.sourcesAvailable, 6);
    assert.equal(cleanReport.providers.ping0.status, 'partial');
    assert.equal(cleanReport.providers.spamhaus.details.pblOnly, true);

    // Datacenter IP with otherwise clean scores must never show "100 + 谨慎使用" contradiction
    const dcReport = evaluateIpAdoption({
        ip: '133.169.2.154',
        providers: {
            scamalytics: { id: 'scamalytics', name: 'Scamalytics', url: 'https://scamalytics.com/ip/133.169.2.154', status: 'ok', score: 100, riskScore: 0, summaryZh: '欺诈分 0/100 · 机房服务器', summaryEn: 'Fraud 0', ms: 100, details: { isBlacklistedExternal: false, flags: { server: true } } },
            spamhaus: { id: 'spamhaus', name: 'Spamhaus', url: 'https://check.spamhaus.org/', status: 'ok', score: 100, riskScore: 0, summaryZh: '干净', summaryEn: 'Clean', ms: 40, details: { listed: false } },
            whoer: { id: 'whoer', name: 'Whoer', url: 'https://whoer.net/', status: 'partial', score: 100, riskScore: 0, summaryZh: '基线 100%', summaryEn: 'Baseline', ms: 50, details: { tzMismatch: false } },
            skk: { id: 'skk', name: 'ip.skk.moe', url: 'https://ip.skk.moe/', status: 'ok', score: 100, riskScore: 0, summaryZh: 'Google 连通', summaryEn: 'OK', ms: 80, details: { googleReachable: true, splitRoutingMismatch: false } }
        }
    });
    assert.equal(dcReport.recommendation, 'caution');
    assert.ok(dcReport.overallScore <= 85, `datacenter IP must not display 100, got ${dcReport.overallScore}`);
    assert.match(dcReport.shortReasonZh, /机房IP/);

    // Confirmed native residential (IPPure 99 + Ping0 8% residential) must NOT be falsely downgraded by Scamalytics Server=Yes when fraudScore=0
    const jpResiReport = evaluateIpAdoption({
        ip: '133.169.2.154',
        providers: {
            ippure: { id: 'ippure', name: 'IPPure', url: 'https://ippure.com/', status: 'ok', score: 99, riskScore: 1, summaryZh: '风险 1/100 · 住宅IP · 原生IP', summaryEn: 'Risk 1', ms: 100, details: { isResidential: true, isNative: true } },
            ping0: { id: 'ping0', name: 'Ping0', url: 'https://ping0.cc/ip/133.169.2.154', status: 'ok', score: 92, riskScore: 8, summaryZh: '风控值 8% (极度纯净) · 家庭宽带/住宅 · 原生', summaryEn: 'Risk 8%', ms: 200, details: { ipType: 'residential', isNative: true, riskPercent: 8 } },
            scamalytics: { id: 'scamalytics', name: 'Scamalytics', url: 'https://scamalytics.com/ip/133.169.2.154', status: 'ok', score: 100, riskScore: 0, summaryZh: '欺诈分 0/100 · 机房服务器', summaryEn: 'Fraud 0', ms: 150, details: { isBlacklistedExternal: false, flags: { server: true } } },
            spamhaus: { id: 'spamhaus', name: 'Spamhaus', url: 'https://check.spamhaus.org/', status: 'ok', score: 100, riskScore: 0, summaryZh: '干净', summaryEn: 'Clean', ms: 40, details: { listed: false } },
            whoer: { id: 'whoer', name: 'Whoer', url: 'https://whoer.net/', status: 'partial', score: 100, riskScore: 0, summaryZh: '基线 100%', summaryEn: 'Baseline', ms: 50, details: { tzMismatch: false } },
            skk: { id: 'skk', name: 'ip.skk.moe', url: 'https://ip.skk.moe/', status: 'ok', score: 95, riskScore: 5, summaryZh: 'Google 连通', summaryEn: 'OK', ms: 80, details: { googleReachable: true, splitRoutingMismatch: false } }
        }
    });
    assert.equal(jpResiReport.recommendation, 'adopt');
    assert.equal(jpResiReport.flags.isDatacenter, false);
    assert.equal(jpResiReport.schemaVersion, 2);
    assert.match(jpResiReport.shortReasonZh, /原生住宅/);

    const riskyReport = await checkIpReputation({
        ip: '198.51.100.66',
        proxy: { kind: 'socks5', host: '198.51.100.2', port: 1080 },
        force: true,
        fetchFn: async (url) => {
            if (url.includes('my.ippure.com')) {
                return {
                    ok: true, status: 200, headers: '', ms: 90,
                    body: JSON.stringify({ ip: '198.51.100.66', fraudScore: 88, isResidential: false, isBroadcast: true })
                };
            }
            if (url.includes('scamalytics.com/ip/')) {
                return {
                    ok: true, status: 200, headers: '', ms: 100,
                    body: '<pre>"ip":"198.51.100.66","score":"91","risk":"very high","is_blacklisted_external":true</pre>'
                };
            }
            if (url.includes('google.com/generate_204')) {
                return { ok: false, status: 0, headers: '', ms: 5000, body: '', error: 'timeout' };
            }
            return { ok: false, status: 403, headers: 'cf-mitigated: challenge', ms: 50, body: '<title>Just a moment...</title>' };
        },
        resolve4Fn: async () => ['127.0.0.2', '127.0.0.4']
    });
    assert.equal(riskyReport.recommendation, 'reject');
    assert.ok(riskyReport.overallScore <= 20);
    assert.match(riskyReport.verdictReasonZh, /Spamhaus/);
    assert.match(riskyReport.verdictReasonZh, /Google/);
});

test('diagnoseProxyTarget persists reputation and writeProfileStartPage renders 6-source card', async () => {
    const state = H.loadState();
    const proxy = {
        id: 'px-rep-1',
        name: 'Tokyo Resi',
        kind: 'socks5',
        host: '198.51.100.30',
        port: 1080,
        username: 'u',
        password: 'p',
        last_ip: null,
        last_country: null,
        last_timezone: null,
        last_reputation: null
    };
    state.proxies.push(proxy);

    const fakeRep = evaluateIpAdoption({
        ip: '203.0.113.77',
        providers: {
            ippure: { id: 'ippure', name: 'IPPure', url: 'https://ippure.com/', status: 'ok', score: 92, riskScore: 8, summaryZh: '风险 8/100 · 住宅IP · 原生IP', summaryEn: 'Risk 8', ms: 110, details: { isResidential: true, isNative: true } },
            ping0: { id: 'ping0', name: 'Ping0', url: 'https://ping0.cc/ip/203.0.113.77', status: 'partial', score: null, riskScore: null, summaryZh: '日本 东京 · AS4713', summaryEn: 'JP Tokyo', ms: 90, details: {} },
            scamalytics: { id: 'scamalytics', name: 'Scamalytics', url: 'https://scamalytics.com/ip/203.0.113.77', status: 'ok', score: 96, riskScore: 4, summaryZh: '欺诈分 4/100 (低风险)', summaryEn: 'Fraud 4', ms: 150, details: { isBlacklistedExternal: false, flags: {} } },
            spamhaus: { id: 'spamhaus', name: 'Spamhaus', url: 'https://check.spamhaus.org/', status: 'ok', score: 100, riskScore: 0, summaryZh: '干净', summaryEn: 'Clean', ms: 35, details: { listed: false } },
            whoer: { id: 'whoer', name: 'Whoer', url: 'https://whoer.net/', status: 'partial', score: 100, riskScore: 0, summaryZh: '伪装基线 100%', summaryEn: 'Baseline 100%', ms: 80, details: { tzMismatch: false } },
            skk: { id: 'skk', name: 'ip.skk.moe', url: 'https://ip.skk.moe/', status: 'ok', score: 100, riskScore: 0, summaryZh: 'CF节点 NRT(JP) · Google 连通 88ms · 分流出口一致', summaryEn: 'OK', ms: 100, details: { googleReachable: true, splitRoutingMismatch: false } }
        }
    });

    const diag = await H.diagnoseProxyTarget(
        state,
        { url: '', proxyId: 'px-rep-1' },
        {
            tcpProbeFn: async () => ({ ok: true, ms: 10 }),
            probeFn: async () => ({ kind: 'socks5', ip: '203.0.113.77', country: 'JP', timezone: 'Asia/Tokyo' }),
            mmdbFn: async () => null,
            reputationFn: async () => fakeRep
        }
    );
    assert.equal(diag.ok, true);
    assert.equal(diag.reputation.recommendation, 'adopt');
    assert.equal(proxy.last_reputation.overallScore, diag.reputation.overallScore);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-iprep-'));
    try {
        const startPath = writeProfileStartPage(tmpDir, {
            profile: { id: 'prof-1', name: 'JP #1', serial_number: 1 },
            proxy,
            ipReputation: fakeRep
        });
        const html = fs.readFileSync(startPath, 'utf8');
        assert.match(html, /建议采用此 IP/);
        assert.match(html, /id="ip-provider-ippure"/);
        assert.match(html, /id="ip-provider-ping0"/);
        assert.match(html, /id="ip-provider-scamalytics"/);
        assert.match(html, /id="ip-provider-ipqs"/);
        assert.match(html, /id="ip-provider-trustip"/);
        assert.match(html, /id="ip-provider-browserleaks"/);
        assert.match(html, /id="ip-provider-spamhaus"/);
        assert.match(html, /id="ip-provider-whoer"/);
        assert.match(html, /id="ip-provider-skk"/);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('parseIpqsResponse, parseTrustIpResponse and parseBrowserLeaksHtml parse clean and risky signals accurately', () => {
    const ipqs = parseIpqsResponse(JSON.stringify({
        success: true,
        fraud_score: 15,
        vpn: false,
        proxy: false,
        tor: false,
        recent_abuse: false,
        ISP: 'PLDT',
        ASN: 9299
    }), '103.100.109.243', 120);
    assert.equal(ipqs.id, 'ipqs');
    assert.equal(ipqs.status, 'ok');
    assert.equal(ipqs.score, 85);
    assert.equal(ipqs.riskScore, 15);

    const trustip = parseTrustIpResponse(JSON.stringify({
        success: true,
        data: {
            ip: '103.100.109.243',
            evidence: {
                network: { status: 'checked', proxy: false, hosting: false, mobile: false },
                reputation: { tor: { listed: false } }
            },
            basicInfo: { asn: 'AS32043 NeoFiber', organization: 'BIG BEAR', timezone: 'Asia/Manila' },
            mailServices: { blacklistCount: { blacklisted: 0 } }
        }
    }), '103.100.109.243', 140);
    assert.equal(trustip.id, 'trustip');
    assert.equal(trustip.status, 'ok');
    assert.equal(trustip.score, 100);
    assert.equal(trustip.details.blacklistedCount, 0);

    const bl = parseBrowserLeaksHtml(`
      <table>
        <tr><td>IP Address</td><td><span id="client-ipv4" data-ip="103.100.109.243">103.100.109.243</span></td></tr>
        <tr><td>ISP</td><td>PLDT Home Fiber</td></tr>
        <tr><td>Network</td><td><a href="https://bgp.tools/as/9299">AS9299</a> PLDT <span class="row-tag">(<span title="Eyeball">EYEBALL</span>)</span></td></tr>
        <tr><td>Usage Type</td><td>Fixed Line ISP</td></tr>
        <tr><td>Timezone</td><td>Asia/Manila</td></tr>
      </table>
    `, '103.100.109.243', 95);
    assert.equal(bl.id, 'browserleaks');
    assert.equal(bl.status, 'ok');
    assert.equal(bl.score, 100);
    assert.equal(bl.details.isResidential, true);

    // Regression: national/carrier ISP ASNs (e.g. VNPT AS135905 with BGP.Tools row-tags VPSH, TOR, BIZNET, EYEBALL)
    // must NOT false-positive as an IP-level Tor exit node when Usage Type is Corporate / Business.
    const vnptBl = parseBrowserLeaksHtml(`
      <table>
        <tr><td>ISP</td><td>VIETSERVER</td></tr>
        <tr><td>Network</td><td><a href="https://bgp.tools/as/135905">AS135905</a> VIETNAM POSTS AND TELECOMMUNICATIONS GROUP <span class="row-tag">(<span title="Server Hosting">VPSH</span>, <span title="Tor services">TOR</span>, <span title="Business Broadband">BIZNET</span>, <span title="Eyeball">EYEBALL</span>)</span></td></tr>
        <tr><td>Usage Type</td><td>Corporate / Business</td></tr>
        <tr><td>Timezone</td><td>Asia/Bangkok <span class="row-tag">(<span title="ICT">ICT</span>)</span></td></tr>
      </table>
    `, '103.207.39.239', 80);
    assert.equal(vnptBl.details.isTor, false);
    assert.equal(vnptBl.details.isProxy, false);
    assert.equal(vnptBl.score, 100);

    // Regression: IPQS HTML fallback must not match Yes/Detected across adjacent No cells
    const ipqsCleanHtml = parseIpqsResponse(`
      <div>Fraud Score: <span>3</span></div>
      <table>
        <tr><td>VPN</td><td>No</td></tr>
        <tr><td>Proxy Status</td><td>No</td></tr>
        <tr><td>Active Tor</td><td>No</td></tr>
        <tr><td>Recent Abuse</td><td>False</td></tr>
        <tr><td>Bot Status</td><td>No</td></tr>
        <tr><td>Connection</td><td>Clean / Residential Detected</td></tr>
      </table>
    `, '128.241.28.197', 110);
    assert.equal(ipqsCleanHtml.riskScore, 3);
    assert.equal(ipqsCleanHtml.details.vpn, false);
    assert.equal(ipqsCleanHtml.details.proxy, false);
    assert.equal(ipqsCleanHtml.details.tor, false);
    assert.equal(ipqsCleanHtml.details.bot, false);
});


test('buildCurlConfigLines assembles visitor cookie and extra headers into the stdin config', () => {
    const lines = buildCurlConfigLines('https://ping0.cc/ip/203.0.113.9', {
        cookie: { token: 'abc', tokentype: 'cf' },
        extraHeaders: { 'Accept-Language': 'zh-CN' },
        userAgent: 'UA-TEST',
        timeoutSec: 6
    });
    assert.ok(lines.includes('header = "Cookie: token=abc; tokentype=cf"'), lines.join('\n'));
    assert.ok(lines.includes('header = "Accept-Language: zh-CN"'), lines.join('\n'));
    assert.ok(lines.includes('user-agent = "UA-TEST"'));
    assert.ok(lines.includes('max-time = "6"'));
    assert.ok(lines.includes('dump-header = "-"'));

    const plain = buildCurlConfigLines('https://ping0.cc/geo', { includeStatus: false });
    assert.ok(!plain.some((line) => line.startsWith('header = ')));
    assert.ok(!plain.includes('dump-header = "-"'));
});

test('probePing0 retries with the browser-issued visitor session and returns full Ping0 metrics', async () => {
    clearIpReputationCache();
    const gatedHtml = '<html><head><title>Just a moment...</title></head><body><div class="cf-turnstile"></div></body></html>';
    const detailHtml = `
      <span class="label green">家庭宽带 IP</span>
      <div class="riskbar">
        <div class="riskitem riskcurrent" title="0-15 极度纯净"><span class="value">6%</span><span class="lab"> 极度纯净</span></div>
      </div>
      <span class="label orange">原生 IP</span>
      <a href="https://ping0.cc/as/AS4713">AS4713</a>`;
    const calls = [];
    const fetchFn = async (url, opts = {}) => {
        calls.push({ url, opts });
        if (url.includes('/ip/')) {
            if (opts.cookie && opts.cookie.includes('token=good-token')) {
                return { ok: true, status: 200, headers: '', body: detailHtml, ms: 90 };
            }
            return { ok: true, status: 200, headers: '', body: gatedHtml, ms: 70 };
        }
        return { ok: true, status: 200, headers: '', body: '203.0.113.9\n日本 东京\nAS4713\nNTT Communications\n', ms: 60 };
    };
    const rep = await probePing0({
        ip: '203.0.113.9',
        proxy: { kind: 'socks5', host: '198.51.100.9', port: 1080 },
        fetchFn,
        sessionFn: async () => ({ ok: true, token: 'good-token', tokentype: 'cf', ua: 'UA-BROWSER', ms: 4200 })
    });
    assert.equal(rep.status, 'ok');
    assert.equal(rep.riskScore, 6);
    assert.equal(rep.details.ipType, 'residential');
    assert.equal(rep.details.isNative, true);
    assert.equal(rep.details.gate, 'none');
    const retry = calls.find((c) => c.opts && c.opts.cookie);
    assert.ok(retry, 'expected a retry carrying the visitor session cookie');
    assert.equal(retry.opts.cookie, 'token=good-token; tokentype=cf');
    assert.equal(retry.opts.userAgent, 'UA-BROWSER');
});

test('probePing0 degrades to /geo and records the gate reason when no visitor session is available', async () => {
    const fetchFn = async (url) => {
        if (url.includes('/ip/')) {
            return { ok: true, status: 200, headers: '', body: '<div class="cf-turnstile"></div>', ms: 70 };
        }
        return { ok: true, status: 200, headers: '', body: '203.0.113.10\n日本 东京\nAS4713\nNTT Communications\n', ms: 55 };
    };
    const rep = await probePing0({
        ip: '203.0.113.10',
        proxy: { kind: 'socks5', host: '198.51.100.10', port: 1080 },
        fetchFn,
        sessionFn: async () => ({ ok: false, reason: 'timeout', ms: 25000 })
    });
    assert.equal(rep.status, 'partial');
    assert.equal(rep.details.gate, 'timeout');
    assert.equal(rep.riskScore, null);
    assert.match(rep.summaryZh, /已降级 \/geo/);
    assert.equal(rep.summaryEn.includes('degraded to /geo'), true);
});

test('acquirePing0Session short-circuits on PING0_GATE=off and never throws on browser failures', async () => {
    const previous = process.env.PING0_GATE;
    process.env.PING0_GATE = 'off';
    const disabled = await acquirePing0Session({ ip: '1.1.1.1' });
    assert.equal(disabled.ok, false);
    assert.equal(disabled.reason, 'disabled');

    process.env.PING0_GATE = 'on';
    const failed = await acquirePing0Session({
        ip: '1.1.1.1',
        sessionFn: async () => { throw new Error('launch boom'); }
    });
    assert.equal(failed.ok, false);
    assert.equal(failed.reason, 'launch_failed');
    assert.match(failed.error, /launch boom/);

    process.env.PING0_GATE = previous === undefined ? '' : previous;
});
