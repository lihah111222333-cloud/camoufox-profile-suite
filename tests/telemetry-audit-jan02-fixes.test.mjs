// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression & Live Integration Suite for 2027-01-02 Telemetry Fingerprint Audit Fixes:
//   1. P1 Web-origin CanvasRandomization probe bypass caused by `browser.startup.homepage` + `curStartTabUrl !== startPageUrl`
//   2. P1 macOS AVFoundation cold-boot `navigator.mediaDevices.enumerateDevices()` timeout headroom (3500ms -> 6000ms)
//   3. P2 IPv4-only AAAA NODATA synthesis in encrypted DNS stub + IPv6 SOCKS5 REP=0x08 fast-fail in proxy-relay + telemetry classification

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import vm from 'node:vm';
import { pathToFileURL } from 'node:url';

const tmpStateDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-jan02-fixes-')));
const isolatedStateDir = path.join(tmpStateDir, 'state');
const isolatedStorageDir = path.join(tmpStateDir, 'storage');
const isolatedProfilesDir = path.join(tmpStateDir, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.CAMOUFOX_DISABLE_TELEMETRY = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const { applyDeterministicCanvasNoisePrefs } = await import('../fingerprint/src/camoufox/launch-profile-builder.js');
const { writeProfileStartPage } = await import('../fingerprint/desktop/browser-branding.mjs');
const { classifyNetAnomaly } = await import('../fingerprint/desktop/browser-telemetry.mjs');
const {
    parseDnsQuestionKey,
    buildSyntheticLocalhostDnsReply,
    buildSyntheticIpv4OnlyAaaaNoDataReply,
    ensurePrivateDnsIdentity,
    startPersistentProxyEncryptedDnsStack
} = await import('../fingerprint/desktop/netd-bridge.mjs');
const { startLocalProxyRelay } = await import('../fingerprint/src/transport/proxy-relay.mjs');
const serverMod = await import('../fingerprint/desktop/server.mjs');
const { __serverTestHooks: hooks } = serverMod;

test.after(() => {
    try { hooks.flushPendingStateSync(); } catch {}
    try { fs.rmSync(tmpStateDir, { recursive: true, force: true }); } catch {}
});

function buildDnsQueryPacket(hostname, qtype = 28, txid = 0x1234) {
    const labels = String(hostname).replace(/\.+$/, '').split('.');
    const qParts = [];
    for (const label of labels) {
        const buf = Buffer.from(label, 'ascii');
        qParts.push(Buffer.from([buf.length]), buf);
    }
    qParts.push(Buffer.from([0x00]));
    const qname = Buffer.concat(qParts);
    const hdr = Buffer.alloc(12);
    hdr.writeUInt16BE(txid, 0);
    hdr.writeUInt16BE(0x0100, 2); // RD=1
    hdr.writeUInt16BE(1, 4); // QDCOUNT=1
    const tail = Buffer.alloc(4);
    tail.writeUInt16BE(qtype, 0);
    tail.writeUInt16BE(1, 2); // IN
    return Buffer.concat([hdr, qname, tail]);
}

function makeStartPageHtml(expectedOverrides = {}) {
    const outDir = fs.mkdtempSync(path.join(tmpStateDir, 'start-page-'));
    const filePath = writeProfileStartPage(outDir, {
        profile: { id: 'jan02-test', name: 'Jan02 Audit' },
        preset: {
            presetId: 'mac-mini-m4-10c-16g',
            os: 'macos',
            deviceModel: 'Mac mini (M4, 2024)',
            cpuModel: 'Apple M4',
            hardwareConcurrency: 10,
            ramGb: 16,
            storageGb: 512,
            screen: { width: 2560, height: 1440, availWidth: 2560, availHeight: 1364, colorDepth: 30, devicePixelRatio: 2 },
            webgl: { unmaskedVendor: 'Apple', unmaskedRenderer: 'Apple M4' }
        },
        geoLocale: {
            country: 'ID',
            primaryLang: 'id-ID',
            languages: ['id-ID', 'id', 'en-US', 'en'],
            timezone: 'Asia/Jakarta'
        },
        expectedAudit: {
            browserKind: 'camoufox',
            os: 'macos',
            deviceModel: 'Mac mini (M4, 2024)',
            uaMajor: '159',
            cores: 10,
            gpuVendor: 'Apple',
            gpuRenderer: 'Apple M1, or similar',
            screenW: 2560,
            screenH: 1440,
            dpr: 2,
            timezone: 'Asia/Jakarta',
            primaryLang: 'id-ID',
            audioSampleRate: 48000,
            audioOutputLatency: 0,
            expectWebcam: false,
            expectMic: false,
            canvasNoiseActive: true,
            ...expectedOverrides
        }
    });
    return { filePath, html: fs.readFileSync(filePath, 'utf8') };
}

test('Fix 1a: buildCamoufoxLaunchBundle honors startupPage=0 without dropping homepageUrl', async () => {
    const preset = hooks.findPreset('mac-mba13-m1-8c-16g');
    const geoLocale = {
        country: 'PH',
        primaryLang: 'en-PH',
        languages: ['en-PH', 'en-US', 'en'],
        acceptLanguages: 'en-PH, en-US, en',
        timezone: 'Asia/Manila',
        geolocation: { latitude: 14.5995, longitude: 120.9842, accuracy: 25 },
        effectiveScreenW: 1440,
        effectiveScreenH: 900,
        effectiveDpr: 2
    };
    const candidates = hooks.discoverInstalledCamoufoxCandidates();
    const camoufoxBin = candidates.map((c) => (typeof c === 'string' ? c : c?.executable)).find((p) => typeof p === 'string' && fs.existsSync(p))
        || [
            '/root/.cache/camoufox/camoufox-bin',
            '/opt/camoufox-cloud/browser-home/.cache/camoufox/camoufox-bin'
        ].find((p) => fs.existsSync(p))
        || null;
    const common = {
        profile: { id: 'jan02-startup-pref', name: 'startup-pref', os: 'macos' },
        preset,
        proxy: null,
        relay: null,
        executablePath: camoufoxBin || '/nonexistent/firefox',
        browserMajor: '159',
        browserKind: camoufoxBin ? 'camoufox' : 'firefox',
        geoLocale,
        headless: false,
        homepageUrl: 'file:///tmp/start.html'
    };
    const blankBundle = await hooks.buildCamoufoxLaunchBundle({ ...common, startupPage: 0 });
    assert.equal(blankBundle.firefoxUserPrefs['browser.startup.page'], 0);
    assert.equal(blankBundle.firefoxUserPrefs['browser.startup.homepage'], 'file:///tmp/start.html');

    const defaultBundle = await hooks.buildCamoufoxLaunchBundle(common);
    assert.equal(defaultBundle.firefoxUserPrefs['browser.startup.page'], 1);
    assert.equal(defaultBundle.firefoxUserPrefs['browser.startup.homepage'], 'file:///tmp/start.html');
});

test('Fix 1b: navigateStartTabWithWebCanvasProbe ALWAYS runs web canvas probe even when startTab is already at startPageUrl', async () => {
    const startPageUrl = 'file:///tmp/profile-1/start.html';

    // Reproduce exact production bug: browser.startup.homepage already loaded startPageUrl on Tab 1
    let currentUrl = startPageUrl;
    const gotos = [];
    let probeRuns = 0;
    const mockTabAlreadyAtStart = {
        url() { return currentUrl; },
        async goto(u) {
            gotos.push(u);
            currentUrl = u;
        }
    };
    const res1 = await hooks.navigateStartTabWithWebCanvasProbe(mockTabAlreadyAtStart, {
        startPageUrl,
        browserKind: 'camoufox',
        runProbe: async () => {
            probeRuns += 1;
            currentUrl = hooks.SELF_AUDIT_WEB_CANVAS_PROBE_URL;
            return { hash: 'a1b2c3d4e5f60718', sameTwoReads: true, bgNonZero: 0, pxSum: 42000 };
        }
    });
    assert.equal(probeRuns, 1, 'Must run web canvas probe even when Tab 1 already opened startPageUrl');
    assert.equal(res1.webCanvasProbe?.hash, 'a1b2c3d4e5f60718');
    assert.equal(gotos.length, 1, 'Must perform a fresh cross-origin navigation back to startPageUrl#webCanvas=...');
    assert.ok(gotos[0].startsWith(`${startPageUrl}#webCanvas=`));
    assert.ok(decodeURIComponent(gotos[0]).includes('a1b2c3d4e5f60718'));

    // Already navigated with #webCanvas= -> idempotent no-op
    let probeRuns2 = 0;
    const gotos2 = [];
    const mockTabDone = {
        url() { return `${startPageUrl}#webCanvas=%7B%22hash%22%3A%22a1b2c3d4e5f60718%22%7D`; },
        async goto(u) { gotos2.push(u); }
    };
    await hooks.navigateStartTabWithWebCanvasProbe(mockTabDone, {
        startPageUrl,
        browserKind: 'camoufox',
        runProbe: async () => { probeRuns2 += 1; return null; }
    });
    assert.equal(probeRuns2, 0);
    assert.equal(gotos2.length, 0);

    // Transient navigation interruption in runTopLevelWebCanvasProbeOnTab retries once and still unroutes strictly once
    let gotoAttempts = 0;
    let routeCalls = 0;
    let unrouteCalls = 0;
    const flakyPage = {
        async route(_url, handler) { routeCalls += 1; this._h = handler; },
        async goto() {
            gotoAttempts += 1;
            if (gotoAttempts === 1) throw new Error('page.goto: Navigation interrupted by another one (NS_BINDING_ABORTED)');
            await this._h({ fulfill: async () => {} });
        },
        async evaluate() {
            return JSON.stringify({ hash: '0123456789abcdef', sameTwoReads: true, bgNonZero: 0, pxSum: 9999 });
        },
        async unroute() { unrouteCalls += 1; }
    };
    const retryProbe = await hooks.runTopLevelWebCanvasProbeOnTab(flakyPage, { timeoutMs: 2000, maxAttempts: 2 });
    assert.equal(gotoAttempts, 2);
    assert.equal(routeCalls, 1);
    assert.equal(unrouteCalls, 1);
    assert.equal(retryProbe?.hash, '0123456789abcdef');
});

test('Fix 1c Live Integration: real headless Camoufox 159 end-to-end start.html self-audit sets canvasWebVerified=true & canvasWebRandomized=true', async (t) => {
    if (process.platform !== 'linux') {
        t.skip('Live headless Camoufox integration runs on tp5 Linux host');
        return;
    }
    const candidates = hooks.discoverInstalledCamoufoxCandidates();
    const camoufoxBin = candidates.map((c) => (typeof c === 'string' ? c : c?.executable)).find((p) => typeof p === 'string' && fs.existsSync(p))
        || [
            '/root/.cache/camoufox/camoufox-bin',
            '/opt/camoufox-cloud/browser-home/.cache/camoufox/camoufox-bin'
        ].find((p) => fs.existsSync(p))
        || null;
    if (!camoufoxBin) {
        t.skip('No Camoufox binary discovered on remote host');
        return;
    }

    const { firefox } = await import('playwright-core');
    const userDataDir = fs.mkdtempSync(path.join(tmpStateDir, 'live-e2e-start-'));
    const { filePath } = makeStartPageHtml({
        os: 'linux',
        deviceModel: 'Linux Desktop',
        expectWebcam: false,
        expectMic: false,
        canvasNoiseActive: true
    });
    const startPageUrl = pathToFileURL(filePath).href;

    // Even if startup.homepage points to startPageUrl, startup.page=0 avoids race and
    // navigateStartTabWithWebCanvasProbe MUST produce canvasWebVerified=true & canvasWebRandomized=true!
    const prefs = applyDeterministicCanvasNoisePrefs({
        'browser.startup.page': 0,
        'browser.startup.homepage': startPageUrl,
        'network.proxy.type': 1,
        'network.proxy.socks': '127.0.0.1',
        'network.proxy.socks_port': 1,
        'network.proxy.socks_version': 5,
        'network.proxy.socks_remote_dns': true,
        'network.proxy.no_proxies_on': '',
        'network.proxy.allow_hijacking_localhost': true,
        'network.proxy.failover_direct': false
    }, true);

    const ctx = await firefox.launchPersistentContext(userDataDir, {
        executablePath: camoufoxBin,
        headless: true,
        firefoxUserPrefs: prefs
    });
    try {
        const page = ctx.pages()[0] || await ctx.newPage();
        const navRes = await hooks.navigateStartTabWithWebCanvasProbe(page, {
            startPageUrl,
            browserKind: 'camoufox'
        });
        assert.ok(navRes.webCanvasProbe, 'Live Camoufox web canvas probe must succeed');
        assert.match(navRes.webCanvasProbe.hash, /^[0-9a-f]{16}$/);

        // Wait for start.html live self-audit to finish and inspect fpSummary
        await page.waitForFunction(() => {
            const g = document.getElementById('audit-checks-grid');
            return Boolean(g && g.dataset && g.dataset.auditDone === '1' && g.dataset.auditJson);
        }, { timeout: 10000 });
        const auditJson = JSON.parse(await page.evaluate(() => document.getElementById('audit-checks-grid').dataset.auditJson));
        assert.equal(auditJson.fpSummary.canvasWebVerified, true, 'Live start.html self-audit must verify web-origin CanvasRandomization');
        assert.equal(auditJson.fpSummary.canvasWebRandomized, true, 'Live start.html self-audit must confirm web-origin canvas hash differs from file://');
        assert.equal(auditJson.fpSummary.canvasHash, navRes.webCanvasProbe.hash, 'Reported canvasHash must be the randomized web-origin hash');
        const c10 = auditJson.checks.find((c) => c.name.startsWith('10.'));
        assert.equal(c10?.ok, true, `Check 10 must pass, got: ${c10?.detail}`);
    } finally {
        await ctx.close().catch(() => {});
    }
});

test('Fix 2: start.html default mediaProbeTimeoutMs is raised to 6000ms (with 100..10000 clamp)', () => {
    const { html } = makeStartPageHtml();
    assert.match(html, /clampBudgetMs\(__expected\.mediaProbeTimeoutMs,\s*6000,\s*100,\s*10000\)/);
});

test('Fix 3a: buildSyntheticIpv4OnlyAaaaNoDataReply synthesizes RFC 4074 NODATA only for non-localhost AAAA', () => {
    const aaaaProbe = buildDnsQueryPacket('brunhild.challenges.cloudflare.com', 28, 0x4321);
    const parsedAaaa = parseDnsQuestionKey(aaaaProbe);
    const reply = buildSyntheticIpv4OnlyAaaaNoDataReply(aaaaProbe, parsedAaaa);
    assert.ok(Buffer.isBuffer(reply), 'Non-localhost AAAA must receive synthetic NODATA');
    assert.equal(reply.readUInt16BE(0), 0x4321, 'TXID preserved');
    assert.equal(reply.readUInt16BE(2) & 0x800f, 0x8000, 'QR=1, RCODE=0 (NOERROR)');
    assert.equal(reply.readUInt16BE(4), 1, 'QDCOUNT=1');
    assert.equal(reply.readUInt16BE(6), 0, 'ANCOUNT=0 (NODATA)');

    // A query (qtype=1) must NOT be intercepted
    const aQuery = buildDnsQueryPacket('brunhild.challenges.cloudflare.com', 1, 0x1111);
    assert.equal(buildSyntheticIpv4OnlyAaaaNoDataReply(aQuery, parseDnsQuestionKey(aQuery)), null);

    // localhost AAAA must NOT be intercepted (handled by buildSyntheticLocalhostDnsReply -> ::1)
    const locAaaa = buildDnsQueryPacket('localhost', 28, 0x2222);
    const parsedLoc = parseDnsQuestionKey(locAaaa);
    assert.equal(buildSyntheticIpv4OnlyAaaaNoDataReply(locAaaa, parsedLoc), null);
    assert.ok(buildSyntheticLocalhostDnsReply(locAaaa, parsedLoc));
});

test('Fix 3b: startPersistentProxyEncryptedDnsStack(ipv4Only=true) answers AAAA NODATA locally without dialing upstream', async () => {
    const dnsDir = fs.mkdtempSync(path.join(tmpStateDir, 'dns-ipv4only-'));
    const { identityPath, caPath } = ensurePrivateDnsIdentity(dnsDir);
    let upstreamHitCount = 0;
    const dummyUpstream = net.createServer((sock) => {
        upstreamHitCount += 1;
        sock.destroy();
    });
    await new Promise((resolve) => dummyUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = dummyUpstream.address().port;

    const stack = await startPersistentProxyEncryptedDnsStack({
        identityPath,
        caPath,
        endpoints: [{ kind: 'dot', host: '1.1.1.1', port: 853, sni: 'cloudflare-dns.com' }],
        proxy: { kind: 'socks5', host: '127.0.0.1', port: upstreamPort },
        resolvedProxyHost: '127.0.0.1',
        ipv4Only: true,
        requireUpfrontProbe: false
    });
    try {
        // Wait briefly for any initial background warmup dial to settle, then verify AAAA query triggers 0 dials
        await new Promise((r) => setTimeout(r, 40));
        const hitsBeforeAaaa = upstreamHitCount;
        const caPem = fs.readFileSync(caPath, 'utf8');
        const q = buildDnsQueryPacket('brunhild.challenges.cloudflare.com', 28, 0x9988);
        const framed = Buffer.alloc(2 + q.length);
        framed.writeUInt16BE(q.length, 0);
        q.copy(framed, 2);

        const resp = await new Promise((resolve, reject) => {
            const s = tls.connect({ host: '127.0.0.1', port: stack.dotBridgePort, servername: 'localhost', ca: caPem }, () => {
                s.write(framed);
            });
            let rx = Buffer.alloc(0);
            s.on('data', (chunk) => {
                rx = Buffer.concat([rx, chunk]);
                if (rx.length >= 2) {
                    const need = rx.readUInt16BE(0);
                    if (rx.length >= 2 + need) {
                        s.end();
                        resolve(rx.subarray(2, 2 + need));
                    }
                }
            });
            s.on('error', reject);
        });
        assert.equal(resp.readUInt16BE(0), 0x9988);
        assert.equal(resp.readUInt16BE(2) & 0x800f, 0x8000, 'NOERROR');
        assert.equal(resp.readUInt16BE(6), 0, 'ANCOUNT=0');
        assert.equal(upstreamHitCount, hitsBeforeAaaa, 'IPv4-only AAAA query must never dial upstream proxy');
    } finally {
        stack.close();
        dummyUpstream.close();
    }
});

test('Fix 3c: startLocalProxyRelay(ipv4Only=true) rejects IPv6 CONNECT with REP=0x08 locally and classifies as expectedIpv6Probe noise', async () => {
    let upstreamConnectCount = 0;
    const dummyUpstream = net.createServer((sock) => {
        upstreamConnectCount += 1;
        // Minimal SOCKS5 greeting so pre-warmed handshake wouldn't error, but CONNECT should never arrive
        sock.once('data', () => {
            try { sock.write(Buffer.from([0x05, 0x00])); } catch {}
        });
    });
    await new Promise((resolve) => dummyUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = dummyUpstream.address().port;

    const anomalies = [];
    const relay = await startLocalProxyRelay(
        { kind: 'socks5', host: '127.0.0.1', port: upstreamPort },
        {
            ipv4Only: true,
            blockUdp: true,
            onAnomaly: (ev) => anomalies.push(ev)
        }
    );
    try {
        const replyBuf = await new Promise((resolve, reject) => {
            const client = net.createConnection({ host: relay.host, port: relay.port }, () => {
                client.write(Buffer.from([0x05, 0x01, 0x00]));
            });
            let stage = 0;
            let buf = Buffer.alloc(0);
            client.on('data', (chunk) => {
                buf = Buffer.concat([buf, chunk]);
                if (stage === 0 && buf.length >= 2) {
                    assert.deepEqual(buf.subarray(0, 2), Buffer.from([0x05, 0x00]));
                    buf = buf.subarray(2);
                    stage = 1;
                    // SOCKS5 CONNECT to 2606:4700:0:0:0:0:6812:1092:443 (ATYP=0x04)
                    const v6Bytes = Buffer.from([
                        0x26, 0x06, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x68, 0x12, 0x10, 0x92
                    ]);
                    const portBytes = Buffer.from([0x01, 0xbb]); // 443
                    client.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x04]), v6Bytes, portBytes]));
                } else if (stage === 1 && buf.length >= 10) {
                    client.end();
                    resolve(buf);
                }
            });
            client.on('error', reject);
        });
        assert.equal(replyBuf[0], 0x05);
        assert.equal(replyBuf[1], 0x08, 'Must fail fast with RFC 1928 REP=0x08 (address_type_not_supported)');
        assert.equal(anomalies.length, 1);
        assert.equal(anomalies[0].repCode, 8);
        assert.equal(anomalies[0].reason, 'ipv6_unreachable');

        // Verify browser-telemetry classifies both the new REP=8 and legacy upstream reset/rep=1 on brunhild as expectedIpv6Probe noise
        const clsRep8 = classifyNetAnomaly({
            targetHost: anomalies[0].targetHost,
            targetPort: 443,
            reason: anomalies[0].reason,
            repCode: anomalies[0].repCode,
            stage: anomalies[0].stage,
            ipv4Only: true
        });
        assert.equal(clsRep8.expectedIpv6Probe, true);
        assert.equal(clsRep8.severity, 'noise');
        assert.equal(clsRep8.suppressAlert, true);

        const clsBrunhildRep1 = classifyNetAnomaly({
            targetHost: 'brunhild.challenges.cloudflare.com',
            targetPort: 443,
            reason: 'upstream_socks_rejected',
            repCode: 1,
            stage: 'sk5_connect_reply',
            ipv4Only: true
        });
        assert.equal(clsBrunhildRep1.expectedIpv6Probe, true);
        assert.equal(clsBrunhildRep1.severity, 'noise');
        assert.equal(clsBrunhildRep1.suppressAlert, true);

        const clsV6Reset = classifyNetAnomaly({
            targetHost: '2606:4700:0:0:0:0:6812:1092',
            targetPort: 443,
            reason: 'reset',
            repCode: null,
            stage: 'upstream_connect',
            ipv4Only: true
        });
        assert.equal(clsV6Reset.expectedIpv6Probe, true);
        assert.equal(clsV6Reset.severity, 'noise');

        // Real IPv4 critical domain rep=1 must remain severity=error!
        const clsRealErr = classifyNetAnomaly({
            targetHost: 'claude.ai',
            targetPort: 443,
            reason: 'upstream_socks_rejected',
            repCode: 1,
            stage: 'sk5_connect_reply',
            ipv4Only: true
        });
        assert.equal(clsRealErr.expectedIpv6Probe, false);
        assert.equal(clsRealErr.severity, 'error');
        assert.ok(upstreamConnectCount <= 1, 'Upstream must not be retried 3x for blocked IPv6');
    } finally {
        relay.close();
        dummyUpstream.close();
    }
});
