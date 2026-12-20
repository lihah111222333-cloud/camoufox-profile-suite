import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import net from 'node:net';

import {
    SOCKS5_REP_CODES,
    classifyNetAnomaly,
    createProfileTelemetryObserver,
    isInternalTelemetryUrl,
    parseNetdLogLine,
    sanitizeTelemetryText,
    sanitizeTelemetryUrl
} from '../fingerprint/desktop/browser-telemetry.mjs';
import {
    createNetdStderrTracker,
    startProfileNetworkEngine
} from '../fingerprint/desktop/netd-bridge.mjs';
import { startLocalProxyRelay } from '../fingerprint/desktop/proxy-relay.mjs';

function createMockPage(initialUrl = 'https://claude.ai/login', evaluateImpl = null) {
    const emitter = new EventEmitter();
    let currentUrl = initialUrl;
    let closed = false;
    const forbiddenCalls = [];

    const page = Object.assign(emitter, {
        url: () => currentUrl,
        setUrl: (next) => { currentUrl = next; },
        isClosed: () => closed,
        closePage: () => {
            closed = true;
            emitter.emit('close');
        },
        evaluate: async (fn) => {
            if (typeof evaluateImpl === 'function') {
                return await evaluateImpl(fn, page);
            }
            return {};
        },
        addInitScript: () => {
            forbiddenCalls.push('page.addInitScript');
            throw new Error('ANTI-DETECT VIOLATION: page.addInitScript must NEVER be called');
        },
        route: () => {
            forbiddenCalls.push('page.route');
            throw new Error('ANTI-DETECT VIOLATION: page.route must NEVER be called');
        },
        exposeFunction: () => {
            forbiddenCalls.push('page.exposeFunction');
            throw new Error('ANTI-DETECT VIOLATION: page.exposeFunction must NEVER be called');
        },
        exposeBinding: () => {
            forbiddenCalls.push('page.exposeBinding');
            throw new Error('ANTI-DETECT VIOLATION: page.exposeBinding must NEVER be called');
        },
        __forbiddenCalls: forbiddenCalls
    });
    return page;
}

function createMockPwContext(initialPages = []) {
    const emitter = new EventEmitter();
    const pages = [...initialPages];
    const forbiddenCalls = [];

    const ctx = Object.assign(emitter, {
        pages: () => pages.slice(),
        addPage: (page) => {
            pages.push(page);
            emitter.emit('page', page);
            return page;
        },
        addInitScript: () => {
            forbiddenCalls.push('context.addInitScript');
            throw new Error('ANTI-DETECT VIOLATION: context.addInitScript must NEVER be called');
        },
        route: () => {
            forbiddenCalls.push('context.route');
            throw new Error('ANTI-DETECT VIOLATION: context.route must NEVER be called');
        },
        exposeFunction: () => {
            forbiddenCalls.push('context.exposeFunction');
            throw new Error('ANTI-DETECT VIOLATION: context.exposeFunction must NEVER be called');
        },
        exposeBinding: () => {
            forbiddenCalls.push('context.exposeBinding');
            throw new Error('ANTI-DETECT VIOLATION: context.exposeBinding must NEVER be called');
        },
        __forbiddenCalls: forbiddenCalls
    });
    return ctx;
}

/**
 * Starts a local mock upstream SOCKS5 server (RFC 1928 + RFC 1929 auth) that
 * returns a configurable reply code per requested target host.
 */
async function startMockUpstreamSocks5({
    requireAuth = true,
    expectedUser = 'proxy-user',
    expectedPass = 'proxy-pass',
    replyCodeForTarget = () => 0x05
} = {}) {
    const sockets = new Set();
    const server = net.createServer((sock) => {
        sockets.add(sock);
        sock.on('error', () => {});
        sock.once('close', () => sockets.delete(sock));

        let buf = Buffer.alloc(0);
        let state = 'greeting';

        const advance = () => {
            while (true) {
                if (state === 'greeting') {
                    if (buf.length < 2) return;
                    const nMethods = buf[1];
                    if (buf.length < 2 + nMethods) return;
                    buf = buf.subarray(2 + nMethods);
                    if (requireAuth) {
                        sock.write(Buffer.from([0x05, 0x02]));
                        state = 'auth';
                    } else {
                        sock.write(Buffer.from([0x05, 0x00]));
                        state = 'request';
                    }
                    continue;
                }
                if (state === 'auth') {
                    if (buf.length < 2) return;
                    const uLen = buf[1];
                    if (buf.length < 2 + uLen + 1) return;
                    const user = buf.subarray(2, 2 + uLen).toString('utf8');
                    const pLen = buf[2 + uLen];
                    if (buf.length < 3 + uLen + pLen) return;
                    const pass = buf.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8');
                    buf = buf.subarray(3 + uLen + pLen);
                    if (user === expectedUser && pass === expectedPass) {
                        sock.write(Buffer.from([0x01, 0x00]));
                        state = 'request';
                        continue;
                    }
                    sock.write(Buffer.from([0x01, 0x01]));
                    sock.end();
                    state = 'done';
                    return;
                }
                if (state === 'request') {
                    if (buf.length < 4) return;
                    const atyp = buf[3];
                    let host = '';
                    let need = 0;
                    if (atyp === 0x01) {
                        need = 4 + 4 + 2;
                        if (buf.length < need) return;
                        host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
                    } else if (atyp === 0x03) {
                        if (buf.length < 5) return;
                        const dLen = buf[4];
                        need = 5 + dLen + 2;
                        if (buf.length < need) return;
                        host = buf.subarray(5, 5 + dLen).toString('utf8');
                    } else if (atyp === 0x04) {
                        need = 4 + 16 + 2;
                        if (buf.length < need) return;
                        const parts = [];
                        for (let i = 0; i < 16; i += 2) {
                            parts.push(buf.readUInt16BE(4 + i).toString(16));
                        }
                        host = parts.join(':');
                    } else {
                        sock.end();
                        state = 'done';
                        return;
                    }
                    const port = buf.readUInt16BE(need - 2);
                    buf = buf.subarray(need);
                    const rep = replyCodeForTarget(host, port);
                    sock.write(Buffer.from([0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                    sock.end();
                    state = 'done';
                    return;
                }
                return;
            }
        };

        sock.on('data', (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            advance();
        });
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    return {
        port,
        close: () => new Promise((resolve) => {
            for (const s of sockets) {
                try { s.destroy(); } catch {}
            }
            sockets.clear();
            server.close(() => resolve());
        })
    };
}

/**
 * Performs a single local SOCKS5 CONNECT handshake against a loopback relay and
 * returns the SOCKS5 reply code (`rep`).
 */
function socks5ConnectViaRelay(relayPort, targetHost, targetPort) {
    return new Promise((resolve, reject) => {
        const sock = net.createConnection({ host: '127.0.0.1', port: relayPort });
        let buf = Buffer.alloc(0);
        let stage = 'greeting';
        const timer = setTimeout(() => {
            sock.destroy();
            reject(new Error('Client SOCKS5 timeout'));
        }, 5000);

        const done = (err, rep) => {
            clearTimeout(timer);
            try { sock.destroy(); } catch {}
            if (err) reject(err);
            else resolve(rep);
        };

        sock.once('connect', () => {
            sock.write(Buffer.from([0x05, 0x01, 0x00]));
        });
        sock.on('data', (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            if (stage === 'greeting' && buf.length >= 2) {
                if (buf[0] !== 0x05 || buf[1] !== 0x00) {
                    done(new Error(`Unexpected local greeting reply: ${buf[0]},${buf[1]}`));
                    return;
                }
                buf = buf.subarray(2);
                stage = 'connect';
                const hostBuf = Buffer.from(targetHost, 'utf8');
                const req = Buffer.concat([
                    Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
                    hostBuf,
                    Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff])
                ]);
                sock.write(req);
            }
            if (stage === 'connect' && buf.length >= 4) {
                done(null, buf[1]);
            }
        });
        sock.once('error', (err) => done(err));
    });
}

test('sanitizeTelemetryUrl strips query strings, hashes, userinfo, masks emails, and handles invalid/internal URLs', () => {
    const complex = sanitizeTelemetryUrl(
        'https://secretUser:secretPass@claude.ai/users/alice.smith+1@example.com/inbox/bob%40corp.io?code=oauth_secret&email=carol@test.com#access_token=tok_123'
    );
    assert.equal(complex.origin, 'https://claude.ai');
    assert.equal(complex.host, 'claude.ai');
    assert.equal(complex.pathname, '/users/[email]/inbox/[email]');
    assert.equal(complex.sanitized, 'https://claude.ai/users/[email]/inbox/[email]');
    assert.equal(complex.sanitized.includes('secretUser'), false);
    assert.equal(complex.sanitized.includes('secretPass'), false);
    assert.equal(complex.sanitized.includes('oauth_secret'), false);
    assert.equal(complex.sanitized.includes('tok_123'), false);
    assert.equal(complex.sanitized.includes('alice.smith'), false);
    assert.equal(complex.sanitized.includes('bob'), false);

    // Invalid URLs must not throw or leak query/hash/credentials
    const invalid = sanitizeTelemetryUrl('http://user:hunter2@[bad-host/login?token=abc#secret');
    assert.equal(invalid.origin, '');
    assert.equal(invalid.host, '');
    assert.equal(invalid.sanitized.includes('hunter2'), false);
    assert.equal(invalid.sanitized.includes('token='), false);
    assert.equal(invalid.sanitized.includes('secret'), false);

    assert.deepEqual(sanitizeTelemetryUrl(null), { origin: '', host: '', pathname: '', sanitized: '' });
    assert.equal(sanitizeTelemetryUrl('data:text/html;base64,SGVsbG8=').sanitized, 'data:[redacted]');
    assert.equal(sanitizeTelemetryUrl('file:///Users/operator/secrets.txt').sanitized, 'file:///[redacted]');
    assert.equal(sanitizeTelemetryUrl('about:blank').sanitized, 'about:blank');

    assert.equal(isInternalTelemetryUrl('about:blank'), true);
    assert.equal(isInternalTelemetryUrl('moz-extension://abc-123/bg.html'), true);
    assert.equal(isInternalTelemetryUrl('file:///tmp/a.html'), true);
    assert.equal(isInternalTelemetryUrl('data:text/plain,hi'), true);
    assert.equal(isInternalTelemetryUrl('chrome://settings'), true);
    assert.equal(isInternalTelemetryUrl('https://claude.ai/login'), false);

    const malformedParenUrl = sanitizeTelemetryUrl(
        'https://ssl.google-analytics.com/__utm.gif)&utmcs=UTF-8&utmsr=1440x900&utmul=km-kh&utmac=UA-SECRET-1'
    );
    assert.equal(malformedParenUrl.sanitized.includes('utmcs='), false);
    assert.equal(malformedParenUrl.sanitized.includes('UA-SECRET-1'), false);

    // Valid RFC 3986 pathnames containing '&' (not key=value query pairs) must be preserved
    const validAmpPath = sanitizeTelemetryUrl('https://example.com/AT&T/login?code=SECRET_123');
    assert.equal(validAmpPath.pathname, '/AT&T/login');
    assert.equal(validAmpPath.sanitized, 'https://example.com/AT&T/login');

    // Malformed queryless beacon paths with serialized JS arrays / ';seer:' / '&key=val' or ';jsessionid=' must be stripped
    const malformedGoogleBeacon = sanitizeTelemetryUrl(
        'https://www.google.com/gen_204],0,0];seer:[[%222ahUKEwjBmKze-eGYAxV9gf0HHUrOGQoQ2b4KegQICBAF%22]]&pvt=4364&s=0&pv=85513&authuser=0&zx=1797768554648&opi=89978449'
    );
    assert.equal(malformedGoogleBeacon.pathname, '/gen_204');
    assert.equal(malformedGoogleBeacon.sanitized, 'https://www.google.com/gen_204');

    const querylessAmpBeacon = sanitizeTelemetryUrl('https://www.google.com/gen_204&pvt=4364&authuser=0');
    assert.equal(querylessAmpBeacon.pathname, '/gen_204');
    assert.equal(querylessAmpBeacon.sanitized, 'https://www.google.com/gen_204');

    const matrixSessionPath = sanitizeTelemetryUrl('https://portal.example.com/app;jsessionid=SECRET_SID_999/dashboard');
    assert.equal(matrixSessionPath.pathname, '/app');
    assert.equal(matrixSessionPath.sanitized.includes('SECRET_SID_999'), false);

    // Balanced Next.js dynamic route chunk filenames must remain intact
    const nextDynamicChunk = sanitizeTelemetryUrl('https://claude.ai/_next/static/chunks/app/[locale]/login/page-123.js?v=secret');
    assert.equal(nextDynamicChunk.pathname, '/_next/static/chunks/app/[locale]/login/page-123.js');
    assert.equal(nextDynamicChunk.sanitized, 'https://claude.ai/_next/static/chunks/app/[locale]/login/page-123.js');
});

test('sanitizeTelemetryText strips credentials, Bearer/Basic, cookies, tokens, passwords, JWTs, URLs, and truncates safely', () => {
    const raw = [
        'upstream socks5://alice:superSecret99@133.169.2.154:7108 failed',
        'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signatureVal123',
        'Proxy-Authorization: Basic dXNlcjpwYXNzMTIz',
        'password=myPassword123&token=tok_live_999',
        'url=https://claude.ai/login?magic=secret_code#frag',
        'user=john.doe@example.com',
        'Cookie: session_id=verysecretcookie; cf_clearance=abc'
    ].join(' | ');

    const cleaned = sanitizeTelemetryText(raw, 400);
    for (const secret of [
        'superSecret99',
        'eyJhbGciOiJIUzI1NiJ9',
        'signatureVal123',
        'dXNlcjpwYXNzMTIz',
        'myPassword123',
        'tok_live_999',
        'secret_code',
        'frag',
        'john.doe@example.com',
        'verysecretcookie',
        'cf_clearance'
    ]) {
        assert.equal(cleaned.includes(secret), false, `Sanitized text leaked secret: ${secret} in "${cleaned}"`);
    }
    assert.ok(cleaned.includes('133.169.2.154:7108'));
    assert.ok(cleaned.includes('https://claude.ai/login'));

    const parenBeaconText = sanitizeTelemetryText(
        '[browser-net-error] GET https://ssl.google-analytics.com/__utm.gif)&utmcs=UTF-8&utmsr=1440x900&utmvp=1400x688&utmsc=30-bit&utmul=km-kh&utmac=UA-SECRET-1 (NS_BINDING_ABORTED)',
        400
    );
    assert.equal(parenBeaconText.includes('utmsr='), false);
    assert.equal(parenBeaconText.includes('utmul='), false);
    assert.equal(parenBeaconText.includes('UA-SECRET-1'), false);
    assert.ok(parenBeaconText.includes('https://ssl.google-analytics.com/__utm.gif)'));
    assert.ok(parenBeaconText.includes('(NS_BINDING_ABORTED)'));

    const truncated = sanitizeTelemetryText('a'.repeat(500), 60);
    assert.equal(truncated.length, 60);
    assert.ok(truncated.endsWith('...'));
});

test('classifyNetAnomaly maps SOCKS5 rep codes 1..8 and separates expected IPv6 probe noise from real failures', () => {
    for (let rep = 1; rep <= 8; rep += 1) {
        assert.ok(SOCKS5_REP_CODES[rep]?.name, `Missing SOCKS5 rep ${rep}`);
        const res = classifyNetAnomaly({
            targetHost: 'example.com',
            targetPort: 443,
            repCode: rep,
            stage: 'connect',
            proxyKind: 'socks5'
        });
        assert.equal(res.repCode, rep);
        assert.equal(res.repName, SOCKS5_REP_CODES[rep].name);
        assert.equal(res.expectedIpv6Probe, false);
    }

    // Expected IPv6-only probe noise: brunhild.challenges.cloudflare.com with rep=3 on IPv4 proxy
    const brunhild = classifyNetAnomaly({
        targetHost: 'brunhild.challenges.cloudflare.com',
        targetPort: 443,
        reason: 'upstream_socks_rejected',
        repCode: 3,
        stage: 'connect',
        proxyKind: 'socks5'
    });
    assert.equal(brunhild.expectedIpv6Probe, true);
    assert.equal(brunhild.severity, 'noise');
    assert.equal(brunhild.suppressAlert, true);

    // Expected IPv6 literal with rep=3 on IPv4 proxy
    const ipv6Lit = classifyNetAnomaly({
        targetHost: '[2606:4700::6812:1234]',
        targetPort: 443,
        reason: 'socks5_rep',
        repCode: 3,
        stage: 'connect',
        proxyKind: 'ipv4'
    });
    assert.equal(ipv6Lit.expectedIpv6Probe, true);
    assert.equal(ipv6Lit.severity, 'noise');
    assert.equal(ipv6Lit.suppressAlert, true);

    // Real failure on critical auth/challenge domain -> error, NOT noise
    const claudeRep1 = classifyNetAnomaly({
        targetHost: 'claude.ai',
        targetPort: 443,
        reason: 'upstream_socks_rejected',
        repCode: 1,
        stage: 'connect',
        proxyKind: 'socks5'
    });
    assert.equal(claudeRep1.expectedIpv6Probe, false);
    assert.equal(claudeRep1.severity, 'error');
    assert.equal(claudeRep1.isCriticalDomain, true);
    assert.equal(claudeRep1.suppressAlert, false);

    const turnstileTimeout = classifyNetAnomaly({
        targetHost: 'challenges.cloudflare.com',
        targetPort: 443,
        reason: 'timeout',
        stage: 'connect',
        proxyKind: 'socks5'
    });
    assert.equal(turnstileTimeout.expectedIpv6Probe, false);
    assert.equal(turnstileTimeout.severity, 'error');
    assert.equal(turnstileTimeout.classification, 'timeout');

    const dnsFail = classifyNetAnomaly({
        targetHost: 'accounts.google.com',
        targetPort: 443,
        reason: 'dns_resolve_failed',
        stage: 'dns'
    });
    assert.equal(dnsFail.expectedIpv6Probe, false);
    assert.equal(dnsFail.severity, 'error');
    assert.equal(dnsFail.classification, 'dns_resolve_failed');
});

test('parseNetdLogLine parses sk5_upstream_fail and [ERR]/[WRN] lines while ignoring normal info lines', () => {
    assert.equal(parseNetdLogLine('[INF] [fwd_local] listening on 127.0.0.1:51234'), null);
    assert.equal(parseNetdLogLine('[DBG] [router] loaded 4 rules'), null);
    assert.equal(parseNetdLogLine('   '), null);

    const sk5Brunhild = parseNetdLogLine(
        '[WRN] [fwd_local] sk5_upstream_fail stage=connect reason=socks5_rep target=brunhild.challenges.cloudflare.com:443 rep=3 elapsed_ms=128 errno=0'
    );
    assert.ok(sk5Brunhild);
    assert.equal(sk5Brunhild.kind, 'sk5_upstream_fail');
    assert.equal(sk5Brunhild.level, 'warn');
    assert.equal(sk5Brunhild.component, 'fwd_local');
    assert.equal(sk5Brunhild.stage, 'connect');
    assert.equal(sk5Brunhild.reason, 'socks5_rep');
    assert.equal(sk5Brunhild.targetHost, 'brunhild.challenges.cloudflare.com');
    assert.equal(sk5Brunhild.targetPort, 443);
    assert.equal(sk5Brunhild.repCode, 3);
    assert.equal(sk5Brunhild.elapsedMs, 128);
    assert.equal(sk5Brunhild.errno, 0);

    const sk5Ipv6 = parseNetdLogLine(
        '2026-12-12 09:30:01 [ERR] [fwd_local] sk5_upstream_fail stage=connect reason=upstream_socks_rejected target=[2606:4700::1]:443 rep=3 elapsed_ms=42 errno=65'
    );
    assert.ok(sk5Ipv6);
    assert.equal(sk5Ipv6.level, 'error');
    assert.equal(sk5Ipv6.targetHost, '2606:4700::1');
    assert.equal(sk5Ipv6.targetPort, 443);
    assert.equal(sk5Ipv6.repCode, 3);
    assert.equal(sk5Ipv6.elapsedMs, 42);
    assert.equal(sk5Ipv6.errno, 65);

    const errWithCreds = parseNetdLogLine(
        '[ERR] [router] upstream socks5://user1:mySecretPass@1.2.3.4:1080 connect timeout target=claude.ai:443'
    );
    assert.ok(errWithCreds);
    assert.equal(errWithCreds.level, 'error');
    assert.equal(errWithCreds.reason, 'timeout');
    assert.equal(errWithCreds.targetHost, 'claude.ai');
    assert.equal(errWithCreds.targetPort, 443);
    assert.equal(errWithCreds.message.includes('mySecretPass'), false);
});

test('createProfileTelemetryObserver suppresses IPv6 probe alerts, burst-aggregates real anomalies, and caps ring buffers', () => {
    let fakeNow = 1_700_000_000_000;
    const emitted = [];
    const observer = createProfileTelemetryObserver({
        profileId: 'prof-1',
        profileName: 'claude-jp-01',
        proxySummary: {
            kind: 'socks5',
            host: '133.169.2.154',
            port: 7108,
            username: 'do-not-leak-user',
            password: 'do-not-leak-pass'
        },
        emitEvent: (ev) => emitted.push(ev),
        maxRecent: 5,
        burstWindowMs: 15_000,
        nowFn: () => fakeNow
    });

    // 1. Expected IPv6 probe noise: retained in ring buffer, NOT emitted as alert
    const noiseRes = observer.recordNetAnomaly({
        source: 'netd',
        targetHost: 'brunhild.challenges.cloudflare.com',
        targetPort: 443,
        reason: 'socks5_rep',
        repCode: 3,
        stage: 'connect'
    });
    assert.equal(noiseRes.emitted, false);
    assert.equal(noiseRes.suppressed, true);
    assert.equal(emitted.length, 0);
    assert.equal(observer.getRecentBuffers().recentNetAnomalies.length, 1);

    // 2. Burst of 4 identical real failures within 15s -> only 1 alert emitted
    for (let i = 0; i < 4; i += 1) {
        fakeNow += 1000;
        observer.recordNetAnomaly({
            source: 'netd',
            targetHost: 'claude.ai',
            targetPort: 443,
            reason: 'upstream_socks_rejected',
            repCode: 1,
            stage: 'connect'
        });
    }
    assert.equal(emitted.length, 1);
    assert.equal(emitted[0].category, 'net-anomaly');
    assert.equal(emitted[0].level, 'error');
    assert.equal(emitted[0].context.profileId, 'prof-1');
    assert.equal(emitted[0].context.profileName, 'claude-jp-01');
    assert.equal(JSON.stringify(emitted[0]).includes('do-not-leak'), false);

    // 3. After sliding window expires (> 15s), next anomaly emits with previousWindowSuppressed = 3
    fakeNow += 20_000;
    const afterWin = observer.recordNetAnomaly({
        source: 'netd',
        targetHost: 'claude.ai',
        targetPort: 443,
        reason: 'upstream_socks_rejected',
        repCode: 1,
        stage: 'connect'
    });
    assert.equal(afterWin.emitted, true);
    assert.equal(afterWin.previousWindowSuppressed, 3);
    assert.equal(emitted.length, 2);
    assert.equal(emitted[1].context.previousWindowSuppressed, 3);

    // 4. Ring buffer strictly capped at maxRecent (5) even after 10 pushes
    for (let i = 0; i < 10; i += 1) {
        observer.recordNetAnomaly({
            source: 'netd',
            targetHost: `host-${i}.example.com`,
            targetPort: 443,
            reason: 'timeout',
            stage: 'connect'
        });
    }
    assert.equal(observer.getRecentBuffers().recentNetAnomalies.length, 5);
});

test('attachPwContext is purely passive (zero addInitScript), deduplicates via WeakSet, sanitizes events, and detaches cleanly', () => {
    const emitted = [];
    const observer = createProfileTelemetryObserver({
        profileId: 'prof-pw',
        profileName: 'op-claude',
        emitEvent: (ev) => emitted.push(ev),
        maxRecent: 20,
        burstWindowMs: 15_000
    });

    const page1 = createMockPage('https://claude.ai/login?session=secret123#hash');
    const internalPage = createMockPage('about:blank');
    const ctx = createMockPwContext([page1, internalPage]);

    // Attach twice to verify WeakSet deduplication (no duplicate listeners)
    observer.attachPwContext(ctx);
    observer.attachPwContext(ctx);

    assert.equal(ctx.__forbiddenCalls.length, 0);
    assert.equal(page1.__forbiddenCalls.length, 0);
    assert.equal(internalPage.__forbiddenCalls.length, 0);

    // 1. requestfailed on external URL
    page1.emit('requestfailed', {
        url: () => 'https://challenges.cloudflare.com/cdn-cgi/challenge-platform/turnstile?token=secret_tok',
        method: () => 'POST',
        resourceType: () => 'xhr',
        failure: () => ({ errorText: 'NS_ERROR_PROXY_CONNECTION_REFUSED' })
    });

    // 2. HTTP 200 response should be ignored; HTTP 403 & 500 should be captured
    page1.emit('response', {
        status: () => 200,
        statusText: () => 'OK',
        url: () => 'https://claude.ai/api/bootstrap',
        request: () => ({ method: () => 'GET', resourceType: () => 'fetch' })
    });
    page1.emit('response', {
        status: () => 403,
        statusText: () => 'Forbidden',
        url: () => 'https://claude.ai/api/auth/alice@example.com?csrf=secret_csrf',
        request: () => ({ method: () => 'POST', resourceType: () => 'fetch' })
    });

    // 3. pageerror & console error (console.log ignored)
    page1.emit('pageerror', new Error('Turnstile failed with Bearer eyJhbGciOiJIUzI1NiJ9.aaaaaaaaa.bbbbbb'));
    page1.emit('console', { type: () => 'log', text: () => 'harmless info' });
    page1.emit('console', { type: () => 'error', text: () => 'Uncaught SecurityError password=topsecret' });

    // 4. Internal URLs must be ignored completely
    page1.emit('requestfailed', {
        url: () => 'moz-extension://ext-id/script.js',
        method: () => 'GET',
        resourceType: () => 'script',
        failure: () => ({ errorText: 'ERR_FAILED' })
    });
    internalPage.emit('pageerror', new Error('Internal about:blank error'));

    const buffers = observer.getRecentBuffers();
    assert.equal(buffers.recentBrowserNetErrors.length, 2, 'Should capture 1 requestfailed + 1 HTTP 403 (ignoring 200 & moz-extension)');
    assert.equal(buffers.recentPageErrors.length, 2, 'Should capture 1 pageerror + 1 console error (ignoring console.log & about:blank)');
    assert.equal(emitted.length, 4, 'WeakSet dedup must ensure exactly 4 unique events (no duplicates)');

    for (const ev of emitted) {
        assert.equal(ev.category, 'browser-net-error');
        const serialized = JSON.stringify(ev);
        assert.equal(serialized.includes('secret_tok'), false);
        assert.equal(serialized.includes('secret_csrf'), false);
        assert.equal(serialized.includes('secret123'), false);
        assert.equal(serialized.includes('alice@example.com'), false);
        assert.equal(serialized.includes('eyJhbGciOiJIUzI1NiJ9'), false);
        assert.equal(serialized.includes('topsecret'), false);
    }

    // 5. Dynamically opened page also gets passive listeners
    const page2 = createMockPage('https://accounts.google.com/gsi/select');
    ctx.addPage(page2);
    page2.emit('crash');
    assert.equal(observer.getRecentBuffers().recentPageErrors.length, 3);
    assert.equal(emitted.length, 5);
    assert.equal(emitted[4].context.kind, 'page_crash');

    // 6. detach() removes all listeners cleanly
    observer.detach();
    page1.emit('pageerror', new Error('After detach'));
    page2.emit('requestfailed', {
        url: () => 'https://claude.ai/after-detach',
        method: () => 'GET',
        resourceType: () => 'document',
        failure: () => ({ errorText: 'ERR_TIMED_OUT' })
    });
    assert.equal(emitted.length, 5, 'No events may be emitted after detach()');
    assert.equal(observer.getRecentBuffers().recentPageErrors.length, 3);
    assert.equal(observer.getRecentBuffers().recentBrowserNetErrors.length, 2);
});

test('captureActivePageDiagnostic detects button occlusion, Turnstile, Google One Tap, enforces read-only & < 64KB cap, and handles timeouts/no_web_page', async () => {
    const observer = createProfileTelemetryObserver({
        profileId: 'prof-diag',
        profileName: 'vpn1-claude',
        maxRecent: 40
    });

    // 1. No non-internal web page -> ok: false, code: 'no_web_page'
    const emptyCtx = createMockPwContext([createMockPage('about:blank')]);
    const noPageRes = await observer.captureActivePageDiagnostic(emptyCtx);
    assert.equal(noPageRes.ok, false);
    assert.equal(noPageRes.code, 'no_web_page');

    // 2. Timeout handling
    const hungPage = createMockPage('https://claude.ai/login', () => new Promise(() => {}));
    const hungCtx = createMockPwContext([hungPage]);
    const timeoutRes = await observer.captureActivePageDiagnostic(hungCtx, { timeoutMs: 80 });
    assert.equal(timeoutRes.ok, false);
    assert.equal(timeoutRes.code, 'diagnostic_timeout');

    // 3. Full DOM simulation executing the REAL read-only page.evaluate function
    let domMutationsAttempted = 0;
    let cookieReadAttempted = false;
    let passwordValueReadAttempted = false;

    const makeEl = ({
        tagName,
        id = '',
        className = '',
        text = '',
        attrs = {},
        rect = { left: 100, top: 200, width: 160, height: 40, right: 260, bottom: 240 },
        style = { display: 'block', visibility: 'visible', pointerEvents: 'auto', opacity: '1', position: 'static', zIndex: 'auto' },
        disabled = false,
        children = []
    }) => {
        const el = {
            tagName,
            id,
            className,
            innerText: text,
            textContent: text,
            disabled,
            src: attrs.src || '',
            getAttribute: (name) => (name in attrs ? attrs[name] : null),
            hasAttribute: (name) => name in attrs,
            getBoundingClientRect: () => rect,
            contains: (other) => other === el || children.includes(other),
            __style: style
        };
        return el;
    };

    const gsiIframe = makeEl({
        tagName: 'IFRAME',
        id: 'gsi_overlay_iframe',
        className: 'gsi-frame',
        attrs: { src: 'https://accounts.google.com/gsi/iframe/select?client_id=12345&login_hint=user@example.com' },
        rect: { left: 0, top: 0, width: 1280, height: 800, right: 1280, bottom: 800 },
        style: { display: 'block', visibility: 'visible', pointerEvents: 'auto', opacity: '0.01', position: 'fixed', zIndex: '9999' }
    });
    const cfIframe = makeEl({
        tagName: 'IFRAME',
        id: 'cf-chl-widget-abc',
        attrs: { src: 'https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2?secret=xyz' },
        rect: { left: 400, top: 360, width: 300, height: 65, right: 700, bottom: 425 },
        style: { display: 'block', visibility: 'visible', pointerEvents: 'auto', opacity: '1', position: 'static', zIndex: 'auto' }
    });
    const innerSpan = makeEl({ tagName: 'SPAN', text: 'Continue with Email' });
    const occludedBtn = makeEl({
        tagName: 'BUTTON',
        id: 'continue-btn',
        text: 'Continue with Google',
        rect: { left: 420, top: 280, width: 240, height: 44, right: 660, bottom: 324 }
    });
    const clickableBtn = makeEl({
        tagName: 'BUTTON',
        id: 'email-btn',
        text: 'Continue with Email',
        rect: { left: 420, top: 450, width: 240, height: 44, right: 660, bottom: 494 },
        children: [innerSpan]
    });
    const disabledBtn = makeEl({
        tagName: 'BUTTON',
        id: 'submit-btn',
        text: 'Verify',
        disabled: true,
        attrs: { disabled: '', 'aria-disabled': 'true' },
        rect: { left: 420, top: 520, width: 120, height: 40, right: 540, bottom: 560 }
    });
    const secretEmailInput = {
        tagName: 'INPUT',
        id: 'email-input',
        getAttribute: (k) => (k === 'type' ? 'email' : null),
        hasAttribute: () => false,
        get value() {
            passwordValueReadAttempted = true;
            return 'victim@example.com';
        }
    };

    const evaluateWithFakeDom = async (fn) => {
        const fakeWindowRaw = {
            innerWidth: 1280,
            innerHeight: 800,
            devicePixelRatio: 2,
            location: { href: 'https://claude.ai/login?token=secret_query#frag' },
            getComputedStyle: (el) => el?.__style || { display: 'block', visibility: 'visible', pointerEvents: 'auto', opacity: '1', position: 'static', zIndex: 'auto' }
        };
        const fakeDocRaw = {
            title: 'Log in - Claude user@example.com',
            readyState: 'complete',
            visibilityState: 'visible',
            hasFocus: () => true,
            activeElement: secretEmailInput,
            get cookie() {
                cookieReadAttempted = true;
                return 'session=supersecret';
            },
            querySelector: (sel) => {
                if (sel === '.cf-turnstile') return cfIframe;
                if (sel === '#credential_picker_container') return gsiIframe;
                return null;
            },
            querySelectorAll: (sel) => {
                if (sel === 'iframe') return [gsiIframe, cfIframe];
                if (sel.includes('button')) return [occludedBtn, clickableBtn, disabledBtn];
                if (sel === 'body *') return [gsiIframe, cfIframe, occludedBtn, clickableBtn, disabledBtn];
                return [];
            },
            elementsFromPoint: (x, y) => {
                // Center of occludedBtn (540, 302) hits the fixed GSI iframe overlay!
                if (Math.abs(y - 302) < 5) return [gsiIframe, occludedBtn];
                // Center of clickableBtn (540, 472) hits its own child span -> NOT occluded
                if (Math.abs(y - 472) < 5) return [innerSpan, clickableBtn];
                // Center of disabledBtn (480, 540) hits itself -> NOT occluded
                return [disabledBtn];
            }
        };

        const fakeWindow = new Proxy(fakeWindowRaw, {
            set() {
                domMutationsAttempted += 1;
                throw new Error('ANTI-DETECT VIOLATION: window mutation attempted');
            }
        });
        const fakeDoc = new Proxy(fakeDocRaw, {
            set() {
                domMutationsAttempted += 1;
                throw new Error('ANTI-DETECT VIOLATION: document mutation attempted');
            }
        });

        const prevWindow = globalThis.window;
        const prevDocument = globalThis.document;
        globalThis.window = fakeWindow;
        globalThis.document = fakeDoc;
        try {
            return fn();
        } finally {
            if (prevWindow === undefined) delete globalThis.window;
            else globalThis.window = prevWindow;
            if (prevDocument === undefined) delete globalThis.document;
            else globalThis.document = prevDocument;
        }
    };

    const backgroundTab = createMockPage('https://example.org/bg', async () => ({
        visibilityState: 'hidden',
        hasFocus: false
    }));
    const activeTab = createMockPage('https://claude.ai/login?token=secret_query#frag', evaluateWithFakeDom);
    const multiCtx = createMockPwContext([backgroundTab, activeTab]);

    // Populate ring buffers & genuinely > 70 KB extraContext to verify < 64 KB size cap truncation
    for (let i = 0; i < 40; i += 1) {
        observer.recordNetAnomaly({
            source: 'netd',
            targetHost: `node-${i}.claude.ai`,
            targetPort: 443,
            reason: 'timeout',
            stage: 'connect',
            message: 'x'.repeat(250)
        });
    }
    const hugeLines = Array.from({ length: 40 }, (_, i) => `[WRN] line-${i} ${'z'.repeat(240)} password=leak_${i}`);
    const bigAuditChecks = Array.from({ length: 50 }, (_, i) => ({
        name: `check-${i}`,
        ok: true,
        detail: 'd'.repeat(300),
        extra1: 'e'.repeat(300),
        extra2: 'f'.repeat(300)
    }));
    const diagRes = await observer.captureActivePageDiagnostic(multiCtx, {
        source: 'hud',
        vpnEffective: { vpnEffective: true, engine: 'xfrpc-netd', hugePad: 'v'.repeat(25_000), password: 'never-leak-vpn-pass' },
        selfAudit: { status: 'pass', fingerprintEffective: true, checks: bigAuditChecks, notes: Array.from({ length: 50 }, () => 'n'.repeat(300)) },
        recentNetdLines: hugeLines
    });

    assert.equal(domMutationsAttempted, 0, 'DOM diagnostic must be strictly read-only');
    assert.equal(cookieReadAttempted, false, 'DOM diagnostic must never read document.cookie');
    assert.equal(passwordValueReadAttempted, false, 'DOM diagnostic must never read email/password input values');

    assert.equal(diagRes.ok, true);
    assert.equal(diagRes.summary.occludedCount, 1);
    assert.equal(diagRes.summary.disabledCount, 1);
    assert.equal(diagRes.summary.hasChallenge, true);
    assert.equal(diagRes.summary.hasGoogleOneTap, true);
    assert.equal(diagRes.summary.urlHost, 'claude.ai');
    assert.equal(diagRes.summary.netAnomalyCount, 40);

    const { snapshot } = diagRes;
    assert.equal(snapshot.page.url, 'https://claude.ai/login');
    assert.equal(snapshot.challengeSignals.hasTurnstile, true);
    assert.equal(snapshot.challengeSignals.hasGoogleOneTap, true);
    assert.ok(snapshot.fixedOverlays.some((ov) => ov.id === 'gsi_overlay_iframe' && ov.isIframe === true));

    const ocBtn = snapshot.interactiveButtons.find((b) => b.label === 'continue_with_google');
    assert.ok(ocBtn);
    assert.equal(ocBtn.occluded, true);
    assert.equal(ocBtn.topHitIsIframe, true);
    assert.equal(ocBtn.topHitId, 'gsi_overlay_iframe');

    const okBtn = snapshot.interactiveButtons.find((b) => b.label === 'continue_with_email');
    assert.ok(okBtn);
    assert.equal(okBtn.occluded, false);

    // Strictly < 64 KB (truncation triggered) & zero credential/query/email leaks
    const serialized = JSON.stringify(snapshot);
    const byteLen = Buffer.byteLength(serialized, 'utf8');
    assert.equal(snapshot.truncated, true, 'Oversized snapshot (> 60 KB) should trigger truncation');
    assert.ok(byteLen < 65536, `Snapshot payload ${byteLen} bytes must be < 65536 bytes`);
    assert.equal(serialized.includes('secret_query'), false);
    assert.equal(serialized.includes('user@example.com'), false);
    assert.equal(serialized.includes('never-leak-vpn-pass'), false);
    assert.equal(serialized.includes('leak_0'), false);
    assert.equal(serialized.includes('client_id=12345'), false);
});

test('privacy: unprefixed synthetic values never leak from input.value, editable/arbitrary buttons, pageerror, console.error, requestfailed, or statusText', async () => {
    const SYNTHETIC_SECRET = 'ZXQ9847123SYNTHETICSECRET';
    const emitted = [];
    const observer = createProfileTelemetryObserver({
        profileId: 'prof-priv',
        profileName: 'privacy-check',
        emitEvent: (ev) => emitted.push(ev),
        maxRecent: 20,
        burstWindowMs: 15_000
    });

    let submitInputValueAccessed = false;
    let editableTextAccessed = false;

    const submitInputEl = {
        tagName: 'INPUT',
        id: 'submit-input',
        className: '',
        disabled: false,
        get value() {
            submitInputValueAccessed = true;
            return SYNTHETIC_SECRET;
        },
        getAttribute: (k) => (k === 'type' ? 'submit' : null),
        hasAttribute: (k) => k === 'type',
        getBoundingClientRect: () => ({ left: 100, top: 100, width: 120, height: 36, right: 220, bottom: 136 }),
        contains: (other) => other === submitInputEl,
        __style: { display: 'block', visibility: 'visible', pointerEvents: 'auto', opacity: '1', position: 'static', zIndex: 'auto' }
    };

    const editableRoleBtn = {
        tagName: 'DIV',
        id: 'editable-btn',
        className: '',
        isContentEditable: true,
        disabled: false,
        get innerText() {
            editableTextAccessed = true;
            return SYNTHETIC_SECRET;
        },
        get textContent() {
            editableTextAccessed = true;
            return SYNTHETIC_SECRET;
        },
        getAttribute: (k) => (k === 'role' ? 'button' : (k === 'contenteditable' ? 'true' : null)),
        hasAttribute: (k) => k === 'role' || k === 'contenteditable',
        getBoundingClientRect: () => ({ left: 100, top: 160, width: 180, height: 36, right: 280, bottom: 196 }),
        contains: (other) => other === editableRoleBtn,
        __style: { display: 'block', visibility: 'visible', pointerEvents: 'auto', opacity: '1', position: 'static', zIndex: 'auto' }
    };

    const arbitraryButtonEl = {
        tagName: 'BUTTON',
        id: 'custom-btn',
        className: '',
        innerText: `Confirm ${SYNTHETIC_SECRET}`,
        textContent: `Confirm ${SYNTHETIC_SECRET}`,
        disabled: false,
        getAttribute: (k) => (k === 'aria-label' ? `Send ${SYNTHETIC_SECRET}` : null),
        hasAttribute: () => false,
        getBoundingClientRect: () => ({ left: 100, top: 220, width: 180, height: 36, right: 280, bottom: 256 }),
        contains: (other) => other === arbitraryButtonEl,
        __style: { display: 'block', visibility: 'visible', pointerEvents: 'auto', opacity: '1', position: 'static', zIndex: 'auto' }
    };

    const page = createMockPage('https://claude.ai/login', async (fn) => {
        const prevWindow = globalThis.window;
        const prevDocument = globalThis.document;
        globalThis.window = {
            innerWidth: 1280,
            innerHeight: 800,
            devicePixelRatio: 1,
            location: { href: 'https://claude.ai/login' },
            getComputedStyle: (el) => el?.__style || { display: 'block', visibility: 'visible', pointerEvents: 'auto', opacity: '1', position: 'static', zIndex: 'auto' }
        };
        globalThis.document = {
            title: 'Log in - Claude',
            readyState: 'complete',
            visibilityState: 'visible',
            hasFocus: () => true,
            activeElement: null,
            querySelector: () => null,
            querySelectorAll: (sel) => {
                if (sel.includes('button')) return [submitInputEl, editableRoleBtn, arbitraryButtonEl];
                return [];
            },
            elementsFromPoint: () => []
        };
        try {
            return fn();
        } finally {
            if (prevWindow === undefined) delete globalThis.window;
            else globalThis.window = prevWindow;
            if (prevDocument === undefined) delete globalThis.document;
            else globalThis.document = prevDocument;
        }
    });

    const ctx = createMockPwContext([page]);
    observer.attachPwContext(ctx);

    // Emit unprefixed synthetic secret across all passive error channels
    const synthErr = new Error(`Unhandled rejection for ${SYNTHETIC_SECRET}`);
    synthErr.name = `CustomErr_${SYNTHETIC_SECRET}`;
    synthErr.stack = `Error: ${SYNTHETIC_SECRET}\n    at handler (https://claude.ai/app.js:12:3)`;
    page.emit('pageerror', synthErr);
    page.emit('console', { type: () => 'error', text: () => `Turnstile widget failed: ${SYNTHETIC_SECRET}` });
    page.emit('requestfailed', {
        url: () => 'https://claude.ai/api/submit',
        method: () => 'POST',
        resourceType: () => 'fetch',
        failure: () => ({ errorText: `Custom failure ${SYNTHETIC_SECRET}` })
    });
    page.emit('response', {
        status: () => 403,
        statusText: () => `Denied ${SYNTHETIC_SECRET}`,
        url: () => 'https://claude.ai/api/submit',
        request: () => ({ method: () => 'POST', resourceType: () => 'fetch' })
    });

    const diagRes = await observer.captureActivePageDiagnostic(ctx);
    assert.equal(diagRes.ok, true);
    assert.equal(submitInputValueAccessed, false, 'input[type=submit].value must NEVER be read');
    assert.equal(editableTextAccessed, false, 'Editable control text must NEVER be read');

    // Verify canonical allowlisted labels and fixed error categories
    assert.deepEqual(
        diagRes.snapshot.interactiveButtons.map((b) => b.label),
        ['input_submit', 'editable_control', 'button']
    );
    const buffers = observer.getRecentBuffers();
    assert.equal(buffers.recentPageErrors.length, 2);
    assert.equal(buffers.recentPageErrors[0].errorName, 'UnknownError');
    assert.equal(buffers.recentPageErrors[0].errorCategory, 'runtime_error');
    assert.equal(buffers.recentPageErrors[1].errorCategory, 'turnstile_challenge_error');
    assert.equal(buffers.recentBrowserNetErrors[0].failureText, 'request_failed');
    assert.equal(buffers.recentBrowserNetErrors[1].statusText, 'Forbidden');

    // Assert zero occurrences of unprefixed synthetic secret anywhere in events, buffers, or snapshot
    const everything = JSON.stringify({ emitted, buffers, snapshot: diagRes.snapshot });
    assert.equal(everything.includes(SYNTHETIC_SECRET), false, 'Unprefixed synthetic secret must never appear in telemetry');
    observer.detach();
});

test('captureActivePageDiagnostic bounds total tab-selection time and concurrency across 16+ hung tabs', async () => {
    const observer = createProfileTelemetryObserver({
        profileId: 'prof-hung-tabs',
        profileName: 'hung-tabs-check'
    });

    // 1. Concurrency check across 10 slow-resolving tabs (must never exceed MAX_FOCUS_PROBE_CONCURRENCY = 4)
    let inFlight = 0;
    let maxInFlight = 0;
    const slowTabs = Array.from({ length: 10 }, (_, i) => createMockPage(
        `https://slow-${i}.example.com/`,
        async () => {
            inFlight += 1;
            if (inFlight > maxInFlight) maxInFlight = inFlight;
            try {
                await new Promise((r) => setTimeout(r, 25));
                return { visibilityState: 'hidden', hasFocus: false };
            } finally {
                inFlight -= 1;
            }
        }
    ));
    const slowCtx = createMockPwContext(slowTabs);
    const slowRes = await observer.captureActivePageDiagnostic(slowCtx, {
        pickPageBudgetMs: 500,
        timeoutMs: 500
    });
    assert.equal(slowRes.ok, true);
    assert.ok(maxInFlight > 1 && maxInFlight <= 4, `Expected focus-probe concurrency in [2..4], observed ${maxInFlight}`);

    // 2. Total time-budget check across 16 permanently hung tabs (must not wait 16 * 1s)
    let hungProbeStarts = 0;
    const hungPages = Array.from({ length: 16 }, (_, i) => createMockPage(
        `https://tab-${i}.example.com/`,
        () => {
            hungProbeStarts += 1;
            return new Promise(() => {});
        }
    ));
    const hungCtx = createMockPwContext(hungPages);

    const t0 = Date.now();
    const res = await observer.captureActivePageDiagnostic(hungCtx, {
        pickPageBudgetMs: 120,
        timeoutMs: 120
    });
    const elapsedMs = Date.now() - t0;

    assert.equal(res.ok, false);
    assert.equal(res.code, 'diagnostic_timeout');
    assert.ok(hungProbeStarts <= 13, `Expected bounded probe count (<= 12 probes + 1 diag), got ${hungProbeStarts}`);
    assert.ok(elapsedMs < 1200, `Expected bounded total selection+eval time (< 1200ms), took ${elapsedMs}ms`);
});

test('createProfileTelemetryObserver enforces per-profile sliding-window emission cap against distinct-pathname request storms', () => {
    let fakeNow = 1_700_000_100_000;
    const emitted = [];
    const observer = createProfileTelemetryObserver({
        profileId: 'prof-storm',
        profileName: 'storm-check',
        emitEvent: (ev) => emitted.push(ev),
        maxRecent: 20,
        burstWindowMs: 15_000,
        maxEmitsPerWindow: 6,
        nowFn: () => fakeNow
    });

    const page = createMockPage('https://claude.ai/login');
    const ctx = createMockPwContext([page]);
    observer.attachPwContext(ctx);

    // Storm 25 errors on 25 DIFFERENT pathnames in the same 15s window
    for (let i = 0; i < 25; i += 1) {
        fakeNow += 100;
        page.emit('response', {
            status: () => 500,
            statusText: () => 'Internal Server Error',
            url: () => `https://claude.ai/api/unique-item/${i}`,
            request: () => ({ method: () => 'GET', resourceType: () => 'fetch' })
        });
    }

    assert.equal(emitted.length, 6, 'Per-profile emission cap must stop distinct-pathname storms at maxEmitsPerWindow');
    assert.equal(observer.getRecentBuffers().recentBrowserNetErrors.length, 20, 'Ring buffer remains capped at maxRecent');
    assert.equal(observer.getAnomalyCounts().rateLimited, 19);

    // Advance past sliding window -> next error emits and reports profileRateSuppressed
    fakeNow += 20_000;
    page.emit('response', {
        status: () => 502,
        statusText: () => 'Bad Gateway',
        url: () => 'https://claude.ai/api/unique-item/after-window',
        request: () => ({ method: () => 'GET', resourceType: () => 'fetch' })
    });
    assert.equal(emitted.length, 7);
    assert.equal(emitted[6].context.profileRateSuppressed, 19);

    observer.detach();
});

test('proxy-relay onAnomaly fires on upstream SOCKS5 non-zero rep and connect failures without leaking credentials', async () => {
    const mockUpstream = await startMockUpstreamSocks5({
        requireAuth: true,
        expectedUser: 'relay-secret-user',
        expectedPass: 'relay-secret-pass',
        replyCodeForTarget: (host) => (host === 'brunhild.challenges.cloudflare.com' ? 0x03 : 0x05)
    });

    const anomalies = [];
    const relay = await startLocalProxyRelay({
        kind: 'socks5',
        host: '127.0.0.1',
        port: mockUpstream.port,
        username: 'relay-secret-user',
        password: 'relay-secret-pass'
    }, {
        blockPrivateTargets: false,
        onAnomaly: (ev) => anomalies.push(ev)
    });

    try {
        const rep3 = await socks5ConnectViaRelay(relay.port, 'brunhild.challenges.cloudflare.com', 443);
        assert.equal(rep3, 0x03);

        const rep5 = await socks5ConnectViaRelay(relay.port, 'claude.ai', 443);
        assert.equal(rep5, 0x05);

        assert.equal(anomalies.length, 2);
        assert.equal(anomalies[0].source, 'proxy-relay');
        assert.equal(anomalies[0].stage, 'connect');
        assert.equal(anomalies[0].reason, 'upstream_socks_rejected');
        assert.equal(anomalies[0].targetHost, 'brunhild.challenges.cloudflare.com');
        assert.equal(anomalies[0].targetPort, 443);
        assert.equal(anomalies[0].repCode, 3);

        assert.equal(anomalies[1].targetHost, 'claude.ai');
        assert.equal(anomalies[1].repCode, 5);

        const serialized = JSON.stringify(anomalies);
        assert.equal(serialized.includes('relay-secret-user'), false);
        assert.equal(serialized.includes('relay-secret-pass'), false);
    } finally {
        relay.close();
        await mockUpstream.close();
    }

    // Closed upstream port -> upstream connect failure anomaly
    const deadSrv = net.createServer();
    await new Promise((resolve) => deadSrv.listen(0, '127.0.0.1', resolve));
    const deadPort = deadSrv.address().port;
    await new Promise((resolve) => deadSrv.close(resolve));

    const connectAnomalies = [];
    const deadRelay = await startLocalProxyRelay({
        kind: 'socks5',
        host: '127.0.0.1',
        port: deadPort,
        username: 'dead-secret-user',
        password: 'dead-secret-pass'
    }, {
        blockPrivateTargets: false,
        onAnomaly: (ev) => connectAnomalies.push(ev)
    });

    try {
        const rep = await socks5ConnectViaRelay(deadRelay.port, 'claude.ai', 443);
        assert.equal(rep, 0x01);
        assert.ok(connectAnomalies.length >= 1);
        assert.equal(connectAnomalies[0].source, 'proxy-relay');
        assert.equal(connectAnomalies[0].targetHost, 'claude.ai');
        assert.equal(connectAnomalies[0].targetPort, 443);
        const s = JSON.stringify(connectAnomalies);
        assert.equal(s.includes('dead-secret-user'), false);
        assert.equal(s.includes('dead-secret-pass'), false);
    } finally {
        deadRelay.close();
    }
});

test('netd-bridge stderr tracker and startProfileNetworkEngine forward anomalies with profileId/profileName and bounded recent netd lines', async () => {
    // 1. Unit test line-buffered netd stderr tracker (40-line cap, chunk splitting, cred scrubbing, anomaly forwarding)
    const netdEvents = [];
    const tracker = createNetdStderrTracker({
        profileId: 'prof-netd-1',
        profileName: 'jp-claude-07',
        proxyKind: 'socks5',
        onNetAnomaly: (ev) => netdEvents.push(ev),
        maxLines: 40
    });

    // Split a single sk5_upstream_fail line across two chunks
    tracker.pushChunk('[INF] [fwd_local] started\n[WRN] [fwd_local] sk5_upstream_fail stage=connect ');
    tracker.pushChunk('reason=socks5_rep target=claude.ai:443 rep=1 elapsed_ms=95 errno=0\n');
    for (let i = 0; i < 45; i += 1) {
        tracker.pushChunk(`[INF] line-${i} socks5://u:secret_pwd_${i}@1.2.3.4:1080\n`);
    }
    tracker.pushChunk('[ERR] [router] upstream timeout target=accounts.google.com:443');
    tracker.flushRemainder();

    const lines = tracker.getRecentNetdLines();
    assert.equal(lines.length, 40, 'Recent netd lines ring buffer must cap at 40');
    assert.equal(JSON.stringify(lines).includes('secret_pwd_'), false, 'Recent netd lines must scrub proxy credentials');

    assert.equal(netdEvents.length, 2);
    assert.equal(netdEvents[0].source, 'netd');
    assert.equal(netdEvents[0].profileId, 'prof-netd-1');
    assert.equal(netdEvents[0].profileName, 'jp-claude-07');
    assert.equal(netdEvents[0].targetHost, 'claude.ai');
    assert.equal(netdEvents[0].repCode, 1);
    assert.equal(netdEvents[1].targetHost, 'accounts.google.com');
    assert.equal(netdEvents[1].reason, 'timeout');

    // 2. Integration with startProfileNetworkEngine (node-relay mode works identically on macOS & Linux)
    const mockUpstream = await startMockUpstreamSocks5({
        requireAuth: false,
        replyCodeForTarget: () => 0x05
    });
    const engineAnomalies = [];
    const engine = await startProfileNetworkEngine(
        'prof-eng-1',
        { kind: 'socks5', host: '127.0.0.1', port: mockUpstream.port },
        { engine: 'node-relay', block_private_targets: false },
        {
            profileName: 'studio-op-1',
            onNetAnomaly: (ev) => engineAnomalies.push(ev)
        }
    );

    try {
        assert.ok(engine);
        assert.equal(typeof engine.getRecentNetdLines, 'function');
        assert.deepEqual(engine.getRecentNetdLines(), []);

        const rep = await socks5ConnectViaRelay(engine.port, 'claude.ai', 443);
        assert.equal(rep, 0x05);
        assert.equal(engineAnomalies.length, 1);
        assert.equal(engineAnomalies[0].source, 'proxy-relay');
        assert.equal(engineAnomalies[0].profileId, 'prof-eng-1');
        assert.equal(engineAnomalies[0].profileName, 'studio-op-1');
        assert.equal(engineAnomalies[0].targetHost, 'claude.ai');
        assert.equal(engineAnomalies[0].repCode, 5);
    } finally {
        await engine.close();
        await mockUpstream.close();
    }
});
