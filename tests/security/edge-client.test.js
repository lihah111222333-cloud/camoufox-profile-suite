import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';

import {
    createEdgeClient,
    extractVerificationCode,
    normalizeTunnelEgress,
    EdgeApiError
} from '../../desktop/edge-client.mjs';

async function withMockServer(handler, run) {
    const server = http.createServer(handler);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${server.address().port}`;
    try {
        return await run(baseUrl);
    } finally {
        server.close();
    }
}

function json(res, status, payload, headers = {}) {
    res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
    res.end(JSON.stringify(payload));
}

test('edge client logs in, caches the token and retries once on 401', async () => {
    let logins = 0;
    await withMockServer(
        (req, res) => {
            if (req.url === '/healthz') return res.end('ok');
            if (req.url === '/api/v1/frontend/auth/login') {
                logins += 1;
                req.resume();
                return req.on('end', () => json(res, 200, { token: `tok${logins}`, user: { username: 'owner' } }));
            }
            if (!String(req.headers.authorization || '').includes('tok2')) return json(res, 401, { error: 'expired' });
            if (req.url.startsWith('/api/v1/frontend/tunnels')) {
                return json(res, 200, {
                    total_count: 1,
                    items: [
                        { sn: 'SN1', status: 'running', relay_ok: true, region: 'JP', scanner_entry: 'socks5h://scanner+SN1:pw@relay.cnetios.cc:11001' }
                    ]
                });
            }
            return json(res, 404, {});
        },
        async (baseUrl) => {
            const client = createEdgeClient({
                baseUrl,
                username: 'u',
                password: 'p',
                tokenFile: `/tmp/edge-test-${process.pid}.token`
            });
            assert.equal((await client.health()).ok, true);
            assert.equal((await client.login()).token, 'tok1');
            const tunnels = await client.tunnels({ limit: 1 });
            assert.equal(tunnels.total, 1, '401 triggers exactly one relogin and then succeeds');
            assert.equal(logins, 2);
        }
    );
});

test('edge SMS messages yield a usable verification code', async () => {
    await withMockServer(
        (req, res) => {
            if (req.url === '/healthz') return res.end('ok');
            if (req.url.startsWith('/api/v1/frontend/auth/login')) {
                req.resume();
                return req.on('end', () => json(res, 200, { token: 'tok' }));
            }
            if (req.url.startsWith('/api/v1/sms/messages')) {
                return json(res, 200, { items: [{ text: 'G-552133 is your Google verification code', created_at: '2026-12-04T11:00:00Z' }] });
            }
            return json(res, 404, {});
        },
        async (baseUrl) => {
            const client = createEdgeClient({ baseUrl, username: 'u', password: 'p', tokenFile: `/tmp/edge-test-${process.pid}.token` });
            const list = await client.smsMessages({ phone: '+201146404150' });
            assert.equal(extractVerificationCode(list.items[0].text), '552133');
        }
    );
});

test('unreachable phone-edge reports a clear error instead of hanging', async () => {
    const client = createEdgeClient({ baseUrl: 'http://127.0.0.1:1', username: 'u', password: 'p', timeoutMs: 1500 });
    const health = await client.health();
    assert.equal(health.ok, false);
    await assert.rejects(() => client.login(), (err) => {
        assert.ok(err instanceof EdgeApiError);
        assert.equal(err.code, 'edge_unreachable');
        return true;
    });
});

test('edge unified error JSON is parsed into kind/hint/retryAfterSec', async () => {
    await withMockServer(
        (req, res) => {
            if (req.url === '/healthz') return res.end('ok');
            if (req.url === '/api/v1/frontend/auth/login') {
                req.resume();
                return req.on('end', () => json(res, 200, { token: 'tok' }));
            }
            if (req.url.startsWith('/api/v1/frontend/tunnels')) {
                return json(
                    res,
                    502,
                    {
                        ok: false,
                        kind: 'upstream',
                        error: 'upstream unreachable',
                        http_status: 502,
                        hint: '本机 netd 隧道没起，先查 journalctl -u phone-edge',
                        retry_after_sec: 10,
                        body_snippet: '...'
                    },
                    { 'X-Edge-Error': 'upstream' }
                );
            }
            return json(res, 404, {});
        },
        async (baseUrl) => {
            const client = createEdgeClient({ baseUrl, username: 'u', password: 'p', tokenFile: `/tmp/edge-test-${process.pid}.token` });
            await assert.rejects(() => client.tunnels(), (err) => {
                assert.ok(err instanceof EdgeApiError);
                assert.equal(err.kind, 'upstream');
                assert.equal(err.hint, '本机 netd 隧道没起，先查 journalctl -u phone-edge');
                assert.equal(err.retryAfterSec, 10);
                assert.equal(err.edgeError, 'upstream');
                return true;
            });
        }
    );
});

test('backend passthrough error keeps original body and X-Edge-Error: backend', async () => {
    await withMockServer(
        (req, res) => {
            if (req.url === '/healthz') return res.end('ok');
            if (req.url === '/api/v1/frontend/auth/login') {
                req.resume();
                return req.on('end', () => json(res, 200, { token: 'tok' }));
            }
            return json(res, 400, { error: 'sns 必填' }, { 'X-Edge-Error': 'backend' });
        },
        async (baseUrl) => {
            const client = createEdgeClient({ baseUrl, username: 'u', password: 'p', tokenFile: `/tmp/edge-test-${process.pid}.token` });
            await assert.rejects(
                () => client.request('/api/v1/frontend/tunnels/batch', { method: 'POST', body: {} }),
                (err) => {
                    assert.ok(err instanceof EdgeApiError);
                    assert.equal(err.kind, 'backend');
                    assert.equal(err.message, 'sns 必填');
                    assert.equal(err.status, 400);
                    return true;
                }
            );
        }
    );
});

test('tunnel egress normalization uses scanner_entry instead of host/port', () => {
    assert.deepEqual(
        normalizeTunnelEgress({ sn: 'A', region: 'US', scanner_entry: 'socks5h://scanner+A:pw@relay.cnetios.cc:11001' }),
        {
            kind: 'socks5',
            host: 'relay.cnetios.cc',
            port: 11001,
            username: 'scanner+A',
            password: 'pw',
            sn: 'A',
            region: 'US',
            entry: 'socks5h://scanner+A:pw@relay.cnetios.cc:11001'
        }
    );
    assert.equal(normalizeTunnelEgress({ sn: 'B' }), null, 'a tunnel without scanner_entry is not a proxy');
    // host/port 字段不再自己拼
    assert.equal(normalizeTunnelEgress({ sn: 'C', host: 'h', port: 1, egress_host: '1.1.1.1', egress_port: 1080 }), null);
    // http 入口仍识别 kind
    assert.equal(normalizeTunnelEgress({ sn: 'D', scanner_entry: 'http://u:p@relay.cnetios.cc:8080' }).kind, 'http');
});

test('verification code extraction prefers the Google G- format', () => {
    assert.equal(extractVerificationCode('G-123456 is your code'), '123456');
    assert.equal(extractVerificationCode('Your code is 445566'), '445566');
    assert.equal(extractVerificationCode('no digits here'), null);
    assert.equal(extractVerificationCode('order 1234567890'), null);
});
