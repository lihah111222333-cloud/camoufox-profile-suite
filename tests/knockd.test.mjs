import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
    createKnockServer,
    buildKnockPacket,
    loadOrCreateKnockConfig,
    rotateKnockConfig,
    applyNftIpBlock,
    encodeKnockToken,
    normalizeAndValidateIp
} from '../cloud-server/knockd.mjs';
import {
    sendKnockSequence,
    decodeKnockToken,
    parseArgs,
    resolveClientOptions
} from '../scripts/knock-client.mjs';

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function sendRawUdp(port, payload, host = '127.0.0.1') {
    const sock = dgram.createSocket('udp4');
    let replyReceived = false;
    sock.on('message', () => {
        replyReceived = true;
    });
    const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
    await new Promise((resolve, reject) => {
        sock.send(buf, port, host, (err) => {
            if (err) reject(err);
            else resolve();
        });
    });
    await sleep(30);
    await new Promise((resolve) => sock.close(() => resolve()));
    return { replyReceived };
}

async function waitFor(predicate, timeoutMs = 1500, intervalMs = 15) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (predicate()) return true;
        await sleep(intervalMs);
    }
    return predicate();
}

test('valid 3-step sequence within 5s triggers onAllowIp cleanly and sends zero UDP replies', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    const allowed = [];
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        windowMs: 5000,
        allowTtlSec: 1200,
        onAllowIp: (ip, ttlSec, meta) => {
            allowed.push({ ip, ttlSec, meta });
        }
    });

    await server.start();
    try {
        const [p1, p2, p3] = server.ports;
        assert.equal(new Set([p1, p2, p3]).size, 3);

        const r1 = await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret }));
        const r2 = await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret }));
        const r3 = await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret }));

        assert.equal(r1.replyReceived, false, 'step 1 must be 100% silent');
        assert.equal(r2.replyReceived, false, 'step 2 must be 100% silent');
        assert.equal(r3.replyReceived, false, 'step 3 must be 100% silent');

        const matched = await waitFor(() => allowed.length === 1);
        assert.equal(matched, true, 'onAllowIp should have been triggered');
        assert.equal(allowed[0].ip, '127.0.0.1');
        assert.equal(allowed[0].ttlSec, 1200);
        assert.equal(allowed[0].meta.family, 'ipv4');
        assert.equal(allowed[0].meta.setName, 'knock_allow4');

        const listed = server.listAllowedIps();
        assert.equal(listed.length, 1);
        assert.equal(listed[0].ip, '127.0.0.1');
        assert.equal(listed[0].ttlSec, 1200);
    } finally {
        await server.stop();
    }
});

test('out-of-order ports (p1 -> p3 -> p2) are rejected and reset in-progress state', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    const allowed = [];
    const events = [];
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        windowMs: 5000,
        onAllowIp: (ip, ttlSec) => allowed.push({ ip, ttlSec }),
        onEvent: (ev) => events.push(ev)
    });

    await server.start();
    try {
        const [p1, p2, p3] = server.ports;

        // Send step 1 to p1, then step 3 to p3 (out of order), then step 2 to p2, then step 3 to p3
        await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret }));
        await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret }));
        await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret }));
        await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret }));

        await sleep(80);
        assert.equal(allowed.length, 0, 'out-of-order sequence must never allow IP');
        assert.ok(events.some((e) => e.type === 'reject' && e.reason === 'out_of_order'));
        assert.equal(server._getStats().trackedIps, 0, 'state should be reset after invalid order');

        // A clean fresh 1 -> 2 -> 3 sequence afterwards should succeed
        await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret }));
        await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret }));
        await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret }));

        const matched = await waitFor(() => allowed.length === 1);
        assert.equal(matched, true, 'subsequent valid knock after reset should succeed');
    } finally {
        await server.stop();
    }
});

test('wrong HMAC / wrong secret is rejected silently and clears state', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    const wrongSecret = crypto.randomBytes(32).toString('hex');
    const allowed = [];
    const events = [];
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        windowMs: 5000,
        onAllowIp: (ip, ttlSec) => allowed.push({ ip, ttlSec }),
        onEvent: (ev) => events.push(ev)
    });

    await server.start();
    try {
        const [p1, p2, p3] = server.ports;

        // Valid step 1, then invalid HMAC on step 2 -> should reset state
        await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret }));
        const badReply = await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret: wrongSecret }));
        assert.equal(badReply.replyReceived, false, 'invalid HMAC must remain silent');

        // Even valid step 2 + step 3 now fails because step 1 state was cleared
        await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret }));
        await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret }));

        // Also send garbage / oversized packets
        const garbageReply = await sendRawUdp(p1, 'garbage-probe-packet');
        const oversizedReply = await sendRawUdp(p1, 'A'.repeat(300));
        assert.equal(garbageReply.replyReceived, false);
        assert.equal(oversizedReply.replyReceived, false);

        await sleep(80);
        assert.equal(allowed.length, 0);
        assert.ok(events.some((e) => e.type === 'reject' && e.reason === 'hmac'));
        assert.ok(events.some((e) => e.type === 'reject' && e.reason === 'size'));
    } finally {
        await server.stop();
    }
});

test('timestamps within default ±60s clockSkewMs are accepted while >60s stale/future timestamps are rejected', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    const allowed = [];
    const events = [];
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        windowMs: 5000,
        onAllowIp: (ip, ttlSec) => allowed.push({ ip, ttlSec }),
        onEvent: (ev) => events.push(ev)
    });

    await server.start();
    try {
        const [p1, p2, p3] = server.ports;

        // Beyond ±60s clockSkewMs must be rejected
        const staleTs = Date.now() - 62_000;
        const futureTs = Date.now() + 62_000;

        await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: staleTs }));
        await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret }));
        await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret }));

        await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: futureTs }));
        await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret }));
        await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret }));

        await sleep(80);
        assert.equal(allowed.length, 0);
        const skewRejects = events.filter((e) => e.type === 'reject' && e.reason === 'timestamp_skew');
        assert.equal(skewRejects.length, 2);

        // Within ±60s clockSkewMs (e.g. -55s and +55s) must succeed when 3 steps arrive within 5s windowMs
        const skewedPast = Date.now() - 55_000;
        await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: skewedPast }));
        await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret, timestampMs: skewedPast + 50 }));
        await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret, timestampMs: skewedPast + 100 }));
        assert.equal(await waitFor(() => allowed.length === 1), true, '-55s clock skew should be accepted');

        const skewedFuture = Date.now() + 55_000;
        const f1 = buildKnockPacket({ step: 1, port: p1, secret, timestampMs: skewedFuture });
        const f2 = buildKnockPacket({ step: 2, port: p2, secret, timestampMs: skewedFuture + 50 });
        const f3 = buildKnockPacket({ step: 3, port: p3, secret, timestampMs: skewedFuture + 100 });
        await sendRawUdp(p1, f1);
        await sendRawUdp(p2, f2);
        await sendRawUdp(p3, f3);
        assert.equal(await waitFor(() => allowed.length === 2), true, '+55s clock skew should be accepted');

        // Replaying the +55s skewed packet must still be rejected as replay
        await sendRawUdp(p1, f1);
        await sleep(50);
        assert.ok(events.some((e) => e.type === 'reject' && e.reason === 'replay'));
    } finally {
        await server.stop();
    }
});

test('custom clockSkewMs override enforces tighter timestamp skew bound', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    const allowed = [];
    const events = [];
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        windowMs: 5000,
        clockSkewMs: 5000,
        onAllowIp: (ip, ttlSec) => allowed.push({ ip, ttlSec }),
        onEvent: (ev) => events.push(ev)
    });

    await server.start();
    try {
        const [p1, p2, p3] = server.ports;
        await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: Date.now() - 6000 }));
        await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret }));
        await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret }));
        await sleep(80);
        assert.equal(allowed.length, 0);
        assert.equal(events.filter((e) => e.type === 'reject' && e.reason === 'timestamp_skew').length, 1);
    } finally {
        await server.stop();
    }
});

test('sequence exceeding windowMs (150ms window with 250ms delay) is rejected', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    const allowed = [];
    const events = [];
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        windowMs: 150,
        onAllowIp: (ip, ttlSec) => allowed.push({ ip, ttlSec }),
        onEvent: (ev) => events.push(ev)
    });

    await server.start();
    try {
        const [p1, p2, p3] = server.ports;

        await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret }));
        await sleep(250);
        await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret }));
        await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret }));

        await sleep(80);
        assert.equal(allowed.length, 0, 'slow sequence exceeding windowMs must be rejected');
        assert.ok(
            events.some((e) => e.type === 'reject' && (e.reason === 'window_expired' || e.reason === 'out_of_order'))
        );
    } finally {
        await server.stop();
    }
});

test('replaying the exact same step packet / nonce is rejected', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    const allowed = [];
    const events = [];
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        windowMs: 5000,
        onAllowIp: (ip, ttlSec) => allowed.push({ ip, ttlSec }),
        onEvent: (ev) => events.push(ev)
    });

    await server.start();
    try {
        const [p1, p2, p3] = server.ports;
        const pkt1 = buildKnockPacket({ step: 1, port: p1, secret });
        const pkt2 = buildKnockPacket({ step: 2, port: p2, secret });
        const pkt3 = buildKnockPacket({ step: 3, port: p3, secret });

        // First full sequence succeeds
        await sendRawUdp(p1, pkt1);
        await sendRawUdp(p2, pkt2);
        await sendRawUdp(p3, pkt3);
        const firstAllowed = await waitFor(() => allowed.length === 1);
        assert.equal(firstAllowed, true);

        // Replaying the exact captured packets must be rejected
        await sendRawUdp(p1, pkt1);
        await sendRawUdp(p2, pkt2);
        await sendRawUdp(p3, pkt3);

        await sleep(80);
        assert.equal(allowed.length, 1, 'replayed sequence must not trigger allowIp again');
        const replayRejects = events.filter((e) => e.type === 'reject' && e.reason === 'replay');
        assert.ok(replayRejects.length >= 3, 'all replayed nonces should be rejected as replay');
    } finally {
        await server.stop();
    }
});

test('scripts/knock-client.mjs sendKnockSequence works end-to-end against real UDP server', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    const allowed = [];
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        windowMs: 5000,
        allowTtlSec: 600,
        onAllowIp: (ip, ttlSec) => allowed.push({ ip, ttlSec })
    });

    await server.start();
    try {
        const token = encodeKnockToken({
            host: '127.0.0.1',
            ports: server.ports,
            secret,
            url: 'https://127.0.0.1:8443'
        });

        const decoded = decodeKnockToken(token);
        assert.equal(decoded.host, '127.0.0.1');
        assert.deepEqual(decoded.ports, server.ports);
        assert.equal(decoded.secret, secret);
        assert.equal(decoded.url, 'https://127.0.0.1:8443');

        const cliOpts = resolveClientOptions(parseArgs(['--token', token, '--delay', '25', '--open', '--no-browser']));
        assert.equal(cliOpts.host, '127.0.0.1');
        assert.deepEqual(cliOpts.ports, server.ports);
        assert.equal(cliOpts.targetPort, 8443);

        const res = await sendKnockSequence({
            host: cliOpts.host,
            ports: cliOpts.ports,
            secret: cliOpts.secret,
            delayMs: cliOpts.delayMs
        });
        assert.equal(res.ok, true);
        assert.equal(res.protocol, 'tcp');
        assert.equal(res.sent.length, 3);
        assert.ok(res.elapsedMs < 5000);

        const matched = await waitFor(() => allowed.length === 1);
        assert.equal(matched, true, 'knock-client end-to-end TCP sequence should trigger onAllowIp');
        assert.equal(allowed[0].ip, '127.0.0.1');
        assert.equal(allowed[0].ttlSec, 600);
    } finally {
        await server.stop();
    }
});

test('TCP-only knock server accepts 3-step TCP sequence with zero reply bytes and rejects replay', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    const allowed = [];
    const events = [];
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        protocol: 'tcp',
        windowMs: 5000,
        allowTtlSec: 900,
        onAllowIp: (ip, ttlSec, meta) => allowed.push({ ip, ttlSec, meta }),
        onEvent: (ev) => events.push(ev)
    });

    await server.start();
    try {
        const res = await sendKnockSequence({
            host: '127.0.0.1',
            ports: server.ports,
            secret,
            delayMs: 20,
            protocol: 'tcp'
        });
        assert.equal(res.ok, true);
        assert.equal(res.protocol, 'tcp');

        const matched = await waitFor(() => allowed.length === 1);
        assert.equal(matched, true);
        assert.equal(allowed[0].ip, '127.0.0.1');
        assert.equal(allowed[0].meta.transport, 'tcp');
        assert.equal(allowed[0].ttlSec, 900);

        // Verify UDP fallback still works when a server only listens on UDP
        const udpAllowed = [];
        const udpOnly = createKnockServer({
            bindHost: '127.0.0.1',
            ports: [0, 0, 0],
            secret,
            protocol: 'udp',
            windowMs: 5000,
            onAllowIp: (ip, ttlSec, meta) => udpAllowed.push({ ip, ttlSec, meta })
        });
        await udpOnly.start();
        try {
            const fallbackRes = await sendKnockSequence({
                host: '127.0.0.1',
                ports: udpOnly.ports,
                secret,
                delayMs: 20,
                protocol: 'auto'
            });
            assert.equal(fallbackRes.ok, true);
            assert.equal(fallbackRes.protocol, 'udp');
            assert.equal(await waitFor(() => udpAllowed.length === 1), true);
            assert.equal(udpAllowed[0].meta.transport, 'udp');
        } finally {
            await udpOnly.stop();
        }
    } finally {
        await server.stop();
    }
});

test('allowIp / revokeIp reject invalid or injection IP strings safely and construct safe nft args', async () => {
    const execCalls = [];
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret: crypto.randomBytes(32).toString('hex'),
        execFileFn: async (bin, args) => {
            execCalls.push({ bin, args });
            return { stdout: '', stderr: '' };
        }
    });

    const maliciousInputs = [
        '1.2.3.4; rm -rf /',
        '1.2.3.4 } ; flush ruleset ; {',
        '1.2.3.4\n2.3.4.5',
        'not-an-ip',
        '',
        '256.1.1.1',
        '127.0.0.1 timeout 999999s',
        null,
        undefined
    ];

    for (const bad of maliciousInputs) {
        await assert.rejects(() => server.allowIp(bad, 3600), /Invalid IP address/);
        await assert.rejects(() => server.revokeIp(bad), /Invalid IP address/);
    }
    assert.equal(execCalls.length, 0, 'nft must never be invoked for invalid IPs');

    // Invalid TTL rejected
    await assert.rejects(() => server.allowIp('203.0.113.10', 1), /Invalid allowTtlSec/);
    await assert.rejects(() => server.allowIp('203.0.113.10', 999999), /Invalid allowTtlSec/);

    // Valid IPv4 (including IPv4-mapped IPv6 unwrap) & IPv6 invoke nft with exact expected args
    await server.allowIp('::ffff:203.0.113.10', 1800);
    assert.equal(execCalls.length, 1);
    assert.equal(execCalls[0].bin, 'nft');
    assert.deepEqual(execCalls[0].args, [
        'add',
        'element',
        'inet',
        'tp5_guard',
        'knock_allow4',
        '{ 203.0.113.10 timeout 1800s }'
    ]);

    await server.allowIp('2001:db8::1', 600);
    assert.equal(execCalls.length, 2);
    assert.deepEqual(execCalls[1].args, [
        'add',
        'element',
        'inet',
        'tp5_guard',
        'knock_allow6',
        '{ 2001:db8::1 timeout 600s }'
    ]);

    await server.revokeIp('203.0.113.10');
    assert.equal(execCalls.length, 3);
    assert.deepEqual(execCalls[2].args, [
        'delete',
        'element',
        'inet',
        'tp5_guard',
        'knock_allow4',
        '{ 203.0.113.10 }'
    ]);

    assert.equal(normalizeAndValidateIp('1.2.3.4; whoami'), null);
});

test('allowIp refreshes existing nftables element when nft add returns File exists', async () => {
    const execCalls = [];
    let failFirstAdd = true;
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret: crypto.randomBytes(32).toString('hex'),
        execFileFn: async (bin, args) => {
            execCalls.push({ bin, args });
            if (args[0] === 'add' && failFirstAdd) {
                failFirstAdd = false;
                const err = new Error('Command failed: nft add element');
                err.stderr = 'Error: Could not process rule: File exists\n';
                throw err;
            }
            return { stdout: '', stderr: '' };
        }
    });

    const entry = await server.allowIp('198.51.100.7', 3600);
    assert.equal(entry.ip, '198.51.100.7');
    assert.equal(entry.ttlSec, 3600);
    assert.equal(execCalls.length, 3);
    assert.deepEqual(execCalls[0].args, [
        'add',
        'element',
        'inet',
        'tp5_guard',
        'knock_allow4',
        '{ 198.51.100.7 timeout 3600s }'
    ]);
    assert.deepEqual(execCalls[1].args, [
        'delete',
        'element',
        'inet',
        'tp5_guard',
        'knock_allow4',
        '{ 198.51.100.7 }'
    ]);
    assert.deepEqual(execCalls[2].args, [
        'add',
        'element',
        'inet',
        'tp5_guard',
        'knock_allow4',
        '{ 198.51.100.7 timeout 3600s }'
    ]);

    // Non-File-exists errors still propagate cleanly
    const failingServer = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret: crypto.randomBytes(32).toString('hex'),
        execFileFn: async () => {
            const err = new Error('permission denied');
            err.stderr = 'Error: Operation not permitted\n';
            throw err;
        }
    });
    await assert.rejects(() => failingServer.allowIp('198.51.100.8', 3600), /permission denied/);
});

test('loadOrCreateKnockConfig auto-generates 0600 config with 3 distinct high ports and 256-bit secret', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'knockd-cfg-test-'));
    try {
        const cfgPath = path.join(tmpDir, 'data', 'knock-config.json');
        const first = loadOrCreateKnockConfig(cfgPath);
        assert.equal(first.created, true);
        assert.equal(first.config.ports.length, 3);
        assert.equal(new Set(first.config.ports).size, 3);
        for (const p of first.config.ports) {
            assert.ok(p >= 30000 && p <= 60000, `port ${p} should be in 30000..60000`);
        }
        assert.equal(first.config.secret.length, 64);
        assert.equal(first.config.windowMs, 30_000);
        assert.equal(first.config.clockSkewMs, 60_000);
        assert.equal(first.config.allowTtlSec, 3600);
        assert.equal(first.config.targetPort, 8443);
        assert.equal(first.config.nftTable, 'inet tp5_guard');
        assert.equal(first.config.nftSet4, 'knock_allow4');
        assert.equal(first.config.nftSet6, 'knock_allow6');

        const stat = fs.statSync(cfgPath);
        assert.equal(stat.mode & 0o777, 0o600, 'knock-config.json must have 0600 permissions');

        const second = loadOrCreateKnockConfig(cfgPath);
        assert.equal(second.created, false);
        assert.deepEqual(second.config, first.config);

        const rotated = rotateKnockConfig(cfgPath);
        assert.equal(rotated.config.ports.length, 3);
        assert.ok(rotated.config.ports.every((p) => !first.config.ports.includes(p)), 'rotated ports must differ from previous ports');
        assert.notEqual(rotated.config.secret, first.config.secret);
        assert.equal(rotated.config.secret.length, 64);
        assert.equal(fs.statSync(cfgPath).mode & 0o777, 0o600);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('rotateKnockConfig keeps the previous generation valid during the grace window, then rejects it', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'knockd-rotate-grace-'));
    const cfgPath = path.join(tmpDir, 'knock-config.json');
    const original = loadOrCreateKnockConfig(cfgPath).config;
    const graceMs = 1500;
    const rotated = rotateKnockConfig(cfgPath, { graceMs });
    try {
        assert.deepEqual(rotated.config.previous.ports, original.ports);
        assert.equal(rotated.config.previous.secret, original.secret);
        assert.ok(rotated.config.previous.expiresAt > Date.now(), 'previous generation must carry a future expiry');
        assert.ok(rotated.config.ports.every((p) => !original.ports.includes(p)));

        const reloaded = loadOrCreateKnockConfig(cfgPath).config;
        assert.deepEqual(reloaded.previous.ports, original.ports, 'previous generation must survive daemon restart during grace');
        assert.equal(reloaded.previous.secret, original.secret);

        const allowed = [];
        const rejected = [];
        const server = createKnockServer({
            configPath: cfgPath,
            bindHost: '127.0.0.1',
            protocol: 'udp',
            onAllowIp: async (ip) => { allowed.push(ip); },
            onEvent: (ev) => {
                if (ev.type === 'reject') rejected.push(ev);
            }
        });
        await server.start();
        try {
            assert.equal(server.ports.length, 3);
            assert.equal(server.activePorts.length, 6, 'daemon must listen on current + grace-previous ports');

            await sendKnockSequence({
                host: '127.0.0.1',
                ports: original.ports,
                secret: original.secret,
                delayMs: 10,
                protocol: 'udp'
            });
            await waitFor(() => allowed.length === 1, 1500);
            assert.equal(allowed.length, 1, 'old installed-app token must keep working during grace');

            await sendKnockSequence({
                host: '127.0.0.1',
                ports: rotated.config.ports,
                secret: rotated.config.secret,
                delayMs: 10,
                protocol: 'udp'
            });
            await waitFor(() => allowed.length === 2, 1500);
            assert.equal(allowed.length, 2, 'new token must work immediately after rotation');

            await sleep(graceMs + 300);
            await sendKnockSequence({
                host: '127.0.0.1',
                ports: original.ports,
                secret: original.secret,
                delayMs: 10,
                protocol: 'udp'
            });
            await sleep(120);
            assert.equal(allowed.length, 2, 'expired previous generation must no longer be accepted');
            assert.ok(rejected.some((r) => r.reason === 'generation_expired'), 'expired grace packets must be logged as generation_expired');
        } finally {
            await server.stop();
        }
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('knockd rejects valid knocks from blacklisted IPs and applyNftIpBlock updates nftables allow/block sets', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    const allowed = [];
    const rejected = [];
    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        onAllowIp: async (ip) => { allowed.push(ip); },
        onEvent: (ev) => {
            if (ev.type === 'reject') rejected.push(ev);
        }
    });
    await server.start();
    try {
        await server.blockIp('127.0.0.1');
        assert.equal(server.isIpBlocked('127.0.0.1'), true);
        await sendKnockSequence({
            host: '127.0.0.1',
            ports: server.ports,
            secret,
            delayMs: 15
        });
        await sleep(60);
        assert.equal(allowed.length, 0, 'blacklisted IP must never be granted allowIp');
        assert.ok(rejected.some((r) => r.reason === 'blacklisted'));

        await server.unblockIp('127.0.0.1');
        assert.equal(server.isIpBlocked('127.0.0.1'), false);
        await sendKnockSequence({
            host: '127.0.0.1',
            ports: server.ports,
            secret,
            delayMs: 15
        });
        await waitFor(() => allowed.length === 1, 1500);
        assert.equal(allowed[0], '127.0.0.1');
    } finally {
        await server.stop();
    }

    const nftCalls = [];
    const banRes = await applyNftIpBlock({
        ip: '203.0.113.88',
        action: 'ban',
        config: {
            nftTable: 'inet camoufox_guard',
            nftSet4: 'knock_allow4',
            nftSet6: 'knock_allow6',
            nftBlockSet4: 'ip_block4',
            nftBlockSet6: 'ip_block6'
        },
        execFileFn: async (bin, args) => {
            nftCalls.push({ bin, args });
        }
    });
    assert.equal(banRes.evictedFromAllow, true);
    assert.equal(banRes.addedToBlock, true);
    assert.deepEqual(nftCalls[0].args, ['delete', 'element', 'inet', 'camoufox_guard', 'knock_allow4', '{ 203.0.113.88 }']);
    assert.deepEqual(nftCalls[1].args, ['add', 'element', 'inet', 'camoufox_guard', 'ip_block4', '{ 203.0.113.88 }']);
    await assert.rejects(() => applyNftIpBlock({ ip: '127.0.0.1', action: 'ban' }), /Refusing to block loopback/);
});
