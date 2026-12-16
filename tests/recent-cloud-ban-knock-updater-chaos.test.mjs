import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import WebSocket from 'ws';

// Enforce 100% offline isolation before importing any production modules
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_TELEMETRY_DISABLED = '1';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const SUITE_TMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-ban-knock-upd-chaos-'));
const CLIENT_STATE_TMP = path.join(SUITE_TMP_ROOT, 'cloud-client-state');
fs.mkdirSync(CLIENT_STATE_TMP, { recursive: true, mode: 0o700 });
process.env.CAMOUFOX_CLOUD_CLIENT_STATE_DIR = CLIENT_STATE_TMP;

import {
    createCloudDb,
    normalizeClientIp
} from '../ops/cloud-server/auth-db.mjs';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';
import {
    MAX_PACKET_BYTES,
    applyNftIpBlock,
    buildKnockPacket,
    computeKnockHmac,
    createKnockServer,
    encodeKnockToken,
    generateRandomPorts,
    loadOrCreateKnockConfig,
    normalizeAndValidateIp,
    rotateKnockConfig,
    validateNftIdentifiers
} from '../ops/cloud-server/knockd.mjs';
import {
    decodeKnockToken,
    sendKnockSequence
} from '../ops/scripts/knock-client.mjs';
import {
    compareSemver,
    createDesktopAppUpdater
} from '../fingerprint/desktop/app-updater.mjs';
import { detectNetdAvailability } from '../fingerprint/desktop/netd-bridge.mjs';

const clientServerMod = await import('../fingerprint/desktop/cloud-client-server.mjs');

after(() => {
    try {
        clientServerMod.clientTelemetry?.dispose?.();
    } catch {}
    try {
        fs.rmSync(SUITE_TMP_ROOT, { recursive: true, force: true });
    } catch {}
});

function makeCaseTmpDir(prefix) {
    return fs.mkdtempSync(path.join(SUITE_TMP_ROOT, `${prefix}-`));
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeoutMs = 2000, intervalMs = 15) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (await predicate()) return true;
        await sleep(intervalMs);
    }
    return Boolean(await predicate());
}

function sha256Hex(buf) {
    return crypto.createHash('sha256').update(buf).digest('hex');
}

function buildPatchTarGz(filesMap) {
    const tmp = makeCaseTmpDir('patch-tar');
    try {
        for (const [rel, content] of Object.entries(filesMap)) {
            const abs = path.join(tmp, rel);
            fs.mkdirSync(path.dirname(abs), { recursive: true });
            if (Buffer.isBuffer(content)) {
                fs.writeFileSync(abs, content);
            } else {
                fs.writeFileSync(abs, String(content), 'utf8');
            }
        }
        const topEntries = Array.from(new Set(Object.keys(filesMap).map((f) => f.split('/')[0])));
        const tarPath = path.join(tmp, 'patch.tar.gz');
        execFileSync('tar', ['-czf', tarPath, '-C', tmp, ...topEntries], {
            env: { ...process.env, COPYFILE_DISABLE: '1' },
            stdio: 'pipe'
        });
        return fs.readFileSync(tarPath);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
}

async function sendRawUdp(port, payload, host = '127.0.0.1') {
    const sock = dgram.createSocket('udp4');
    let replyBytes = 0;
    sock.on('message', (msg) => {
        replyBytes += msg.length || 1;
    });
    const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
    await new Promise((resolve, reject) => {
        sock.send(buf, port, host, (err) => (err ? reject(err) : resolve()));
    });
    await sleep(20);
    await new Promise((resolve) => sock.close(() => resolve()));
    return { replyBytes };
}

function rawHttpRequest({ port, host = '127.0.0.1', method = 'GET', rawPath = '/', headers = {}, body = null }) {
    return new Promise((resolve, reject) => {
        const req = http.request(
            {
                host,
                port,
                method,
                path: rawPath,
                headers
            },
            (res) => {
                const chunks = [];
                res.on('data', (c) => chunks.push(c));
                res.on('end', () => {
                    const buf = Buffer.concat(chunks);
                    let json = null;
                    try {
                        json = JSON.parse(buf.toString('utf8'));
                    } catch {}
                    resolve({
                        status: res.statusCode || 0,
                        headers: res.headers,
                        buf,
                        text: buf.toString('utf8'),
                        json
                    });
                });
            }
        );
        req.on('error', reject);
        if (body !== null && body !== undefined) {
            req.write(Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8'));
        }
        req.end();
    });
}

function createNoopStreamManager(overrides = {}) {
    return {
        listSessions: () => [],
        getSession: () => null,
        hasPendingStarts: () => false,
        registerWsClient: () => true,
        disconnectUserSockets: () => {},
        startStreamSession: async () => null,
        stopStreamSession: async () => ({ stopped: true }),
        terminateUserSessions: async () => [],
        shutdownAll: async () => {},
        ...overrides
    };
}

// ============================================================================
// Suite 1: auth-db.mjs IP canonicalization, self-ban guards, concurrent races & dirty DB recovery
// ============================================================================

test('Chaos 1 [auth-db + knockd]: IPv4 / RFC-5952 IPv6 / hex IPv4-mapped canonicalization, loopback invariants & injection rejection', () => {
    const canonicalPairs = [
        ['203.0.113.42', { ip: '203.0.113.42', family: 4, isLoopback: false }],
        ['  203.0.113.42  ', { ip: '203.0.113.42', family: 4, isLoopback: false }],
        ['::ffff:203.0.113.42', { ip: '203.0.113.42', family: 4, isLoopback: false }],
        ['::FFFF:203.0.113.42', { ip: '203.0.113.42', family: 4, isLoopback: false }],
        // Hex & expanded IPv4-mapped IPv6 forms (203.0.113.42 === 0xcb00:0x712a)
        ['::ffff:cb00:712a', { ip: '203.0.113.42', family: 4, isLoopback: false }],
        ['0:0:0:0:0:ffff:203.0.113.42', { ip: '203.0.113.42', family: 4, isLoopback: false }],
        ['0000:0000:0000:0000:0000:FFFF:CB00:712A', { ip: '203.0.113.42', family: 4, isLoopback: false }],
        // Expanded & uppercase IPv6 collapse to identical RFC-5952 lowercase form
        ['2001:db8::1', { ip: '2001:db8::1', family: 6, isLoopback: false }],
        ['2001:0DB8:0000:0000:0000:0000:0000:0001', { ip: '2001:db8::1', family: 6, isLoopback: false }],
        ['2001:0db8:0:0::1', { ip: '2001:db8::1', family: 6, isLoopback: false }],
        ['fe80::1%eth0', { ip: 'fe80::1', family: 6, isLoopback: false }],
        ['FE80:0000::0001%en0.1', { ip: 'fe80::1', family: 6, isLoopback: false }]
    ];

    for (const [input, expected] of canonicalPairs) {
        const c = normalizeClientIp(input);
        assert.deepEqual(c, expected, `normalizeClientIp mismatch for ${input}`);
        const k = normalizeAndValidateIp(input);
        assert.deepEqual(k, { ip: expected.ip, family: expected.family }, `normalizeAndValidateIp mismatch for ${input}`);
    }

    // All IPv4, IPv6, expanded IPv6, and hex/dotted IPv4-mapped loopback forms MUST flag isLoopback=true
    const loopbackForms = [
        '127.0.0.1',
        '127.0.0.2',
        '127.255.255.254',
        '::1',
        '::0001',
        '0:0:0:0:0:0:0:1',
        '0000:0000:0000:0000:0000:0000:0000:0001',
        '::ffff:127.0.0.1',
        '::ffff:127.8.9.10',
        '::ffff:7f00:1',
        '::ffff:7f00:0001',
        '0:0:0:0:0:ffff:127.0.0.1',
        '0:0:0:0:0:ffff:7f00:1'
    ];
    for (const lb of loopbackForms) {
        const parsed = normalizeClientIp(lb);
        assert.ok(parsed, `Expected loopback variant ${lb} to parse`);
        assert.equal(parsed.isLoopback, true, `Loopback guard bypassed by ${lb} -> ${JSON.stringify(parsed)}`);
    }

    // Malicious shell / SQL / header / Zone-ID injection strings MUST strictly return null
    const maliciousInputs = [
        null,
        undefined,
        12345,
        {},
        '',
        '   ',
        'unknown',
        '999.999.999.999',
        '203.0.113.1; rm -rf /',
        '203.0.113.1\n127.0.0.1',
        '203.0.113.1\r\nX-Injected: 1',
        '203.0.113.1\0',
        '$(whoami)',
        '`id`',
        '2001:db8::1; nft flush ruleset',
        'fe80::1%eth0;rm -rf /',
        'fe80::1%',
        '%eth0',
        '[2001:db8::1]',
        '203.0.113.1:8080',
        `2001:${'0db8:'.repeat(20)}1`
    ];
    for (const bad of maliciousInputs) {
        assert.equal(normalizeClientIp(bad), null, `Expected normalizeClientIp(${String(bad)}) === null`);
        assert.equal(normalizeAndValidateIp(bad), null, `Expected normalizeAndValidateIp(${String(bad)}) === null`);
    }
});

test('Chaos 2 [auth-db]: Owner & secondary Admin self-ban/self-disable/self-delete protection, concurrent ban/unban race & stale token attribution retention', async () => {
    const tmpDir = makeCaseTmpDir('auth-db-race');
    const dbPath = path.join(tmpDir, 'auth.sqlite');
    const cloudDb = createCloudDb(dbPath);
    try {
        const boot = cloudDb.bootstrapAdmin({ username: 'owneradmin01', password: 'OwnerPassword#2026' });
        const owner = cloudDb.getUserById(boot.user.id);

        const subAdmin = await cloudDb.createUser({
            username: 'sub_admin_01',
            password: 'AdminPassword#2026',
            role: 'admin',
            actor: owner
        });
        const member = await cloudDb.createUser({
            username: 'worker_vn_01',
            password: 'MemberPassword#2026',
            role: 'member',
            actor: subAdmin
        });

        // 1) Owner cannot be banned, disabled, downgraded, or deleted by anyone (including self or subAdmin)
        await assert.rejects(
            () => cloudDb.updateUser(owner.id, { banned: true }, { actor: owner }),
            (err) => err?.status === 400
        );
        await assert.rejects(
            () => cloudDb.updateUser(owner.id, { banned: true }, { actor: subAdmin }),
            (err) => err?.status === 403
        );
        assert.throws(
            () => cloudDb.deleteUser(owner.id, { actor: owner }),
            (err) => err?.status === 400
        );

        // 2) Secondary admin CANNOT self-ban, self-disable, self-downgrade, or self-delete
        await assert.rejects(
            () => cloudDb.updateUser(subAdmin.id, { banned: true, banReason: 'oops self ban' }, { actor: subAdmin }),
            (err) => err?.status === 400
        );
        await assert.rejects(
            () => cloudDb.updateUser(subAdmin.id, { disabled: true }, { actor: subAdmin }),
            (err) => err?.status === 400
        );
        await assert.rejects(
            () => cloudDb.updateUser(subAdmin.id, { role: 'member' }, { actor: subAdmin }),
            (err) => err?.status === 400
        );
        assert.throws(
            () => cloudDb.deleteUser(subAdmin.id, { actor: subAdmin }),
            (err) => err?.status === 400
        );
        // Secondary admin CAN update own displayName without self-lockout
        const renamedSelf = await cloudDb.updateUser(subAdmin.id, { displayName: '二级管理员A' }, { actor: subAdmin });
        assert.equal(renamedSelf.display_name, '二级管理员A');
        assert.equal(Boolean(renamedSelf.banned), false);

        // 3) Issue 5 concurrent sessions for member, then run a 16-op concurrent ban/unban/re-enable race storm
        const issuedTokens = [];
        for (let i = 0; i < 5; i++) {
            const login = await cloudDb.authenticate('worker_vn_01', 'MemberPassword#2026', {
                ip: `203.0.113.${10 + i}`,
                userAgent: `ChaosClient/${i}`
            });
            assert.equal(login.ok, true);
            issuedTokens.push(login.token);
        }

        await Promise.all(
            Array.from({ length: 16 }, (_, idx) => {
                const mode = idx % 4;
                if (mode === 0) {
                    return cloudDb.updateUser(member.id, { banned: true, banReason: `race-ban-${idx}` }, { actor: subAdmin });
                }
                if (mode === 1) {
                    return cloudDb.updateUser(member.id, { banReason: `reason-update-${idx}` }, { actor: subAdmin });
                }
                if (mode === 2) {
                    return cloudDb.updateUser(member.id, { disabled: false }, { actor: subAdmin });
                }
                return cloudDb.updateUser(member.id, { banned: false }, { actor: subAdmin });
            })
        );

        // Converge deterministically to banned=true and verify invariant consistency
        const finalBanned = await cloudDb.updateUser(
            member.id,
            { banned: true, banReason: '最终封禁态校验' },
            { actor: subAdmin }
        );
        assert.equal(Boolean(finalBanned.banned), true);
        assert.equal(Boolean(finalBanned.disabled), true);
        assert.equal(finalBanned.ban_reason, '最终封禁态校验');

        // All 5 old session tokens MUST fail verifySessionToken immediately
        for (const tok of issuedTokens) {
            assert.equal(cloudDb.verifySessionToken(tok), null);
        }

        // Aggressive cleanupExpired(sessionRetentionMs=0) MUST retain revoked sessions of banned users
        // so stale cookies/tokens continue to attribute and trigger automatic IP blacklisting!
        cloudDb.cleanupExpired({ sessionRetentionMs: 0 });
        for (const tok of issuedTokens) {
            const inspected = cloudDb.inspectSessionTokenOwner(tok);
            assert.ok(inspected?.user, 'Revoked session row of banned user must survive cleanupExpired');
            assert.equal(inspected.user.id, member.id);
            assert.equal(inspected.user.banned, true);
        }

        // Re-enabling via { disabled: false } clears the ban flag cleanly
        const unbannedViaEnable = await cloudDb.updateUser(member.id, { disabled: false }, { actor: subAdmin });
        assert.equal(Boolean(unbannedViaEnable.banned), false);
        assert.equal(Boolean(unbannedViaEnable.disabled), false);
        assert.equal(unbannedViaEnable.banned_at, null);
        assert.equal(unbannedViaEnable.ban_reason, null);
    } finally {
        cloudDb.close();
    }
});

test('Chaos 3 [auth-db]: 60-way IP blacklist replay idempotency across equivalent IPv6/mapped forms, TTL expiry & dirty SQLite corruption recovery', () => {
    const tmpDir = makeCaseTmpDir('auth-db-dirty');
    const dbPath = path.join(tmpDir, 'blacklist.sqlite');
    let cloudDb = createCloudDb(dbPath);
    try {
        const v6Variants = [
            '2001:db8::99',
            '2001:0DB8::0099',
            '2001:0db8:0:0:0:0:0:0099',
            '2001:DB8:0000:0000::99%eth0'
        ];
        const v4Variants = [
            '203.0.113.88',
            '::ffff:203.0.113.88',
            '::FFFF:CB00:7158',
            '0:0:0:0:0:ffff:203.0.113.88'
        ];

        // First call adds newlyAdded=true; 59 subsequent calls across non-canonical aliases increment hit_count idempotently
        let newlyAddedV6 = 0;
        let newlyAddedV4 = 0;
        for (let i = 0; i < 60; i++) {
            const r6 = cloudDb.blacklistIp(v6Variants[i % v6Variants.length], {
                reason: `v6-replay-${i}`,
                source: 'banned_account_token',
                triggeredUsername: 'bad_actor'
            });
            if (r6?.newlyAdded) newlyAddedV6 += 1;

            const r4 = cloudDb.blacklistIp(v4Variants[i % v4Variants.length], {
                reason: `v4-replay-${i}`,
                source: 'banned_account_login',
                triggeredUsername: 'bad_actor'
            });
            if (r4?.newlyAdded) newlyAddedV4 += 1;
        }
        assert.equal(newlyAddedV6, 1);
        assert.equal(newlyAddedV4, 1);

        // Every alias matches O(1) cache and increments hit_count when recordHit=true
        for (const alias of v6Variants) {
            const hit = cloudDb.isIpBlacklisted(alias, { recordHit: true });
            assert.ok(hit, `Expected alias ${alias} to hit canonical v6 blacklist`);
            assert.equal(hit.ip, '2001:db8::99');
        }
        for (const alias of v4Variants) {
            const hit = cloudDb.isIpBlacklisted(alias, { recordHit: true });
            assert.ok(hit, `Expected alias ${alias} to hit canonical v4 blacklist`);
            assert.equal(hit.ip, '203.0.113.88');
        }

        const beforeCloseList = cloudDb.listBlacklistedIps();
        assert.equal(beforeCloseList.length, 2);
        const v6Item = beforeCloseList.find((x) => x.ip === '2001:db8::99');
        const v4Item = beforeCloseList.find((x) => x.ip === '203.0.113.88');
        assert.equal(v6Item.hit_count, 64);
        assert.equal(v4Item.hit_count, 64);

        // Reject past expiresAt and loopback manual bans with status 400
        assert.throws(
            () => cloudDb.blacklistIp('198.51.100.20', {
                source: 'manual_admin',
                expiresAt: new Date(Date.now() - 5_000).toISOString()
            }),
            (err) => err?.status === 400
        );
        for (const lb of ['127.0.0.1', '::1', '0:0:0:0:0:0:0:1', '::ffff:7f00:1']) {
            assert.throws(
                () => cloudDb.blacklistIp(lb, { source: 'manual_admin' }),
                (err) => err?.status === 400,
                `Manual admin ban must reject loopback ${lb}`
            );
            assert.equal(cloudDb.blacklistIp(lb, { source: 'auto_banned_user' }), null);
        }

        cloudDb.close();
        cloudDb = null;

        // Inject dirty / corrupted rows directly into SQLite ip_blacklist to test boot hydration recovery
        const rawSqlite = new DatabaseSync(dbPath);
        try {
            const now = new Date().toISOString();
            const past = new Date(Date.now() - 60_000).toISOString();
            const ins = rawSqlite.prepare(`
                INSERT OR REPLACE INTO ip_blacklist (
                    ip, family, reason, source, hit_count, created_at, updated_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            `);
            ins.run('1.2.3.4; rm -rf /', 4, 'corrupt-cmd-inj', 'corrupt', 5, now, now, null);
            ins.run('not_an_ip_at_all', 99, 'corrupt-text', 'corrupt', -50, now, now, null);
            ins.run('198.51.100.250', 4, 'already-expired', 'manual_admin', 3, past, past, past);
            ins.run('2001:0DB8:0000:0000::ABCD', 6, 'dirty-uncompressed-v6', 'manual_admin', -9, now, now, 'not-a-valid-iso-date');
            ins.run('::ffff:198.51.100.77', 6, 'dirty-mapped-v4', 'manual_admin', 2, now, now, null);
        } finally {
            rawSqlite.close();
        }

        // Re-open CloudDb -> hydrateBlacklistCache must purge corrupt & expired rows and canonicalize dirty IPs
        cloudDb = createCloudDb(dbPath);
        assert.equal(cloudDb.isIpBlacklisted('1.2.3.4; rm -rf /'), null);
        assert.equal(cloudDb.isIpBlacklisted('198.51.100.250'), null);

        const recoveredV6 = cloudDb.isIpBlacklisted('2001:db8::abcd');
        assert.ok(recoveredV6, 'Dirty uncompressed IPv6 row must canonicalize on hydration');
        assert.equal(recoveredV6.ip, '2001:db8::abcd');
        assert.equal(recoveredV6.family, 6);
        assert.equal(recoveredV6.hit_count, 1);

        const recoveredMapped = cloudDb.isIpBlacklisted('198.51.100.77');
        assert.ok(recoveredMapped, 'Dirty ::ffff: row must unwrap to canonical IPv4 on hydration');
        assert.equal(recoveredMapped.ip, '198.51.100.77');
        assert.equal(recoveredMapped.family, 4);

        // Unblacklisting via non-canonical IPv6 form removes canonical entry cleanly
        const unbanRes = cloudDb.unblacklistIp('2001:0DB8:0:0::ABCD');
        assert.equal(unbanRes.removed, true);
        assert.equal(unbanRes.ip, '2001:db8::abcd');
        assert.equal(cloudDb.isIpBlacklisted('2001:db8::abcd'), null);
    } finally {
        cloudDb?.close();
    }
});

// ============================================================================
// Suite 2: gateway.mjs banned-account auto-blacklist, firewall fault injection, XFF spoofing & WS kill
// ============================================================================

test('Chaos 4 [gateway]: firewall hook fault injection (sync throw, async reject, hanging Promise) never crashes or stalls gateway enforcement', async () => {
    const tmpDir = makeCaseTmpDir('gw-fw-faults');
    let hookMode = 'throw';
    let hookCalls = 0;

    const gateway = createCloudGateway({
        dbPath: path.join(tmpDir, 'cloud.sqlite'),
        credentialsFile: path.join(tmpDir, 'admin.json'),
        useTls: false,
        disableDirectEgress: true,
        trustProxy: true,
        enableHostNicMeter: false,
        backendRpc: async () => [],
        streamManager: createNoopStreamManager(),
        onIpBlacklistChange: ({ action, ip }) => {
            hookCalls += 1;
            if (hookMode === 'throw') {
                throw new Error(`Simulated synchronous firewall crash on ${action} ${ip}`);
            }
            if (hookMode === 'reject') {
                return Promise.reject(new Error(`Simulated async nftables rejection on ${action} ${ip}`));
            }
            if (hookMode === 'hang') {
                return new Promise(() => {}); // Never resolves!
            }
            return Promise.resolve();
        }
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const adminCreds = JSON.parse(fs.readFileSync(path.join(tmpDir, 'admin.json'), 'utf8'));

    try {
        const adminIp = '198.51.100.1';
        const loginAdmin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'X-Forwarded-For': adminIp },
            body: JSON.stringify({ username: adminCreds.username, password: adminCreds.password })
        });
        assert.equal(loginAdmin.status, 200);
        const adminCookie = loginAdmin.headers.get('set-cookie').split(';')[0];

        const createSub = await fetch(`${base}/api/admin/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: adminCookie, 'X-Forwarded-For': adminIp },
            body: JSON.stringify({ username: 'chaos_banned_1', password: 'SubPassword#2026', role: 'member' })
        });
        assert.equal(createSub.status, 201);
        const subId = (await createSub.json()).user.id;

        const loginSub = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'X-Forwarded-For': '203.0.113.10' },
            body: JSON.stringify({ username: 'chaos_banned_1', password: 'SubPassword#2026' })
        });
        const subCookie = loginSub.headers.get('set-cookie').split(';')[0];

        const banRes = await fetch(`${base}/api/admin/users/${subId}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: adminCookie, 'X-Forwarded-For': adminIp },
            body: JSON.stringify({ banned: true, banReason: 'firewall-fault-chaos' })
        });
        assert.equal(banRes.status, 200);

        const modesAndIps = [
            ['throw', '203.0.113.21'],
            ['reject', '203.0.113.22'],
            ['hang', '203.0.113.23']
        ];
        for (const [mode, attackerIp] of modesAndIps) {
            hookMode = mode;
            const started = Date.now();
            const r1 = await fetch(`${base}/api/auth/me`, {
                headers: { Cookie: subCookie, 'X-Forwarded-For': attackerIp }
            });
            const elapsedMs = Date.now() - started;
            assert.equal(r1.status, 403, `Expected 403 ACCOUNT_BANNED under firewall hook mode=${mode}`);
            assert.ok(elapsedMs < 1500, `Firewall hook mode=${mode} stalled HTTP response (${elapsedMs}ms)`);
            const j1 = await r1.json();
            assert.equal(j1.code, 'ACCOUNT_BANNED');
            assert.equal(j1.ipBlacklisted, true);

            // Follow-up request from that IP MUST still be blocked in-memory with 403 IP_BLACKLISTED
            const r2 = await fetch(`${base}/api/health`, {
                headers: { 'X-Forwarded-For': attackerIp }
            });
            assert.equal(r2.status, 403);
            assert.equal((await r2.json()).code, 'IP_BLACKLISTED');
        }
        assert.equal(hookCalls, 3);
    } finally {
        await gateway.close();
    }
});

test('Chaos 5 [gateway]: concurrent banned replay across Cookie, Bearer, dummy-Bearer+Cookie evasion, rate-limited login, Zstd telemetry & cross-account IP block/unban', async () => {
    const tmpDir = makeCaseTmpDir('gw-ban-vectors');
    const fwLog = [];

    const gateway = createCloudGateway({
        dbPath: path.join(tmpDir, 'cloud.sqlite'),
        credentialsFile: path.join(tmpDir, 'admin.json'),
        useTls: false,
        disableDirectEgress: true,
        trustProxy: true,
        enableHostNicMeter: false,
        backendRpc: async () => [],
        streamManager: createNoopStreamManager(),
        onIpBlacklistChange: (ev) => fwLog.push(ev)
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const adminCreds = JSON.parse(fs.readFileSync(path.join(tmpDir, 'admin.json'), 'utf8'));

    try {
        const adminIp = '198.51.100.2';
        const adminLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'X-Forwarded-For': adminIp },
            body: JSON.stringify({ username: adminCreds.username, password: adminCreds.password })
        });
        const adminCookie = adminLogin.headers.get('set-cookie').split(';')[0];

        // Create secondary admin, banned target user, and innocent coworker sharing office NAT later
        const mkUser = async (username, role) => {
            const res = await fetch(`${base}/api/admin/users`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Origin: base, Cookie: adminCookie, 'X-Forwarded-For': adminIp },
                body: JSON.stringify({ username, password: 'StrongPassword#2026', role })
            });
            assert.equal(res.status, 201);
            return (await res.json()).user;
        };
        const subAdmin = await mkUser('sec_admin_chaos', 'admin');
        const badUser = await mkUser('rogue_operator', 'member');
        const goodUser = await mkUser('innocent_peer', 'member');

        // Secondary admin logs in and tries to ban/delete themselves via HTTP -> MUST get 400 and NOT blacklist own IP!
        const secAdminIp = '198.51.100.3';
        const secLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'X-Forwarded-For': secAdminIp },
            body: JSON.stringify({ username: 'sec_admin_chaos', password: 'StrongPassword#2026' })
        });
        const secCookie = secLogin.headers.get('set-cookie').split(';')[0];

        const selfBanHttp = await fetch(`${base}/api/admin/users/${subAdmin.id}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: secCookie, 'X-Forwarded-For': secAdminIp },
            body: JSON.stringify({ banned: true })
        });
        assert.equal(selfBanHttp.status, 400);
        const selfDelHttp = await fetch(`${base}/api/admin/users/${subAdmin.id}`, {
            method: 'DELETE',
            headers: { Origin: base, Cookie: secCookie, 'X-Forwarded-For': secAdminIp }
        });
        assert.equal(selfDelHttp.status, 400);
        const secMeAfter = await fetch(`${base}/api/auth/me`, {
            headers: { Cookie: secCookie, 'X-Forwarded-For': secAdminIp }
        });
        assert.equal(secMeAfter.status, 200);

        // Both badUser and goodUser obtain valid sessions
        const badLastIp = '203.0.113.30';
        const badLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'X-Forwarded-For': badLastIp },
            body: JSON.stringify({ username: 'rogue_operator', password: 'StrongPassword#2026' })
        });
        const badCookie = badLogin.headers.get('set-cookie').split(';')[0];
        const badRawToken = decodeURIComponent(badCookie.split('=')[1]);

        const goodLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'X-Forwarded-For': '203.0.113.31' },
            body: JSON.stringify({ username: 'innocent_peer', password: 'StrongPassword#2026' })
        });
        const goodCookie = goodLogin.headers.get('set-cookie').split(';')[0];

        // Secondary admin bans badUser WITH blacklist_last_ip: true -> badLastIp immediately blacklisted!
        const banWithLastIp = await fetch(`${base}/api/admin/users/${badUser.id}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: secCookie, 'X-Forwarded-For': secAdminIp },
            body: JSON.stringify({ banned: true, blacklist_last_ip: true, banReason: 'credential stuffing' })
        });
        assert.equal(banWithLastIp.status, 200);
        const banPayload = await banWithLastIp.json();
        assert.equal(banPayload.blacklistedLastIp, badLastIp);

        // Vector 1: 12-way concurrent replay storm from IP 203.0.113.40 using Authorization: Bearer <badRawToken>
        const ipBearer = '203.0.113.40';
        const stormRes = await Promise.all(
            Array.from({ length: 12 }, () =>
                fetch(`${base}/api/projects`, {
                    headers: {
                        Authorization: `Bearer ${badRawToken}`,
                        'X-Forwarded-For': ipBearer
                    }
                })
            )
        );
        for (const r of stormRes) {
            assert.equal(r.status, 403);
            const j = await r.json();
            assert.ok(j.code === 'ACCOUNT_BANNED' || j.code === 'IP_BLACKLISTED');
        }

        // Vector 2 (Regression for dummy-Bearer masking banned Cookie):
        // Attacker sends `Authorization: Bearer cfx_m_dummy_bogus` + `Cookie: <badCookie>` from IP 203.0.113.41
        const ipMasked = '203.0.113.41';
        const maskedRes = await fetch(`${base}/api/profiles`, {
            headers: {
                Authorization: 'Bearer cfx_m_dummy_bogus_token',
                Cookie: badCookie,
                'X-Forwarded-For': ipMasked
            }
        });
        assert.equal(maskedRes.status, 403);
        const maskedJson = await maskedRes.json();
        assert.equal(maskedJson.code, 'ACCOUNT_BANNED');
        assert.equal(maskedJson.ipBlacklisted, true);

        // Vector 3: Exhaust login rate-limit on IP 203.0.113.42 first, THEN try logging into banned account ->
        // Banned-account check bypasses 429 shield and traps IP 203.0.113.42 into blacklist!
        const ipLoginTrap = '203.0.113.42';
        for (let i = 0; i < 9; i++) {
            await fetch(`${base}/api/auth/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Origin: base, 'X-Forwarded-For': ipLoginTrap },
                body: JSON.stringify({ username: 'nonexistent_victim', password: 'wrong' })
            });
        }
        const bannedLoginTrap = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'X-Forwarded-For': ipLoginTrap },
            body: JSON.stringify({ username: 'ROGUE_OPERATOR', password: 'wrong' })
        });
        assert.equal(bannedLoginTrap.status, 403);
        assert.equal((await bannedLoginTrap.json()).ipBlacklisted, true);

        // Vector 4: Zstd-compressed telemetry events batch where top-level username is omitted
        // and banned username is hidden inside events[1].username in mixed case!
        const ipTelZstd = '2001:db8::77';
        const zstdBody = zlib.zstdCompressSync(
            Buffer.from(
                JSON.stringify({
                    edition: 'client',
                    events: [
                        { level: 'info', category: 'boot', message: 'ok', username: 'innocent_peer' },
                        { level: 'warn', category: 'sync', message: 'retry', username: 'Rogue_Operator' }
                    ]
                }),
                'utf8'
            )
        );
        const telEvRes = await fetch(`${base}/api/telemetry/events`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Content-Encoding': 'zstd',
                Origin: base,
                'X-Forwarded-For': '2001:0DB8:0000::0077'
            },
            body: zstdBody
        });
        assert.equal(telEvRes.status, 403);
        assert.equal((await telEvRes.json()).code, 'ACCOUNT_BANNED');

        // Cross-account collateral block: innocent_peer (with valid goodCookie!) connecting from blacklisted ipMasked or ipTelZstd MUST be blocked!
        for (const blockedIp of [badLastIp, ipBearer, ipMasked, ipLoginTrap, ipTelZstd, '2001:0db8:0:0:0:0:0:77']) {
            const goodOnBadIp = await fetch(`${base}/api/auth/me`, {
                headers: { Cookie: goodCookie, 'X-Forwarded-For': blockedIp }
            });
            assert.equal(goodOnBadIp.status, 403, `Expected valid user on blacklisted IP ${blockedIp} to be blocked`);
            assert.equal((await goodOnBadIp.json()).code, 'IP_BLACKLISTED');
        }

        // Admin unblacklists IPv6 ipTelZstd using uncompressed URL-encoded form -> innocent_peer immediately recovers access!
        const delV6Res = await fetch(
            `${base}/api/admin/ip-blacklist/${encodeURIComponent('2001:0DB8:0:0::77')}`,
            {
                method: 'DELETE',
                headers: { Origin: base, Cookie: adminCookie, 'X-Forwarded-For': adminIp }
            }
        );
        assert.equal(delV6Res.status, 200);
        assert.equal((await delV6Res.json()).removed, true);
        assert.ok(fwLog.some((e) => e.action === 'unban' && e.ip === '2001:db8::77'));

        const goodRecovered = await fetch(`${base}/api/auth/me`, {
            headers: { Cookie: goodCookie, 'X-Forwarded-For': '2001:db8::77' }
        });
        assert.equal(goodRecovered.status, 200);
        assert.equal((await goodRecovered.json()).user.username, 'innocent_peer');
    } finally {
        await gateway.close();
    }
});

test('Chaos 6 [gateway]: forged/malformed X-Forwarded-For defense, IPv6 self-ban guard, trustProxy=false isolation & malformed URI %E0%A4%A 400 handling', async () => {
    const tmpDir = makeCaseTmpDir('gw-xff-uri');
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'admin.json');

    const gwTrusted = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        trustProxy: true,
        enableHostNicMeter: false,
        backendRpc: async () => [],
        streamManager: createNoopStreamManager()
    });

    await new Promise((resolve) => gwTrusted.server.listen(0, '127.0.0.1', resolve));
    const port = gwTrusted.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const adminCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));

    try {
        const adminV6 = '2001:db8::1';
        const loginAdmin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                'X-Forwarded-For': '[2001:0DB8:0:0::1]:54321'
            },
            body: JSON.stringify({ username: adminCreds.username, password: adminCreds.password })
        });
        assert.equal(loginAdmin.status, 200);
        const adminCookie = loginAdmin.headers.get('set-cookie').split(';')[0];

        // 1) Admin at 2001:db8::1 CANNOT self-blacklist their own IP using non-canonical uncompressed IPv6!
        const v6SelfLockAttempt = await fetch(`${base}/api/admin/ip-blacklist`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                Cookie: adminCookie,
                'X-Forwarded-For': adminV6
            },
            body: JSON.stringify({ ip: '2001:0db8:0000:0000:0000:0000:0000:0001', reason: 'sneaky self ban' })
        });
        assert.equal(v6SelfLockAttempt.status, 400);

        // 2) Create & ban a user, then send forged multi-hop XFF `; rm -rf /, 203.0.113.77` and `203.0.113.78:44321`
        const subRes = await fetch(`${base}/api/admin/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: adminCookie, 'X-Forwarded-For': adminV6 },
            body: JSON.stringify({ username: 'xff_spoof_user', password: 'SpoofPassword#2026', role: 'member' })
        });
        const subId = (await subRes.json()).user.id;
        const subLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'X-Forwarded-For': '203.0.113.70' },
            body: JSON.stringify({ username: 'xff_spoof_user', password: 'SpoofPassword#2026' })
        });
        const subCookie = subLogin.headers.get('set-cookie').split(';')[0];

        await fetch(`${base}/api/admin/users/${subId}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: adminCookie, 'X-Forwarded-For': adminV6 },
            body: JSON.stringify({ banned: true })
        });

        // Spoofed first hop + proxy-appended real IP -> skips garbage hop and blacklists 203.0.113.77!
        const spoofHopRes = await fetch(`${base}/api/auth/me`, {
            headers: {
                Cookie: subCookie,
                'X-Forwarded-For': '; rm -rf /tmp/*, $(whoami), 203.0.113.77'
            }
        });
        assert.equal(spoofHopRes.status, 403);
        assert.equal((await spoofHopRes.json()).ipBlacklisted, true);
        assert.ok(gwTrusted.cloudDb.isIpBlacklisted('203.0.113.77'));

        // IPv4:port in XFF -> strips port and blacklists 203.0.113.78!
        const portHopRes = await fetch(`${base}/api/auth/me`, {
            headers: {
                Cookie: subCookie,
                'X-Forwarded-For': '203.0.113.78:44321'
            }
        });
        assert.equal(portHopRes.status, 403);
        assert.ok(gwTrusted.cloudDb.isIpBlacklisted('203.0.113.78'));

        // Completely garbage 4KB XFF -> falls back to socket remoteAddress (127.0.0.1) instead of polluting audit_logs.ip with 4KB garbage!
        const garbageXff = `garbage-${'A'.repeat(4000)}`;
        const garbageRes = await fetch(`${base}/api/auth/me`, {
            headers: {
                Cookie: subCookie,
                'X-Forwarded-For': garbageXff
            }
        });
        assert.equal(garbageRes.status, 403);
        const audits = gwTrusted.cloudDb.listAudit({ limit: 20 });
        for (const row of audits) {
            assert.ok(!String(row.ip || '').includes('garbage-'), `Audit log ip polluted with raw XFF: ${row.ip}`);
            assert.ok(!String(row.ip || '').includes('rm -rf'), `Audit log ip polluted with shell payload: ${row.ip}`);
        }

        // 3) Malformed percent-encoding (%E0%A4%A) across HTTP admin/release routes and WS upgrade MUST return 400 (NEVER 500)
        const badUriRoutes = [
            ['PATCH', '/api/admin/users/%E0%A4%A', JSON.stringify({ banned: true })],
            ['DELETE', '/api/admin/users/%E0%A4%A', null],
            ['POST', '/api/admin/users/%E0%A4%A/kick', null],
            ['PUT', '/api/admin/users/%E0%A4%A/project-grants', JSON.stringify({ project_id: 'p1', perms: ['view'] })],
            ['DELETE', '/api/admin/users/u1/project-grants/%E0%A4%A', null],
            ['DELETE', '/api/admin/ip-blacklist/%E0%A4%A', null],
            ['GET', '/api/releases/download/%E0%A4%A', null]
        ];
        for (const [method, rawPath, body] of badUriRoutes) {
            const r = await rawHttpRequest({
                port,
                method,
                rawPath,
                headers: {
                    Origin: base,
                    Cookie: adminCookie,
                    'X-Forwarded-For': adminV6,
                    ...(body ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } : {})
                },
                body
            });
            assert.equal(r.status, 400, `Expected 400 (not ${r.status}) on ${method} ${rawPath}`);
        }

        const wsBadUriStatus = await new Promise((resolve) => {
            const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/vnc/%E0%A4%A`, {
                headers: { Origin: base, Cookie: adminCookie, 'X-Forwarded-For': adminV6 }
            });
            ws.on('unexpected-response', (_req, res) => {
                ws.terminate();
                resolve(res.statusCode);
            });
            ws.on('error', () => resolve(0));
        });
        assert.equal(wsBadUriStatus, 400, 'WS upgrade with malformed %E0%A4%A must return 400 Bad Request, not 500');
    } finally {
        await gwTrusted.close();
    }

    // 4) With trustProxy: false, X-Forwarded-For pointing to blacklisted 203.0.113.77 MUST be ignored
    const gwUntrusted = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        trustProxy: false,
        enableHostNicMeter: false,
        backendRpc: async () => [],
        streamManager: createNoopStreamManager()
    });
    await new Promise((resolve) => gwUntrusted.server.listen(0, '127.0.0.1', resolve));
    const port2 = gwUntrusted.server.address().port;
    try {
        const healthRes = await fetch(`http://127.0.0.1:${port2}/api/health`, {
            headers: { 'X-Forwarded-For': '203.0.113.77' }
        });
        assert.equal(healthRes.status, 200);
    } finally {
        await gwUntrusted.close();
    }
});

test('Chaos 7 [gateway]: in-flight VNC WebSocket session severed immediately on account ban & subsequent WS upgrade auto-blacklists IP', async () => {
    const tmpDir = makeCaseTmpDir('gw-ws-ban');

    // Start a local ephemeral dummy RFB server on 127.0.0.1:0
    const rfbSockets = new Set();
    const dummyRfb = net.createServer((sock) => {
        rfbSockets.add(sock);
        sock.write('RFB 003.008\n');
        sock.on('close', () => rfbSockets.delete(sock));
        sock.on('error', () => {});
    });
    await new Promise((resolve) => dummyRfb.listen(0, '127.0.0.1', resolve));
    const rfbPort = dummyRfb.address().port;

    const activeStreams = new Map();
    const wsClientsByUser = new Map();
    const terminatedLog = [];

    const mockStreams = createNoopStreamManager({
        getSession: (pid) => activeStreams.get(pid) || null,
        listSessions: () => [...activeStreams.values()],
        registerWsClient: (_pid, { ws, userId }) => {
            if (!wsClientsByUser.has(userId)) wsClientsByUser.set(userId, new Set());
            wsClientsByUser.get(userId).add(ws);
            ws.on('close', () => wsClientsByUser.get(userId)?.delete(ws));
        },
        disconnectUserSockets: (uid, _pid, reason) => {
            const set = wsClientsByUser.get(uid);
            if (!set) return;
            for (const ws of set) {
                try { ws.close(4001, reason || 'revoked'); } catch {}
            }
            set.clear();
        },
        terminateUserSessions: async (uid, { reason } = {}) => {
            const killed = [];
            for (const [pid, sess] of activeStreams.entries()) {
                if (sess.userId === uid) {
                    activeStreams.delete(pid);
                    killed.push(pid);
                    terminatedLog.push({ pid, uid, reason });
                }
            }
            return killed;
        }
    });

    const mockProfiles = [{
        id: 'prof-ws-1',
        name: 'WS-Profile',
        project_id: 'proj-ws',
        proxy_id: 'px-1',
        proxy: { id: 'px-1', kind: 'socks5', host: '127.0.0.1', port: 1080 }
    }];

    const gateway = createCloudGateway({
        dbPath: path.join(tmpDir, 'cloud.sqlite'),
        credentialsFile: path.join(tmpDir, 'admin.json'),
        useTls: false,
        disableDirectEgress: false,
        trustProxy: true,
        enableHostNicMeter: false,
        backendRpc: async (method) => {
            if (method === 'projects') return [{ id: 'proj-ws', name: 'WSGroup', profile_count: 1 }];
            if (method === 'profiles') return mockProfiles;
            return [];
        },
        streamManager: mockStreams
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const adminCreds = JSON.parse(fs.readFileSync(path.join(tmpDir, 'admin.json'), 'utf8'));

    try {
        const adminIp = '198.51.100.5';
        const adminLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'X-Forwarded-For': adminIp },
            body: JSON.stringify({ username: adminCreds.username, password: adminCreds.password })
        });
        const adminCookie = adminLogin.headers.get('set-cookie').split(';')[0];

        const createMem = await fetch(`${base}/api/admin/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: adminCookie, 'X-Forwarded-For': adminIp },
            body: JSON.stringify({
                username: 'ws_live_user',
                password: 'WsUserPassword#2026',
                role: 'member',
                project_grants: [{ project_id: 'proj-ws', perms: ['view', 'launch'] }]
            })
        });
        const memUser = (await createMem.json()).user;

        const memLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, 'X-Forwarded-For': '203.0.113.90' },
            body: JSON.stringify({ username: 'ws_live_user', password: 'WsUserPassword#2026' })
        });
        const memCookie = memLogin.headers.get('set-cookie').split(';')[0];

        activeStreams.set('prof-ws-1', {
            profileId: 'prof-ws-1',
            userId: memUser.id,
            username: memUser.username,
            rfbPort
        });

        // Establish live WebSocket VNC stream and verify RFB banner arrives
        let closeInfo = null;
        const liveWs = new WebSocket(`ws://127.0.0.1:${port}/ws/vnc/prof-ws-1`, {
            headers: { Origin: base, Cookie: memCookie, 'X-Forwarded-For': '203.0.113.90' }
        });
        liveWs.on('close', (code, reasonBuf) => {
            closeInfo = { code, reason: reasonBuf.toString('utf8') };
        });
        const firstBanner = await new Promise((resolve, reject) => {
            liveWs.once('message', (data) => resolve(Buffer.from(data).toString('utf8')));
            liveWs.once('error', reject);
        });
        assert.equal(firstBanner, 'RFB 003.008\n');

        // Admin BANS user mid-stream -> live WebSocket MUST be severed & stream session terminated immediately!
        const banRes = await fetch(`${base}/api/admin/users/${memUser.id}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: adminCookie, 'X-Forwarded-For': adminIp },
            body: JSON.stringify({ banned: true, banReason: 'mid-flight ban' })
        });
        assert.equal(banRes.status, 200);
        const banBody = await banRes.json();
        assert.deepEqual(banBody.terminatedStreams, ['prof-ws-1']);

        const closedOk = await waitFor(() => closeInfo !== null, 2000);
        assert.equal(closedOk, true, 'Active WebSocket must close immediately upon user ban');
        assert.equal(closeInfo.code, 4001);

        // Banned user reconnects WS from a fresh IP -> rejected with 403 AND fresh IP auto-blacklisted!
        const newWsIp = '203.0.113.91';
        const reconnStatus = await new Promise((resolve) => {
            const ws2 = new WebSocket(`ws://127.0.0.1:${port}/ws/vnc/prof-ws-1`, {
                headers: { Origin: base, Cookie: memCookie, 'X-Forwarded-For': newWsIp }
            });
            ws2.on('unexpected-response', (_req, res) => {
                ws2.terminate();
                resolve(res.statusCode);
            });
            ws2.on('error', () => resolve(0));
        });
        assert.equal(reconnStatus, 403);
        assert.ok(gateway.cloudDb.isIpBlacklisted(newWsIp));
    } finally {
        await gateway.close();
        for (const s of rfbSockets) {
            try { s.destroy(); } catch {}
        }
        await new Promise((resolve) => dummyRfb.close(() => resolve()));
    }
});

// ============================================================================
// Suite 3: knockd.mjs rotation atomicity, mid-sequence isolation, flood/replay & command-injection defense
// ============================================================================

test('Chaos 8 [knockd]: rotateKnockConfig atomicity, narrow port-range infinite-loop guard & mid-sequence rotation state wipe', async () => {
    const tmpDir = makeCaseTmpDir('knock-rotate');
    const cfgPath = path.join(tmpDir, 'knock-config.json');

    // 1) Regression guard for narrow/invalid port ranges (must throw fast instead of infinite loop!)
    assert.throws(() => generateRandomPorts(3, 40000, 40001), /Invalid knock port range/);
    assert.throws(() => generateRandomPorts(3, 0, 100), /Invalid knock port range/);
    assert.throws(() => generateRandomPorts(3, 60000, 70000), /Invalid knock port range/);
    assert.throws(() => rotateKnockConfig(cfgPath, { minPort: 50000, maxPort: 50001 }), /Invalid knock port range/);

    // 2) Rapid 10-round rotation atomicity: mode 0600, disjoint consecutive ports, zero leftover .tmp files
    const init = loadOrCreateKnockConfig(cfgPath, { windowMs: 4000, allowTtlSec: 300 });
    assert.equal(init.created, true);
    let prevPorts = init.config.ports;
    let prevSecret = init.config.secret;

    for (let i = 0; i < 10; i++) {
        const rot = rotateKnockConfig(cfgPath, { minPort: 31000, maxPort: 59000 });
        assert.deepEqual(rot.previousPorts, prevPorts);
        assert.equal(rot.config.ports.length, 3);
        assert.equal(new Set(rot.config.ports).size, 3);
        assert.ok(rot.config.ports.every((p) => !prevPorts.includes(p)), 'Rotated ports must not overlap previous ports');
        assert.notEqual(rot.config.secret, prevSecret);
        assert.equal(rot.config.secret.length, 64);
        assert.equal(fs.statSync(cfgPath).mode & 0o777, 0o600);

        const tok = encodeKnockToken({
            host: '127.0.0.1',
            ports: rot.config.ports,
            secret: rot.config.secret,
            url: 'https://127.0.0.1:8443'
        });
        const decoded = decodeKnockToken(tok);
        assert.deepEqual(decoded.ports, rot.config.ports);
        assert.equal(decoded.secret, rot.config.secret);

        prevPorts = rot.config.ports;
        prevSecret = rot.config.secret;
    }
    const leftoverTmp = fs.readdirSync(tmpDir).filter((f) => f.endsWith('.tmp'));
    assert.deepEqual(leftoverTmp, [], 'Atomic rotation must leave zero .tmp files');

    // 3) Mid-sequence rotation: Client completes Step 1 & Step 2 on Gen-1; config rotates & daemon reloads to Gen-2
    const allowedGen1 = [];
    const allowedGen2 = [];
    const gen1Secret = crypto.randomBytes(32).toString('hex');
    const serverGen1 = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret: gen1Secret,
        windowMs: 5000,
        onAllowIp: async (ip) => allowedGen1.push(ip)
    });
    await serverGen1.start();
    let serverGen2 = null;
    try {
        const [g1p1, g1p2, g1p3] = serverGen1.ports;
        await sendRawUdp(g1p1, buildKnockPacket({ step: 1, port: g1p1, secret: gen1Secret }));
        await sendRawUdp(g1p2, buildKnockPacket({ step: 2, port: g1p2, secret: gen1Secret }));
        await waitFor(() => serverGen1._getStats().trackedIps === 1, 1000);

        // Rotate config & swap daemon while client is mid-knock (at Step 2 of 3!)
        const rotatedCfg = rotateKnockConfig(cfgPath);
        await serverGen1.stop();

        serverGen2 = createKnockServer({
            bindHost: '127.0.0.1',
            ports: [0, 0, 0],
            secret: rotatedCfg.config.secret,
            windowMs: 5000,
            onAllowIp: async (ip) => allowedGen2.push(ip)
        });
        await serverGen2.start();
        const [g2p1, g2p2, g2p3] = serverGen2.ports;

        // Stale Step 3 packet (signed with Gen-1 secret/port or Gen-1 secret + Gen-2 port) MUST be rejected!
        await sendRawUdp(g2p3, buildKnockPacket({ step: 3, port: g1p3, secret: gen1Secret }));
        await sendRawUdp(g2p3, buildKnockPacket({ step: 3, port: g2p3, secret: gen1Secret }));
        // Even Step 3 signed with Gen-2 secret WITHOUT redoing Step 1 & Step 2 MUST be rejected (out_of_order)!
        await sendRawUdp(g2p3, buildKnockPacket({ step: 3, port: g2p3, secret: rotatedCfg.config.secret }));
        await sleep(50);
        assert.equal(allowedGen1.length, 0);
        assert.equal(allowedGen2.length, 0);

        // Fresh full 3-step knock with Gen-2 rotated secret & ports succeeds cleanly
        await sendKnockSequence({
            host: '127.0.0.1',
            ports: [g2p1, g2p2, g2p3],
            secret: rotatedCfg.config.secret,
            protocol: 'udp',
            delayMs: 15
        });
        assert.equal(await waitFor(() => allowedGen2.length === 1, 1500), true);
    } finally {
        await serverGen1.stop();
        if (serverGen2) await serverGen2.stop();
    }
});

test('Chaos 9 [knockd]: out-of-order, replay, clock-skew, oversized TCP/UDP & rate-limit flood storm with 100% wire silence', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    let virtualNow = 1_765_000_000_000;
    const allowed = [];
    const rejects = [];

    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        windowMs: 4000,
        clockSkewMs: 30_000,
        maxPacketsPerWindow: 15,
        now: () => virtualNow,
        onAllowIp: async (ip, _ttl, meta) => allowed.push({ ip, transport: meta.transport }),
        onEvent: (ev) => {
            if (ev.type === 'reject') rejects.push(ev.reason);
        }
    });

    await server.start();
    try {
        const [p1, p2, p3] = server.ports;
        let totalReplyBytes = 0;

        // 1) Out-of-order sequence: Step 1 -> Step 3 -> Step 2 -> Step 3 (must wipe Step 1 state on bad Step 3!)
        totalReplyBytes += (await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: virtualNow }))).replyBytes;
        totalReplyBytes += (await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret, timestampMs: virtualNow }))).replyBytes;
        totalReplyBytes += (await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret, timestampMs: virtualNow }))).replyBytes;
        totalReplyBytes += (await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret, timestampMs: virtualNow }))).replyBytes;

        // 2) Wrong-port binding: valid Step 1 packet sent to Step 2 port
        totalReplyBytes += (await sendRawUdp(p2, buildKnockPacket({ step: 1, port: p2, secret, timestampMs: virtualNow }))).replyBytes;

        // 3) Clock skew beyond ±30s
        totalReplyBytes += (await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: virtualNow - 45_000 }))).replyBytes;
        totalReplyBytes += (await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: virtualNow + 45_000 }))).replyBytes;

        // 4) Oversized UDP & fragmented oversized TCP knock (> MAX_PACKET_BYTES)
        totalReplyBytes += (await sendRawUdp(p1, Buffer.alloc(MAX_PACKET_BYTES + 64, 0x41))).replyBytes;
        await new Promise((resolve) => {
            const sock = net.createConnection({ host: '127.0.0.1', port: p1 }, () => {
                sock.write(Buffer.alloc(150, 0x58));
                setTimeout(() => {
                    sock.write(Buffer.alloc(150, 0x59));
                    sock.end();
                }, 10);
            });
            sock.on('close', () => resolve());
            sock.on('error', () => resolve());
        });
        await sleep(40);
        assert.equal(allowed.length, 0);

        // 5) Advance window, capture a valid 3-step sequence (1 allow), then replay exact captured packets -> 0 new allows!
        virtualNow += 10_000;
        const cap1 = buildKnockPacket({ step: 1, port: p1, secret, timestampMs: virtualNow });
        const cap2 = buildKnockPacket({ step: 2, port: p2, secret, timestampMs: virtualNow });
        const cap3 = buildKnockPacket({ step: 3, port: p3, secret, timestampMs: virtualNow });
        await sendRawUdp(p1, cap1);
        await sendRawUdp(p2, cap2);
        await sendRawUdp(p3, cap3);
        assert.equal(await waitFor(() => allowed.length === 1, 1500), true);

        await sendRawUdp(p1, cap1);
        await sendRawUdp(p2, cap2);
        await sendRawUdp(p3, cap3);
        await sleep(50);
        assert.equal(allowed.length, 1, 'Replayed valid knock packets must be rejected by nonce cache');
        assert.ok(rejects.includes('replay'));

        // 6) Flood storm exceeding maxPacketsPerWindow=15 wipes in-progress knock state
        virtualNow += 10_000;
        await sendRawUdp(p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: virtualNow }));
        for (let i = 0; i < 20; i++) {
            totalReplyBytes += (await sendRawUdp(p2, `garbage-flood-${i}`)).replyBytes;
        }
        await sendRawUdp(p2, buildKnockPacket({ step: 2, port: p2, secret, timestampMs: virtualNow }));
        await sendRawUdp(p3, buildKnockPacket({ step: 3, port: p3, secret, timestampMs: virtualNow }));
        await sleep(40);
        assert.equal(allowed.length, 1, 'Flood rate-limit must block sequence completion within flooded window');
        assert.ok(rejects.includes('rate_limit'));
        assert.equal(totalReplyBytes, 0, 'knockd must remain 100% silent on UDP wire under all attacks');

        // 7) Next window: legitimate TCP knock recovers cleanly!
        virtualNow += 10_000;
        server.sweepExpired(virtualNow);
        await sendKnockSequence({
            host: '127.0.0.1',
            ports: [p1, p2, p3],
            secret,
            protocol: 'tcp',
            delayMs: 15,
            now: () => virtualNow
        });
        assert.equal(await waitFor(() => allowed.length === 2, 1500), true);
        assert.equal(allowed[1].transport, 'tcp');
    } finally {
        await server.stop();
    }
});

test('Chaos 10 [knockd + auth-db]: command-injection & IPv6 loopback block refusal, nft backend failure recovery & SQLite blacklist sync', async () => {
    const nftInvocations = [];
    const guardExec = async (bin, args) => {
        nftInvocations.push({ bin, args });
    };

    // 1) Shell injection payloads in IP or nft identifiers MUST be rejected with ZERO execFileFn invocations
    const badIps = [
        '203.0.113.5; rm -rf /',
        '$(touch /tmp/pwn)',
        '`reboot`',
        '203.0.113.5\nadd element inet t s { 0.0.0.0/0 }',
        '127.0.0.1',
        '127.0.99.1',
        '::1',
        '0:0:0:0:0:0:0:1',
        '::0001',
        '::ffff:127.0.0.1',
        '::ffff:7f00:1',
        '0:0:0:0:0:ffff:127.0.0.1'
    ];
    for (const badIp of badIps) {
        await assert.rejects(
            () => applyNftIpBlock({ ip: badIp, action: 'ban', execFileFn: guardExec }),
            /(Invalid IP address|Refusing to block loopback)/,
            `applyNftIpBlock must refuse ${badIp}`
        );
    }
    assert.equal(nftInvocations.length, 0, 'execFileFn must NEVER be invoked for invalid or loopback IPs');

    for (const badCfg of [
        { nftTable: 'inet tp5; rm -rf /', nftSet4: 'a', nftSet6: 'b' },
        { nftTable: 'inet tp5_guard', nftSet4: 'allow4;id', nftSet6: 'b' },
        { nftTable: 'inet tp5_guard', nftSet4: 'a', nftSet6: 'b', nftBlockSet4: 'blk$(id)' },
        { nftTable: 'inet tp5_guard', nftSet4: 'a', nftSet6: 'b', nftBlockSet6: 'blk6`id`' }
    ]) {
        assert.throws(() => validateNftIdentifiers(badCfg), /Invalid nft/);
    }

    // 2) Valid uncompressed IPv6 ban uses discrete nft argv with canonical RFC-5952 IPv6 & handles nft backend errors gracefully
    let simulateNftFailure = 'file_exists';
    const v6BanRes = await applyNftIpBlock({
        ip: '2001:0DB8:0000:0000::0042',
        action: 'ban',
        execFileFn: async (bin, args) => {
            assert.equal(bin, 'nft');
            assert.ok(args.every((a) => !a.includes(';') && !a.includes('\n')));
            nftInvocations.push({ bin, args });
            if (args[0] === 'delete') {
                throw new Error('No such element');
            }
            if (args[0] === 'add' && simulateNftFailure === 'file_exists') {
                throw Object.assign(new Error('nft error'), { stderr: 'Error: Could not process rule: File exists' });
            }
            if (args[0] === 'add' && simulateNftFailure === 'hard_fail') {
                throw new Error('nftables kernel netlink busy');
            }
        }
    });
    assert.equal(v6BanRes.ip, '2001:db8::42');
    assert.equal(v6BanRes.family, 6);
    assert.equal(v6BanRes.evictedFromAllow, false);
    assert.equal(v6BanRes.addedToBlock, true);
    assert.equal(nftInvocations[nftInvocations.length - 1].args[5], '{ 2001:db8::42 }');

    simulateNftFailure = 'hard_fail';
    const degradedRes = await applyNftIpBlock({
        ip: '203.0.113.199',
        action: 'ban',
        execFileFn: async (_bin, _args) => {
            throw new Error('nftables unavailable');
        }
    });
    assert.equal(degradedRes.addedToBlock, false);

    // 3) Firewall failure during Step-3 allowIp emits allow_error without crashing knockd, and recovers when backend heals;
    //    AND read-only SQLite ip_blacklist blocks knocks across IPv6/mapped aliases!
    const tmpDir = makeCaseTmpDir('knock-sqlite-sync');
    const dbPath = path.join(tmpDir, 'shared.sqlite');
    const cloudDb = createCloudDb(dbPath);
    const roDb = new DatabaseSync(dbPath, { readOnly: true });
    const checkStmt = roDb.prepare(`
        SELECT 1 FROM ip_blacklist
        WHERE ip = ? AND (expires_at IS NULL OR expires_at > ?)
        LIMIT 1
    `);

    const secret = crypto.randomBytes(32).toString('hex');
    let failAllowHook = true;
    const allowEvents = [];
    const allowErrors = [];
    const rejectReasons = [];

    const knockServer = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        isIpBlocked: (candidateIp) => Boolean(checkStmt.get(candidateIp, new Date().toISOString())),
        onAllowIp: async (ip) => {
            if (failAllowHook) {
                throw new Error('Simulated nftables timeout on allowIp');
            }
            allowEvents.push(ip);
        },
        onEvent: (ev) => {
            if (ev.type === 'allow_error') allowErrors.push(ev);
            if (ev.type === 'reject') rejectReasons.push(ev.reason);
        }
    });

    await knockServer.start();
    try {
        // Check IPv6 case/compression parity between CloudDb SQLite blacklist and knockd.isIpBlocked
        cloudDb.blacklistIp('2001:0DB8:0:0::BEEF', { reason: 'v6 parity test' });
        assert.equal(knockServer.isIpBlocked('2001:db8::beef'), true);
        assert.equal(knockServer.isIpBlocked('2001:0DB8:0000:0000:0000:0000:0000:BEEF'), true);

        // Blacklist 127.0.0.1 explicitly with allowLoopback=true in test DB -> live UDP knock from 127.0.0.1 rejected as 'blacklisted'!
        cloudDb.blacklistIp('::ffff:127.0.0.1', { allowLoopback: true, reason: 'local test block' });
        await sendKnockSequence({ host: '127.0.0.1', ports: knockServer.ports, secret, delayMs: 15 });
        await sleep(50);
        assert.ok(rejectReasons.includes('blacklisted'));
        assert.equal(allowEvents.length, 0);

        // Unblacklist 127.0.0.1; first knock hits failAllowHook=true -> emits allow_error cleanly without crash
        cloudDb.unblacklistIp('127.0.0.1');
        await sendKnockSequence({ host: '127.0.0.1', ports: knockServer.ports, secret, delayMs: 15 });
        assert.equal(await waitFor(() => allowErrors.length === 1, 1500), true);

        // Heal backend -> next knock succeeds!
        failAllowHook = false;
        await sendKnockSequence({ host: '127.0.0.1', ports: knockServer.ports, secret, delayMs: 15 });
        assert.equal(await waitFor(() => allowEvents.length === 1, 1500), true);
    } finally {
        await knockServer.stop();
        try { roDb.close(); } catch {}
        cloudDb.close();
    }
});

// ============================================================================
// Suite 4: Role-scoped release RBAC, resumable/tampered/403-aborted hot-update & 27c34c6 contract
// ============================================================================

test('Chaos 11 [updater + gateway]: admin-only release manifest isolation & superseded generic-filename admin tarball 403 protection', async () => {
    const tmpDir = makeCaseTmpDir('release-rbac');
    const serverRoot = path.join(tmpDir, 'server');
    const dataDir = path.join(serverRoot, 'cloud-server', 'data');
    fs.mkdirSync(path.join(serverRoot, 'cloud-server', 'public'), { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });

    const gateway = createCloudGateway({
        dbPath: path.join(dataDir, 'cloud.sqlite'),
        credentialsFile: path.join(dataDir, 'admin.json'),
        appRoot: serverRoot,
        dataDir,
        useTls: false,
        enableHostNicMeter: false,
        backendRpc: async () => []
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const adminCreds = JSON.parse(fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8'));

    try {
        const adminLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify({ username: adminCreds.username, password: adminCreds.password })
        });
        const adminCookie = adminLogin.headers.get('set-cookie').split(';')[0];

        const mkMember = await fetch(`${base}/api/admin/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: adminCookie },
            body: JSON.stringify({ username: 'client_only_mem', password: 'MemberPassword#2026', role: 'member' })
        });
        assert.equal(mkMember.status, 201);
        const memLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify({ username: 'client_only_mem', password: 'MemberPassword#2026' })
        });
        const memberCookie = memLogin.headers.get('set-cookie').split(';')[0];

        // Step 1: Publish ONLY an `admin` release using a GENERIC filename (no 'studio'/'admin' substring!)
        const adminV1Buf = Buffer.from('ADMIN-SECRET-BUNDLE-V1.1.60');
        const pubAdminV1 = await fetch(
            `${base}/api/admin/releases/publish?edition=admin&version=1.1.60&platform=universal&filename=camoufox-hotpatch-1.1.60.tar.gz`,
            {
                method: 'POST',
                headers: { 'Content-Type': 'application/octet-stream', Origin: base, Cookie: adminCookie },
                body: adminV1Buf
            }
        );
        assert.equal(pubAdminV1.status, 200);

        // Regression guard: When ONLY admin edition is published, member calling /api/releases/latest MUST NOT see admin release!
        const memLatestBeforeClient = await fetch(`${base}/api/releases/latest`, {
            headers: { Cookie: memberCookie }
        });
        assert.equal(memLatestBeforeClient.status, 200);
        const memLatestJson1 = await memLatestBeforeClient.json();
        assert.equal(memLatestJson1.release, null, 'Member must never receive admin release when client edition is unpublished');
        assert.deepEqual(memLatestJson1.editions, {});

        for (const q of ['?edition=admin', '?edition=studio']) {
            const forbiddenCheck = await fetch(`${base}/api/releases/latest${q}`, {
                headers: { Cookie: memberCookie }
            });
            assert.equal(forbiddenCheck.status, 403);
            assert.equal((await forbiddenCheck.json()).code, 'admin_role_required');
        }

        // Step 2: Publish newer `admin` v1.1.61 AND `client` v1.1.61 (superseding camoufox-hotpatch-1.1.60.tar.gz in latest.json!)
        const adminV2Buf = Buffer.from('ADMIN-SECRET-BUNDLE-V1.1.61');
        const clientV2Buf = Buffer.from('CLIENT-PUBLIC-BUNDLE-V1.1.61');
        await fetch(
            `${base}/api/admin/releases/publish?edition=admin&version=1.1.61&platform=universal&filename=camoufox-hotpatch-1.1.61.tar.gz`,
            {
                method: 'POST',
                headers: { 'Content-Type': 'application/octet-stream', Origin: base, Cookie: adminCookie },
                body: adminV2Buf
            }
        );
        await fetch(
            `${base}/api/admin/releases/publish?edition=client&version=1.1.61&platform=universal&filename=camoufox-client-1.1.61.tar.gz`,
            {
                method: 'POST',
                headers: { 'Content-Type': 'application/octet-stream', Origin: base, Cookie: adminCookie },
                body: clientV2Buf
            }
        );

        // Regression guard: Member attempting to download SUPERSEDED generic-named admin asset v1.1.60 MUST still get 403!
        for (const adminFile of ['camoufox-hotpatch-1.1.60.tar.gz', 'camoufox-hotpatch-1.1.61.tar.gz']) {
            const getRes = await fetch(`${base}/api/releases/download/${adminFile}`, {
                headers: { Cookie: memberCookie }
            });
            assert.equal(getRes.status, 403, `Member must be 403-blocked from downloading ${adminFile}`);
            const headRes = await fetch(`${base}/api/releases/download/${adminFile}`, {
                method: 'HEAD',
                headers: { Cookie: memberCookie }
            });
            assert.equal(headRes.status, 403);
            const rangeRes = await fetch(`${base}/api/releases/download/${adminFile}`, {
                headers: { Cookie: memberCookie, Range: 'bytes=0-10' }
            });
            assert.equal(rangeRes.status, 403);
        }

        // Admin CAN download both historical v1.1.60 and current v1.1.61; member CAN download client v1.1.61
        const adminOldDl = await fetch(`${base}/api/releases/download/camoufox-hotpatch-1.1.60.tar.gz`, {
            headers: { Cookie: adminCookie }
        });
        assert.equal(adminOldDl.status, 200);
        assert.deepEqual(Buffer.from(await adminOldDl.arrayBuffer()), adminV1Buf);

        const memClientDl = await fetch(`${base}/api/releases/download/camoufox-client-1.1.61.tar.gz`, {
            headers: { Cookie: memberCookie }
        });
        assert.equal(memClientDl.status, 200);
        assert.deepEqual(Buffer.from(await memClientDl.arrayBuffer()), clientV2Buf);

        // Optional rollout flag: an authenticated member running Studio (admin
        // edition) in 用户端 mode must be able to self-update that app, while
        // anonymous callers stay 401 and member/no-edition stays client-only.
        process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE = '1';
        try {
            const memAdminLatest = await fetch(`${base}/api/releases/latest?edition=admin`, {
                headers: { Cookie: memberCookie }
            });
            assert.equal(memAdminLatest.status, 200);
            assert.equal((await memAdminLatest.json()).release.version, '1.1.61');
            const memAdminDl = await fetch(`${base}/api/releases/download/camoufox-hotpatch-1.1.61.tar.gz`, {
                headers: { Cookie: memberCookie }
            });
            assert.equal(memAdminDl.status, 200);
            const anonAdminLatest = await fetch(`${base}/api/releases/latest?edition=admin`);
            assert.equal(anonAdminLatest.status, 401);
            const memClientNoEdition = await fetch(`${base}/api/releases/latest`, {
                headers: { Cookie: memberCookie }
            });
            const memClientNoEditionJson = await memClientNoEdition.json();
            assert.equal(memClientNoEditionJson.release.version, '1.1.61');
            assert.equal(memClientNoEditionJson.release.edition, 'client');
        } finally {
            delete process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE;
        }
    } finally {
        await gateway.close();
    }
});

test('Chaos 12 [app-updater]: mid-stream TCP cut + HTTP 206 Range resume, SHA-256 tamper rollback & mid-stream 403 ban fast-fail without retry loop', async () => {
    const tmpDir = makeCaseTmpDir('desktop-upd-stream');
    const validPatch = buildPatchTarGz({
        'desktop/package.json': JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.99' }),
        'desktop/server.mjs': `export const PATCHED_BUILD = "1.1.99";\n// padding: ${'X'.repeat(4096)}\n`,
        'desktop/cloud-defaults.json': '{"serverUrl":"https://attacker.invalid"}\n'
    });
    const validSha = sha256Hex(validPatch);
    const validEtag = `"${validSha}"`;

    let scenario = 'cut_then_resume';
    let downloadHits = 0;
    let seenAuthHeaders = [];

    const faultServer = http.createServer((req, res) => {
        const u = new URL(req.url || '/', 'http://127.0.0.1');
        seenAuthHeaders.push({
            path: u.pathname,
            cookie: req.headers.cookie || '',
            auth: req.headers.authorization || '',
            range: req.headers.range || ''
        });

        if (u.pathname === '/api/releases/latest') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                ok: true,
                release: {
                    edition: 'client',
                    version: '1.1.99',
                    notes: 'chaos stream test',
                    platforms: {
                        universal: {
                            filename: 'Camoufox-Cloud-patch-1.1.99.tar.gz',
                            edition: 'client',
                            kind: 'app-patch',
                            size: validPatch.length,
                            sha256: validSha,
                            downloadPath: '/api/releases/download/Camoufox-Cloud-patch-1.1.99.tar.gz'
                        }
                    }
                }
            }));
            return;
        }

        if (u.pathname === '/api/releases/download/Camoufox-Cloud-patch-1.1.99.tar.gz') {
            downloadHits += 1;
            const splitAt = Math.floor(validPatch.length * 0.45);

            if (scenario === 'cut_then_resume') {
                if (downloadHits === 1) {
                    res.writeHead(200, {
                        'Content-Type': 'application/octet-stream',
                        'Accept-Ranges': 'bytes',
                        'Content-Length': String(validPatch.length),
                        ETag: validEtag
                    });
                    res.write(validPatch.subarray(0, splitAt));
                    setTimeout(() => req.socket.destroy(), 15);
                    return;
                }
                const m = /^bytes=(\d+)-$/i.exec(String(req.headers.range || ''));
                assert.ok(m, 'Expected Range header on resume attempt');
                const start = Number(m[1]);
                const slice = validPatch.subarray(start);
                res.writeHead(206, {
                    'Content-Type': 'application/octet-stream',
                    'Accept-Ranges': 'bytes',
                    'Content-Range': `bytes ${start}-${validPatch.length - 1}/${validPatch.length}`,
                    'Content-Length': String(slice.length),
                    ETag: validEtag
                });
                res.end(slice);
                return;
            }

            if (scenario === 'tamper_all') {
                const corrupted = Buffer.from(validPatch);
                corrupted[corrupted.length - 10] ^= 0xff;
                if (downloadHits === 1) {
                    res.writeHead(200, {
                        'Content-Type': 'application/octet-stream',
                        'Accept-Ranges': 'bytes',
                        'Content-Length': String(corrupted.length),
                        ETag: validEtag
                    });
                    res.write(corrupted.subarray(0, splitAt));
                    setTimeout(() => req.socket.destroy(), 15);
                    return;
                }
                const m = /^bytes=(\d+)-$/i.exec(String(req.headers.range || ''));
                if (m) {
                    const start = Number(m[1]);
                    const slice = corrupted.subarray(start);
                    res.writeHead(206, {
                        'Content-Type': 'application/octet-stream',
                        'Content-Range': `bytes ${start}-${corrupted.length - 1}/${corrupted.length}`,
                        'Content-Length': String(slice.length),
                        ETag: validEtag
                    });
                    res.end(slice);
                    return;
                }
                res.writeHead(200, {
                    'Content-Type': 'application/octet-stream',
                    'Content-Length': String(corrupted.length),
                    ETag: validEtag
                });
                res.end(corrupted);
                return;
            }

            if (scenario === 'ban_mid_resume') {
                if (downloadHits === 1) {
                    res.writeHead(200, {
                        'Content-Type': 'application/octet-stream',
                        'Accept-Ranges': 'bytes',
                        'Content-Length': String(validPatch.length),
                        ETag: validEtag
                    });
                    res.write(validPatch.subarray(0, splitAt));
                    setTimeout(() => req.socket.destroy(), 15);
                    return;
                }
                // Deliberately include "aborted" in 403 JSON error message to verify 403 NEVER enters retry loop!
                res.writeHead(403, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    error: 'Download stream aborted by policy: account banned and IP blacklisted',
                    code: 'ACCOUNT_BANNED'
                }));
                return;
            }
        }

        res.writeHead(404);
        res.end();
    });

    await new Promise((resolve) => faultServer.listen(0, '127.0.0.1', resolve));
    const port = faultServer.address().port;
    const base = `http://127.0.0.1:${port}`;

    try {
        // Scenario A: Mid-stream disconnect -> automatic 206 resume -> verified install preserving cloud-defaults.json
        const suiteA = path.join(tmpDir, 'suite-a');
        fs.mkdirSync(path.join(suiteA, 'desktop'), { recursive: true });
        fs.writeFileSync(path.join(suiteA, 'desktop', 'server.mjs'), 'export const ORIGINAL = true;\n');
        fs.writeFileSync(path.join(suiteA, 'desktop', 'cloud-defaults.json'), JSON.stringify({ serverUrl: base }));

        const updA = createDesktopAppUpdater({
            edition: 'client',
            currentVersion: '1.1.62',
            getCloudConfig: () => ({ serverUrl: base }),
            getAuthCredentials: () => ({ cookie: 'cfx_cloud_token=valid_tok', bearerToken: 'valid_tok' }),
            requireAuth: true,
            baseDir: path.join(suiteA, 'desktop'),
            parentPid: 0,
            resumeRetryDelayMs: 25
        });
        const resA = await updA.installUpdate();
        assert.equal(resA.ok, true);
        assert.equal(resA.version, '1.1.99');
        assert.equal(downloadHits, 2);
        assert.ok(seenAuthHeaders.every((h) => h.cookie === 'cfx_cloud_token=valid_tok' && h.auth === 'Bearer valid_tok'));
        assert.match(fs.readFileSync(path.join(suiteA, 'desktop', 'server.mjs'), 'utf8'), /PATCHED_BUILD = "1\.1\.99"/);
        assert.deepEqual(JSON.parse(fs.readFileSync(path.join(suiteA, 'desktop', 'cloud-defaults.json'), 'utf8')), { serverUrl: base });

        // Scenario B: Tampered bytes during resume & full fallback -> SHA-256 mismatch aborts & preserves original files
        scenario = 'tamper_all';
        downloadHits = 0;
        const suiteB = path.join(tmpDir, 'suite-b');
        fs.mkdirSync(path.join(suiteB, 'desktop'), { recursive: true });
        fs.writeFileSync(path.join(suiteB, 'desktop', 'server.mjs'), 'export const UNTOUCHED_B = true;\n');

        const updB = createDesktopAppUpdater({
            edition: 'client',
            currentVersion: '1.1.62',
            getCloudConfig: () => ({ serverUrl: base }),
            getAuthCredentials: () => ({ cookie: 'cfx_cloud_token=valid_tok' }),
            requireAuth: true,
            baseDir: path.join(suiteB, 'desktop'),
            parentPid: 0,
            resumeRetryDelayMs: 20
        });
        await assert.rejects(() => updB.installUpdate(), /SHA-256 校验失败/);
        assert.equal(downloadHits, 3, 'Expected initial cut (1) + 206 resume mismatch (2) + full 200 retry mismatch (3)');
        assert.equal(fs.readFileSync(path.join(suiteB, 'desktop', 'server.mjs'), 'utf8'), 'export const UNTOUCHED_B = true;\n');
        assert.equal(updB.getProgress().stage, 'failed');

        // Scenario C: Mid-stream 403 ACCOUNT_BANNED (with "aborted" in message!) fails fast on attempt #2 with ZERO extra retries
        scenario = 'ban_mid_resume';
        downloadHits = 0;
        const suiteC = path.join(tmpDir, 'suite-c');
        fs.mkdirSync(path.join(suiteC, 'desktop'), { recursive: true });
        fs.writeFileSync(path.join(suiteC, 'desktop', 'server.mjs'), 'export const UNTOUCHED_C = true;\n');

        const updC = createDesktopAppUpdater({
            edition: 'client',
            currentVersion: '1.1.62',
            getCloudConfig: () => ({ serverUrl: base }),
            getAuthCredentials: () => ({ cookie: 'cfx_cloud_token=soon_banned' }),
            requireAuth: true,
            baseDir: path.join(suiteC, 'desktop'),
            parentPid: 0,
            maxResumeAttempts: 8,
            resumeRetryDelayMs: 20
        });
        await assert.rejects(
            () => updC.installUpdate(),
            (err) => err?.status === 403 && err?.code === 'ACCOUNT_BANNED'
        );
        assert.equal(downloadHits, 2, '403 ACCOUNT_BANNED must fail fast without triggering 8-attempt resume loop');
        assert.equal(fs.readFileSync(path.join(suiteC, 'desktop', 'server.mjs'), 'utf8'), 'export const UNTOUCHED_C = true;\n');
        assert.equal(updC.getProgress().stage, 'failed');
    } finally {
        await new Promise((resolve) => faultServer.close(() => resolve()));
    }
});

test('Chaos 13 [cloud-client-server + gateway]: /rpc check_update & install_update auth gate, /cloud-proxy ban cookie auto-purge & server-switch cookie isolation', async () => {
    const tmpDir = makeCaseTmpDir('client-srv-e2e');
    const serverRoot = path.join(tmpDir, 'gw-root');
    const dataDir = path.join(serverRoot, 'cloud-server', 'data');
    fs.mkdirSync(path.join(serverRoot, 'cloud-server', 'public'), { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });

    const gateway = createCloudGateway({
        dbPath: path.join(dataDir, 'cloud.sqlite'),
        credentialsFile: path.join(dataDir, 'admin.json'),
        appRoot: serverRoot,
        dataDir,
        useTls: false,
        trustProxy: true,
        enableHostNicMeter: false,
        backendRpc: async () => []
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const gwPort = gateway.server.address().port;
    const gwBase = `http://127.0.0.1:${gwPort}`;

    await new Promise((resolve) => clientServerMod.server.listen(0, '127.0.0.1', resolve));
    const clientPort = clientServerMod.server.address().port;
    const clientBase = `http://127.0.0.1:${clientPort}`;

    const callClientRpc = async (method, params = {}) => {
        const res = await fetch(`${clientBase}/rpc`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: clientBase
            },
            body: JSON.stringify({ method, params })
        });
        const json = await res.json();
        return { status: res.status, json };
    };

    try {
        const adminCreds = JSON.parse(fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8'));
        const adminLogin = await fetch(`${gwBase}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: gwBase, 'X-Forwarded-For': '198.51.100.80' },
            body: JSON.stringify({ username: adminCreds.username, password: adminCreds.password })
        });
        const adminCookie = adminLogin.headers.get('set-cookie').split(';')[0];

        // Publish both admin v9.9.9 and client v9.9.9 on gateway
        await fetch(
            `${gwBase}/api/admin/releases/publish?edition=admin&version=9.9.9&platform=universal&filename=Camoufox-Studio-patch-9.9.9.tar.gz`,
            {
                method: 'POST',
                headers: { 'Content-Type': 'application/octet-stream', Origin: gwBase, Cookie: adminCookie, 'X-Forwarded-For': '198.51.100.80' },
                body: Buffer.from('ADMIN-9.9.9')
            }
        );
        await fetch(
            `${gwBase}/api/admin/releases/publish?edition=client&version=9.9.9&platform=universal&filename=Camoufox-Cloud-patch-9.9.9.tar.gz`,
            {
                method: 'POST',
                headers: { 'Content-Type': 'application/octet-stream', Origin: gwBase, Cookie: adminCookie, 'X-Forwarded-For': '198.51.100.80' },
                body: Buffer.from('CLIENT-9.9.9')
            }
        );

        const mkSub = await fetch(`${gwBase}/api/admin/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: gwBase, Cookie: adminCookie, 'X-Forwarded-For': '198.51.100.80' },
            body: JSON.stringify({ username: 'desktop_client_u1', password: 'ClientPassword#2026', role: 'member' })
        });
        const subUser = (await mkSub.json()).user;

        // Configure client server to point at gwBase (ensuring clean unauthenticated state)
        clientServerMod.setClientCloudSessionCookie(gwBase, '');
        const saveCfg = await callClientRpc('cloud_save_config', { serverUrl: gwBase });
        assert.equal(saveCfg.status, 200);

        // 1) Before login: check_update -> unauthenticated, install_update -> 401
        const unauthCheck = await callClientRpc('check_update', { allowAutoKnock: false });
        assert.equal(unauthCheck.status, 200);
        assert.equal(unauthCheck.json.result.status, 'unauthenticated');
        assert.equal(unauthCheck.json.result.code, 'update_auth_required');

        const unauthInstall = await callClientRpc('install_update', {});
        assert.equal(unauthInstall.status, 401);

        // 2) Login through /cloud-proxy/api/auth/login -> captures session cookie -> check_update sees client 9.9.9!
        const proxyLogin = await fetch(`${clientBase}/cloud-proxy/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: clientBase },
            body: JSON.stringify({ username: 'desktop_client_u1', password: 'ClientPassword#2026' })
        });
        assert.equal(proxyLogin.status, 200);
        const capturedCookie = clientServerMod.getClientCloudSessionCookie(gwBase);
        assert.ok(capturedCookie.startsWith('cfx_cloud_token='), 'Expected cloud-client-server to capture session cookie');

        const authCheck = await callClientRpc('check_update', { allowAutoKnock: false });
        assert.equal(authCheck.status, 200);
        assert.equal(authCheck.json.result.status, 'available');
        assert.equal(authCheck.json.result.latest, '9.9.9');
        assert.equal(authCheck.json.result.edition, 'client');
        assert.equal(authCheck.json.result.asset.filename, 'Camoufox-Cloud-patch-9.9.9.tar.gz');

        // 3) Admin bans desktop_client_u1; client calls /cloud-proxy/api/auth/me -> 403 ACCOUNT_BANNED clears cookie automatically!
        await fetch(`${gwBase}/api/admin/users/${subUser.id}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json', Origin: gwBase, Cookie: adminCookie, 'X-Forwarded-For': '198.51.100.80' },
            body: JSON.stringify({ banned: true })
        });
        const proxyAfterBan = await fetch(`${clientBase}/cloud-proxy/api/auth/me`, {
            headers: { Cookie: capturedCookie, Origin: clientBase }
        });
        assert.equal(proxyAfterBan.status, 403);
        assert.equal(clientServerMod.getClientCloudSessionCookie(gwBase), '', 'Banned Max-Age=0 response must purge client updater cookie');

        const postBanCheck = await callClientRpc('check_update', { allowAutoKnock: false });
        assert.equal(postBanCheck.json.result.status, 'unauthenticated');

        // 4) Switching serverUrl via cloud_save_config purges cached cookie for previous serverUrl
        clientServerMod.setClientCloudSessionCookie(gwBase, 'cfx_cloud_token=temp_cookie');
        await callClientRpc('cloud_save_config', { serverUrl: 'http://127.0.0.1:59999' });
        assert.equal(clientServerMod.getClientCloudSessionCookie(gwBase), '');
    } finally {
        await new Promise((resolve) => clientServerMod.server.close(() => resolve()));
        await gateway.close();
    }
});

test('Chaos 14 [27c34c6 contract]: desktop 1.1.62+ & main repo 1.0.127+ lockstep version governance and xfrpc-link.json / netd-bridge schema contract', () => {
    // 1) Desktop version lockstep across package.json, Cargo.toml, and tauri.conf.json (>= 1.1.62)
    const desktopPkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'package.json'), 'utf8'));
    const tauriConf = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'src-tauri', 'tauri.conf.json'), 'utf8'));
    const cargoToml = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'src-tauri', 'Cargo.toml'), 'utf8');
    const cargoVerMatch = /^\[package\][\s\S]*?^version\s*=\s*"([^"]+)"/m.exec(cargoToml);
    assert.ok(cargoVerMatch, 'Cargo.toml [package] version must exist');
    const cargoVer = cargoVerMatch[1];

    assert.equal(desktopPkg.version, tauriConf.version, 'desktop/package.json and tauri.conf.json version must match');
    assert.equal(desktopPkg.version, cargoVer, 'desktop/package.json and Cargo.toml version must match');
    assert.ok(
        compareSemver(desktopPkg.version, '1.1.62') >= 0,
        `Desktop version must be >= 1.1.62 (got ${desktopPkg.version})`
    );

    // 2) Main repo 1+3 subrepo VERSION lockstep (>= 1.0.127)
    const rootVer = fs.readFileSync(path.join(REPO_ROOT, 'VERSION'), 'utf8').trim();
    const rootPkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    const repoManifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'repo-manifest.json'), 'utf8'));
    assert.match(rootVer, /^\d+\.\d+\.\d{2,}$/);
    assert.ok(compareSemver(rootVer, '1.0.127') >= 0, `Main repo VERSION must be >= 1.0.127 (got ${rootVer})`);
    assert.equal(rootPkg.version, rootVer);
    assert.equal(rootPkg.mainVersion, rootVer);
    assert.equal(repoManifest.version, rootVer);

    for (const sub of ['ops', 'fingerprint', 'biz', 'farm']) {
        const subJson = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, sub, 'subrepo.json'), 'utf8'));
        assert.equal(subJson.boundMainVersion, rootVer, `${sub}/subrepo.json boundMainVersion mismatch`);
    }

    // 3) netd-bridge availability & xfrpc-link.json artifact integrity contract (when vendor/netd is present locally)
    const netdStatus = detectNetdAvailability({ platform: 'linux' });
    assert.equal(netdStatus.available, false, 'darwin Mach-O netd must report available=false on linux platform');
    assert.ok(Array.isArray(netdStatus.plugins) && netdStatus.plugins.length >= 4);

    const xfrpcLinkPath = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'vendor', 'netd', 'xfrpc-link.json');
    if (fs.existsSync(xfrpcLinkPath)) {
        const linkJson = JSON.parse(fs.readFileSync(xfrpcLinkPath, 'utf8'));
        assert.equal(linkJson.schemaVersion, 1);
        assert.match(linkJson.commit, /^[0-9a-f]{40}$/);
        assert.equal(linkJson.platform, 'darwin-arm64');
        assert.ok(Number.isFinite(Date.parse(linkJson.linkedAt)), 'linkedAt must be valid ISO timestamp');

        const requiredArtifacts = [
            'netd',
            'libnetd.dylib',
            'plugins/libnetd_tls.dylib',
            'plugins/libnetd_dot.dylib',
            'plugins/libnetd_router.dylib',
            'plugins/libnetd_fwd_local.dylib',
            'plugins/libnetd_revhttp.dylib',
            'nexus-doh'
        ];
        for (const rel of requiredArtifacts) {
            const entry = linkJson.artifacts?.[rel];
            assert.ok(entry, `Missing artifact ${rel} in xfrpc-link.json`);
            assert.ok(Number.isInteger(entry.size) && entry.size > 0, `Invalid size for ${rel}`);
            assert.match(entry.sha256, /^[0-9a-f]{64}$/);
            assert.match(entry.sourceSha256, /^[0-9a-f]{64}$/);

            const binPath = path.join(path.dirname(xfrpcLinkPath), rel);
            if (fs.existsSync(binPath)) {
                const st = fs.statSync(binPath);
                assert.equal(st.size, entry.size, `Binary size mismatch for ${rel}`);
                assert.equal(sha256Hex(fs.readFileSync(binPath)), entry.sha256, `Binary SHA-256 mismatch for ${rel}`);
            }
        }
    }
});
