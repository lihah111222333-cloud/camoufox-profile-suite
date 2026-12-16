import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

import {
    ALL_PERMS,
    ROLE_TEMPLATES,
    VALID_ROLES,
    createCloudDb,
    generateAdminUsername,
    generateStrongPassword,
    hashPasswordAsync,
    normalizePerms,
    normalizeUsername,
    verifyPasswordAsync
} from '../ops/cloud-server/auth-db.mjs';

import {
    MAX_PACKET_BYTES,
    buildKnockPacket,
    computeKnockHmac,
    createKnockServer,
    encodeKnockToken,
    normalizeAndValidateIp,
    parseAndVerifyKnockPacket
} from '../ops/cloud-server/knockd.mjs';

import {
    decodeKnockToken,
    sendKnockSequence
} from '../ops/scripts/knock-client.mjs';

import {
    createCloudUpdater,
    isAllowedRelativePath
} from '../ops/cloud-server/updater.mjs';

import {
    allocateDisplaySlot,
    createCloudStreamManager,
    isProcessAlive,
    terminateChildProcess
} from '../ops/cloud-server/stream-manager.mjs';

import {
    computeBandwidthWatermarkPolicy,
    createCloudGateway
} from '../ops/cloud-server/gateway.mjs';

// ---------------------------------------------------------------------------
// Deterministic Seeded PRNG (override via CHAOS_SEED=<int> for reproduction)
// ---------------------------------------------------------------------------
const RAW_CHAOS_SEED = Number.parseInt(String(process.env.CHAOS_SEED || '20261210'), 10);
const CHAOS_SEED = Number.isFinite(RAW_CHAOS_SEED) ? (RAW_CHAOS_SEED >>> 0) || 1 : 20261210;

function createRng(seed) {
    let a = (Number(seed) >>> 0) || 0x9e3779b9;
    const next = () => {
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const hexChars = '0123456789abcdef';
    return {
        next,
        int(min, max) {
            return min + Math.floor(next() * (max - min + 1));
        },
        bool(prob = 0.5) {
            return next() < prob;
        },
        pick(arr) {
            return arr[Math.floor(next() * arr.length)];
        },
        shuffle(arr) {
            const copy = [...arr];
            for (let i = copy.length - 1; i > 0; i -= 1) {
                const j = Math.floor(next() * (i + 1));
                [copy[i], copy[j]] = [copy[j], copy[i]];
            }
            return copy;
        },
        hex(len) {
            let out = '';
            for (let i = 0; i < len; i += 1) {
                out += hexChars[Math.floor(next() * 16)];
            }
            return out;
        },
        bytes(len) {
            const buf = Buffer.allocUnsafe(len);
            for (let i = 0; i < len; i += 1) {
                buf[i] = Math.floor(next() * 256);
            }
            return buf;
        }
    };
}

// ---------------------------------------------------------------------------
// Global Isolated Temp Root & Shared Helpers
// ---------------------------------------------------------------------------
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), `cfx-cloud-chaos-${CHAOS_SEED}-`));

test.after(() => {
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {
        // Best-effort cleanup
    }
});

function makeSubTmpDir(prefix) {
    return fs.mkdtempSync(path.join(tmpRoot, `${prefix}-`));
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeoutMs = 2000, intervalMs = 5) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (predicate()) return true;
        await sleep(intervalMs);
    }
    return predicate();
}

function sha256Hex(buf) {
    return crypto.createHash('sha256').update(buf).digest('hex');
}

function makeTarHeader(name, size, typeFlag = '0', linkName = '') {
    const header = Buffer.alloc(512, 0);
    header.write(name, 0, 100, 'utf8');
    header.write(typeFlag === '5' ? '0000755\0' : '0000644\0', 100, 8, 'ascii');
    header.write('0000000\0', 108, 8, 'ascii');
    header.write('0000000\0', 116, 8, 'ascii');
    header.write(`${size.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
    header.write(`${Math.floor(Date.now() / 1000).toString(8).padStart(11, '0')}\0`, 136, 12, 'ascii');
    header.fill(0x20, 148, 156);
    header.write(typeFlag, 156, 1, 'ascii');
    if (linkName) {
        header.write(linkName, 157, 100, 'utf8');
    }
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');

    let checksum = 0;
    for (let i = 0; i < 512; i += 1) checksum += header[i];
    header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
    return header;
}

function buildCustomTarGz(entries) {
    const chunks = [];
    for (const ent of entries) {
        const typeFlag = ent.typeFlag || '0';
        const content = typeFlag === '0'
            ? (Buffer.isBuffer(ent.content) ? ent.content : Buffer.from(ent.content || '', 'utf8'))
            : Buffer.alloc(0);
        chunks.push(makeTarHeader(ent.name, content.length, typeFlag, ent.linkName || ''));
        if (content.length > 0) {
            chunks.push(content);
            const pad = (512 - (content.length % 512)) % 512;
            if (pad > 0) chunks.push(Buffer.alloc(pad, 0));
        }
    }
    chunks.push(Buffer.alloc(1024, 0));
    return zlib.gzipSync(Buffer.concat(chunks));
}

function snapshotTree(rootDir) {
    const map = new Map();
    const walk = (dir, relBase = '') => {
        if (!fs.existsSync(dir)) return;
        const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
        for (const ent of entries) {
            const rel = relBase ? `${relBase}/${ent.name}` : ent.name;
            const full = path.join(dir, ent.name);
            const st = fs.lstatSync(full);
            if (st.isDirectory()) {
                walk(full, rel);
            } else if (st.isFile()) {
                map.set(rel, sha256Hex(fs.readFileSync(full)));
            } else {
                map.set(rel, `special:${st.mode}`);
            }
        }
    };
    walk(rootDir);
    return map;
}

function createFakeProcess({ ignoreSigterm = false, emitErrorOnSpawn = null } = {}) {
    const proc = new EventEmitter();
    proc.stderr = new EventEmitter();
    proc.exitCode = null;
    proc.signalCode = null;
    proc.killed = false;
    proc.signals = [];
    proc.kill = (sig = 'SIGTERM') => {
        proc.signals.push(sig);
        proc.killed = true;
        if (sig === 'SIGTERM' && ignoreSigterm) {
            return true;
        }
        if (proc.exitCode === null && proc.signalCode === null) {
            proc.signalCode = sig;
            setImmediate(() => {
                proc.emit('exit', null, sig);
                proc.emit('close', null, sig);
            });
        }
        return true;
    };
    proc.crash = (code = 1) => {
        if (proc.exitCode === null && proc.signalCode === null) {
            proc.exitCode = code;
            setImmediate(() => {
                proc.emit('exit', code, null);
                proc.emit('close', code, null);
            });
        }
    };
    if (emitErrorOnSpawn) {
        setImmediate(() => proc.emit('error', emitErrorOnSpawn));
    }
    return proc;
}

function createFakeWs() {
    const ws = new EventEmitter();
    ws.closed = [];
    ws.terminated = 0;
    ws.close = (code, reason) => {
        ws.closed.push({ code, reason });
    };
    ws.terminate = () => {
        ws.terminated += 1;
        ws.emit('close');
    };
    return ws;
}

function createDeferred() {
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => {
        resolve = res;
        reject = rej;
    });
    return { promise, resolve, reject };
}

function rawHttpRequest({ port, method = 'GET', rawPath = '/', headers = {}, body = null, timeoutMs = 5000 }) {
    return new Promise((resolve, reject) => {
        const bodyBuf = body === null || body === undefined
            ? null
            : (Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8'));
        const reqHeaders = { Host: `127.0.0.1:${port}`, ...headers };
        if (bodyBuf && !('Content-Length' in reqHeaders) && !('content-length' in reqHeaders)) {
            reqHeaders['Content-Length'] = String(bodyBuf.length);
        }
        const req = http.request(
            {
                hostname: '127.0.0.1',
                port,
                method,
                path: rawPath,
                headers: reqHeaders,
                timeout: timeoutMs
            },
            (res) => {
                const chunks = [];
                res.on('data', (c) => chunks.push(c));
                res.on('end', () => {
                    const buf = Buffer.concat(chunks);
                    const text = buf.toString('utf8');
                    let json = null;
                    try { json = JSON.parse(text); } catch {}
                    resolve({
                        status: res.statusCode,
                        headers: res.headers,
                        buf,
                        text,
                        json
                    });
                });
                res.on('error', reject);
            }
        );
        req.on('timeout', () => {
            req.destroy(new Error('HTTP_REQUEST_TIMEOUT'));
        });
        req.on('error', reject);
        if (bodyBuf) req.write(bodyBuf);
        req.end();
    });
}

// ===========================================================================
// SUITE 1: auth-db.mjs RBAC, Session, Telemetry & Concurrency Chaos
// ===========================================================================
test(`Suite 1 [seed=${CHAOS_SEED}]: auth-db.mjs RBAC, session lifecycle, telemetry ring-buffer & concurrency chaos`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x11111111);
    const dir = makeSubTmpDir('suite1-authdb');
    const dbPath = path.join(dir, 'cloud-gateway.sqlite');
    const credsPath = path.join(dir, 'initial-admin.json');

    const cloudDb = createCloudDb(dbPath, { sessionTtlMs: 60 * 60 * 1000 });
    try {
        // 1. Bootstrap owner idempotency & privilege boundaries
        const boot1 = cloudDb.bootstrapAdmin({ credentialsFile: credsPath });
        assert.equal(boot1.created, true);
        assert.equal(boot1.user.role, 'owner');
        assert.equal(cloudDb.isAdmin(boot1.user), true);
        assert.ok(fs.existsSync(credsPath));

        const boot2 = cloudDb.bootstrapAdmin({ credentialsFile: credsPath });
        assert.equal(boot2.created, false);
        assert.equal(boot2.user.id, boot1.user.id);

        // 2. Reject adversarial usernames (SQLi, Unicode, zero-width, control chars, oversized, short)
        const adversarialUsernames = [
            "' OR 1=1 --",
            "admin'/*",
            "'; DROP TABLE users;--",
            '1 UNION SELECT * FROM users',
            'ab',
            '',
            '   ',
            'user name with spaces',
            'user\x00null',
            'user\nnewline',
            '管理员用户',
            'user🔥emoji',
            'user\u200bzero',
            'a'.repeat(65),
            '../etc/passwd',
            'user;rm -rf /'
        ];
        for (const badName of adversarialUsernames) {
            assert.equal(normalizeUsername(badName), null, `normalizeUsername must reject: ${JSON.stringify(badName)}`);
            await assert.rejects(
                () => cloudDb.createUser({
                    username: badName,
                    password: 'ValidPassword123!',
                    role: 'member',
                    actor: boot1.user
                }),
                (err) => err?.status === 400
            );
        }

        // Weak password rejection
        await assert.rejects(
            () => cloudDb.createUser({ username: 'weakpwd_user', password: 'short7!', role: 'member', actor: boot1.user }),
            (err) => err?.status === 400
        );

        // Attempting to create an 'owner' via createUser must downgrade to 'member'
        const downgraded = await cloudDb.createUser({
            username: `fakeowner_${rng.hex(6)}`,
            password: 'StrongPassword#1',
            role: 'owner',
            actor: boot1.user
        });
        assert.equal(downgraded.role, 'member', 'createUser must never mint a second owner');
        assert.equal(cloudDb.isAdmin(downgraded), false);

        // 3. Concurrent batch creation of 24 users (mix of admin, manager, member) + duplicate race
        const createdUsers = [];
        const userRecords = [];
        const rolesPool = ['member', 'member', 'member', 'manager', 'admin'];
        const batchSize = 24;
        const creationPromises = [];
        for (let i = 0; i < batchSize; i += 1) {
            const role = i === 0
                ? 'admin'
                : i === 1
                    ? 'manager'
                    : (i <= 5 ? 'member' : rng.pick(rolesPool));
            const username = `u_${i}_${rng.hex(6)}`;
            const password = `Pw!${rng.hex(10)}A1`;
            userRecords.push({ username, password, role });
            creationPromises.push(
                cloudDb.createUser({
                    username,
                    password,
                    displayName: `Chaos User ${i} 测试`,
                    role,
                    actor: boot1.user,
                    ip: `10.0.0.${(i % 250) + 1}`
                }).then((u) => {
                    createdUsers.push({ ...u, password });
                    return u;
                })
            );
        }
        await Promise.all(creationPromises);
        assert.equal(createdUsers.length, batchSize);

        // Concurrent duplicate creation race: strictly 1 succeeds, others reject cleanly
        const raceUsername = `dup_race_${rng.hex(6)}`;
        const dupResults = await Promise.allSettled(
            Array.from({ length: 6 }, (_, idx) =>
                cloudDb.createUser({
                    username: idx % 2 === 0 ? raceUsername : raceUsername.toUpperCase(),
                    password: 'RacePassword#99',
                    role: 'member',
                    actor: boot1.user
                })
            )
        );
        const dupSucceeded = dupResults.filter((r) => r.status === 'fulfilled');
        assert.equal(dupSucceeded.length, 1, 'case-insensitive duplicate username race must allow exactly 1 user');

        // 4. Disable a subset of non-admin users & protect owner from non-owner admin
        const subAdmin = createdUsers.find((u) => u.role === 'admin');
        assert.ok(subAdmin);
        await assert.rejects(
            () => cloudDb.updateUser(boot1.user.id, { password: 'HijackedPassword#1' }, { actor: subAdmin }),
            (err) => err?.status === 403
        );
        assert.throws(
            () => cloudDb.deleteUser(boot1.user.id, { actor: subAdmin }),
            (err) => err?.status === 403
        );
        assert.throws(
            () => cloudDb.revokeAllUserSessions(boot1.user.id, { actor: subAdmin }),
            (err) => err?.status === 403
        );
        await assert.rejects(
            () => cloudDb.updateUser(boot1.user.id, { disabled: true }, { actor: boot1.user }),
            (err) => err?.status === 400
        );
        await assert.rejects(
            () => cloudDb.updateUser(boot1.user.id, { role: 'member' }, { actor: boot1.user }),
            (err) => err?.status === 400
        );

        const memberUsers = createdUsers.filter((u) => u.role === 'member');
        assert.ok(memberUsers.length >= 4);
        const disabledUser = memberUsers[0];
        await cloudDb.updateUser(disabledUser.id, { disabled: true }, { actor: boot1.user });
        disabledUser.disabled = true;

        // 5. Fuzz 60+ concurrent/interleaved logins (valid, wrong password, disabled, SQLi, Unicode, long)
        const loginOps = [];
        const activeTokensByUser = new Map();
        for (let i = 0; i < 64; i += 1) {
            const mode = i % 6;
            if (mode === 0 || mode === 1) {
                const target = rng.pick(createdUsers.filter((u) => !u.disabled));
                loginOps.push(
                    cloudDb.authenticate(target.username, target.password, { ip: '198.51.100.1', userAgent: `chaos-${i}` }).then((res) => {
                        assert.equal(res.ok, true, `valid login failed for ${target.username}`);
                        assert.ok(res.token);
                        if (!activeTokensByUser.has(target.id)) activeTokensByUser.set(target.id, []);
                        activeTokensByUser.get(target.id).push(res.token);
                    })
                );
            } else if (mode === 2) {
                const target = rng.pick(createdUsers.filter((u) => !u.disabled));
                loginOps.push(
                    cloudDb.authenticate(target.username, `${target.password}_WRONG`, { ip: '198.51.100.2' }).then((res) => {
                        assert.equal(res.ok, false);
                        assert.equal(res.status, 401);
                    })
                );
            } else if (mode === 3) {
                loginOps.push(
                    cloudDb.authenticate(disabledUser.username, disabledUser.password, { ip: '198.51.100.3' }).then((res) => {
                        assert.equal(res.ok, false);
                        assert.equal(res.status, 403);
                    })
                );
            } else if (mode === 4) {
                const sqli = rng.pick(adversarialUsernames);
                loginOps.push(
                    cloudDb.authenticate(sqli, "' OR '1'='1", { ip: '198.51.100.4' }).then((res) => {
                        assert.equal(res.ok, false);
                        assert.equal(res.status, 401);
                    })
                );
            } else {
                const longStr = 'x'.repeat(256) + '🔥';
                loginOps.push(
                    cloudDb.authenticate(longStr, 'y'.repeat(256), { ip: '198.51.100.5' }).then((res) => {
                        assert.equal(res.ok, false);
                        assert.equal(res.status, 401);
                    })
                );
            }
        }
        await Promise.all(loginOps);

        // Verify all valid sessions, then test single revoke, password change, and revokeAll
        for (const [uid, tokens] of activeTokensByUser.entries()) {
            for (const tok of tokens) {
                const verified = cloudDb.verifySessionToken(tok);
                assert.ok(verified, `valid token for ${uid} should verify`);
                assert.equal(verified.user.id, uid);
            }
        }

        // Invalid token inputs never crash
        for (const badTok of [null, undefined, '', 123, {}, 'invalid-token', "' OR 1=1 --"]) {
            assert.equal(cloudDb.verifySessionToken(badTok), null);
        }

        // Revoke single session vs revokeAllUserSessions vs changeOwnPassword
        const targetForSess = memberUsers[1];
        const s1 = await cloudDb.authenticate(targetForSess.username, targetForSess.password, { ip: '127.0.0.1' });
        const s2 = await cloudDb.authenticate(targetForSess.username, targetForSess.password, { ip: '127.0.0.1' });
        assert.equal(s1.ok, true);
        assert.equal(s2.ok, true);
        cloudDb.revokeSession(s1.token, { ip: '127.0.0.1' });
        assert.equal(cloudDb.verifySessionToken(s1.token), null, 'revoked session must fail immediately');
        assert.ok(cloudDb.verifySessionToken(s2.token), 'sibling session must remain valid');

        const newPwd = `Rotated!${rng.hex(8)}9`;
        const changed = await cloudDb.changeOwnPassword(targetForSess.id, targetForSess.password, newPwd, { ip: '127.0.0.1' });
        assert.equal(changed.ok, true);
        assert.equal(cloudDb.verifySessionToken(s2.token), null, 'changeOwnPassword must revoke all prior sessions');
        assert.ok(cloudDb.verifySessionToken(changed.token), 'new session from changeOwnPassword must be valid');
        targetForSess.password = newPwd;

        cloudDb.revokeAllUserSessions(targetForSess.id, { actor: boot1.user });
        assert.equal(cloudDb.verifySessionToken(changed.token), null, 'revokeAllUserSessions must invalidate token');

        // 6. Strict RBAC ACL Isolation Matrix (non-admin NEVER accesses another user's profile or admin privileges)
        const userA = memberUsers[1];
        const userB = memberUsers[2];
        const managerUser = createdUsers.find((u) => u.role === 'manager');
        assert.ok(userA && userB && managerUser);
        assert.equal(cloudDb.isAdmin(userA), false);
        assert.equal(cloudDb.isAdmin(userB), false);
        assert.equal(cloudDb.isAdmin(managerUser), false);

        const profiles = [
            { id: 'prof-A-1', project_id: 'proj-A' },
            { id: 'prof-A-2', project_id: 'proj-A' },
            { id: 'prof-B-1', project_id: 'proj-B' },
            { id: 'prof-orphan', project_id: null }
        ];

        // Inject invalid perms in grant -> normalizePerms must strip them
        const grantA = cloudDb.setProfileGrant(
            userA.id,
            'prof-A-1',
            ['launch', 'admin', 'owner', '__proto__', 'DROP TABLE'],
            { actor: boot1.user }
        );
        assert.deepEqual(grantA.perms, ['view', 'launch']);

        cloudDb.setProjectGrant(userB.id, 'proj-B', ROLE_TEMPLATES.editor.perms, { actor: boot1.user });
        cloudDb.setProfileGrant(managerUser.id, 'prof-orphan', ['view', 'edit_profile'], { actor: boot1.user });

        // User A: allowed ONLY prof-A-1 (view, launch); zero access to prof-A-2, prof-B-1, prof-orphan
        assert.equal(cloudDb.hasProfilePerm(userA, profiles[0], 'launch'), true);
        assert.equal(cloudDb.hasProfilePerm(userA, profiles[0], 'reveal_secrets'), false);
        assert.equal(cloudDb.hasProfilePerm(userA, profiles[0], 'delete_profile'), false);
        for (const forbiddenProf of [profiles[1], profiles[2], profiles[3]]) {
            assert.deepEqual(
                cloudDb.resolveProfilePerms(userA, forbiddenProf),
                [],
                `userA must have ZERO perms on ${forbiddenProf.id}`
            );
            for (const p of ALL_PERMS) {
                assert.equal(cloudDb.hasProfilePerm(userA, forbiddenProf, p), false);
            }
        }

        // User B: allowed prof-B-1 via proj-B; zero access to prof-A-1, prof-A-2, prof-orphan
        assert.equal(cloudDb.hasProfilePerm(userB, profiles[2], 'edit_profile'), true);
        assert.equal(cloudDb.hasProfilePerm(userB, profiles[2], 'export_cookies'), false);
        for (const forbiddenProf of [profiles[0], profiles[1], profiles[3]]) {
            assert.deepEqual(cloudDb.resolveProfilePerms(userB, forbiddenProf), []);
        }

        // Admin/owner has all perms on all profiles
        for (const prof of profiles) {
            assert.deepEqual(cloudDb.resolveProfilePerms(boot1.user, prof), [...ALL_PERMS]);
            assert.deepEqual(cloudDb.resolveProfilePerms(subAdmin, prof), [...ALL_PERMS]);
        }

        // Fuzz rapid grant/revoke cycles and assert immediate revocation
        for (let r = 0; r < 20; r += 1) {
            const targetProf = rng.pick(profiles);
            const randomPerms = rng.shuffle(ALL_PERMS).slice(0, rng.int(1, 5));
            cloudDb.setProfileGrant(userA.id, targetProf.id, randomPerms, { actor: boot1.user });
            const resolved = cloudDb.resolveProfilePerms(userA, targetProf);
            for (const p of randomPerms) {
                assert.ok(resolved.includes(p));
            }
            cloudDb.removeProfileGrant(userA.id, targetProf.id, { actor: boot1.user });
            assert.deepEqual(cloudDb.resolveProfilePerms(userA, targetProf), []);
        }

        // Project purge removes all grants for deleted project
        const purgeRes = cloudDb.removeAllGrantsForProject('proj-B', { actor: boot1.user });
        assert.equal(purgeRes.removed, 1);
        assert.deepEqual(cloudDb.resolveProfilePerms(userB, profiles[2]), []);

        // 7. Telemetry Events & Logs Ring-Buffer Overflow, Pruning & Malformed Payload Rejection
        const malformedEvents = [null, undefined, 42, 'raw-string', ['nested-array'], true, false];
        assert.deepEqual(cloudDb.insertTelemetryEvents(malformedEvents, { ip: '127.0.0.1', maxRows: 30 }), { inserted: 0 });
        assert.deepEqual(cloudDb.insertTelemetryEvents(null, { ip: '127.0.0.1', maxRows: 30 }), { inserted: 0 });

        // Circular context object must not crash insertTelemetryEvents
        const circular = { label: 'loop' };
        circular.self = circular;
        const circRes = cloudDb.insertTelemetryEvents(
            [{ level: 'ERROR', category: 'chaos', message: 'circular-ctx', context: circular }],
            { ip: '127.0.0.1', maxRows: 30 }
        );
        assert.equal(circRes.inserted, 1);

        // Overflow ring buffer: insert 120 events across 4 batches with maxRows=30 (also test >50 slice cap)
        const bigBatch = Array.from({ length: 65 }, (_, i) => ({
            level: rng.pick(['info', 'warn', 'error', 'fatal']),
            category: `cat_${i % 4}`,
            edition: i % 2 === 0 ? 'admin' : 'client',
            hostname: `host-${i % 5}`,
            message: `overflow-batch-1-${i}`,
            context: { idx: i, seed: CHAOS_SEED }
        }));
        const resBatch1 = cloudDb.insertTelemetryEvents(bigBatch, { ip: '198.51.100.9', maxRows: 30 });
        assert.equal(resBatch1.inserted, 50, 'single batch must cap at 50 events');

        for (let b = 0; b < 3; b += 1) {
            const batch = Array.from({ length: 25 }, (_, i) => ({
                level: 'error',
                category: 'ring_test',
                edition: 'client',
                hostname: `ring-host-${b}`,
                message: `ring-msg-${b}-${i}`
            }));
            cloudDb.insertTelemetryEvents(batch, { ip: '198.51.100.10', maxRows: 30 });
        }

        const listedEvents = cloudDb.listTelemetryEvents({ limit: 100 });
        assert.equal(listedEvents.stats.total, 30, 'telemetry_events ring buffer must prune down to maxRows=30');
        assert.equal(listedEvents.events.length, 30);

        // SQLi / LIKE wildcard safety in telemetry search
        const sqliSearch = cloudDb.listTelemetryEvents({ q: "' OR 1=1 -- %_\\" });
        assert.equal(sqliSearch.events.length, 0);

        // Telemetry logs malformed rejection + ring-buffer pruning
        const malformedLogs = [null, 123, {}, { content: '' }, { content: 12345 }, ['arr']];
        assert.deepEqual(cloudDb.insertTelemetryLogs(malformedLogs, { ip: '127.0.0.1', maxRows: 20 }), { inserted: 0 });

        for (let b = 0; b < 4; b += 1) {
            const logBatch = Array.from({ length: 15 }, (_, i) => ({
                source: i % 2 === 0 ? 'console' : 'stderr',
                filename: `app-${b}-${i}.log`,
                content: `line1-${b}-${i}\nline2-seed-${CHAOS_SEED}`
            }));
            cloudDb.insertTelemetryLogs(logBatch, { ip: '198.51.100.11', maxRows: 20, codec: 'zstd', edition: 'client' });
        }
        const listedLogs = cloudDb.listTelemetryLogs({ limit: 100 });
        assert.equal(listedLogs.stats.total, 20, 'telemetry_logs ring buffer must prune down to maxRows=20');
        assert.equal(listedLogs.logs.length, 20);
        assert.equal(cloudDb.listTelemetryLogs({ search: "' OR 1=1 -- %_" }).logs.length, 0);

        // 8. Delete non-owner users, run cleanupExpired, and verify SQLite PRAGMA integrity_check & foreign_key_check
        const toDelete = memberUsers[3];
        cloudDb.deleteUser(toDelete.id, { actor: boot1.user });
        assert.equal(cloudDb.getUserById(toDelete.id), null);

        const cleanup = cloudDb.cleanupExpired({ sessionRetentionMs: 0, maxAuditRows: 100 });
        assert.equal(typeof cleanup.deletedSessions, 'number');
        assert.equal(typeof cleanup.deletedAuditLogs, 'number');

        const integrityRows = cloudDb.db.prepare('PRAGMA integrity_check;').all();
        assert.equal(integrityRows.length, 1);
        assert.equal(integrityRows[0].integrity_check, 'ok', 'SQLite integrity_check must pass after heavy chaos');

        const fkRows = cloudDb.db.prepare('PRAGMA foreign_key_check;').all();
        assert.deepEqual(fkRows, [], 'SQLite foreign_key_check must report zero violations');

        // Verify exported constants sanity
        assert.ok(VALID_ROLES.includes('owner') && VALID_ROLES.includes('member'));
        assert.ok(normalizePerms(['unknown']).includes('view'));
        assert.equal(generateAdminUsername(12).length, 12);
        assert.equal(generateStrongPassword(16).length, 16);
        const h = await hashPasswordAsync('CheckHash123!');
        assert.equal(await verifyPasswordAsync('CheckHash123!', h), true);
        assert.equal(await verifyPasswordAsync('WrongHash123!', h), false);
    } finally {
        cloudDb.close();
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
    }
});

// ===========================================================================
// SUITE 2: knockd.mjs + knock-client.mjs Cryptographic UDP Knock Security Chaos
// ===========================================================================
test(`Suite 2 [seed=${CHAOS_SEED}]: knockd.mjs + knock-client.mjs cryptographic UDP knock security chaos`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x22222222);
    const secret = rng.hex(64);
    const wrongSecret = rng.hex(64);
    let fakeNow = 1_700_000_000_000;
    const windowMs = 5000;

    const allowed = [];
    const events = [];

    const server = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        secret,
        windowMs,
        allowTtlSec: 900,
        maxPacketsPerWindow: 2000,
        maxNonces: 1000,
        maxTrackedIps: 100,
        now: () => fakeNow,
        onAllowIp: (ip, ttlSec, meta) => {
            allowed.push({ ip, ttlSec, meta });
        },
        onEvent: (ev) => {
            events.push(ev);
        }
    });

    await server.start();

    // Reusable UDP sender bound to 127.0.0.1 to track stealth (zero replies)
    const clientSock1 = dgram.createSocket('udp4');
    let udpReplies = 0;
    clientSock1.on('message', () => { udpReplies += 1; });
    await new Promise((resolve, reject) => {
        clientSock1.once('error', reject);
        clientSock1.bind(0, '127.0.0.1', () => {
            clientSock1.removeListener('error', reject);
            resolve();
        });
    });

    // Optional second/third loopback source sockets for live multi-IP mid-sequence mixing
    const tryBindLoopback = async (ip) => {
        const s = dgram.createSocket('udp4');
        s.on('message', () => { udpReplies += 1; });
        try {
            await new Promise((resolve, reject) => {
                s.once('error', reject);
                s.bind(0, ip, () => {
                    s.removeListener('error', reject);
                    resolve();
                });
            });
            return s;
        } catch {
            try { s.close(); } catch {}
            return null;
        }
    };
    const clientSock2 = await tryBindLoopback('127.0.0.2');
    const clientSock3 = await tryBindLoopback('127.0.0.3');

    const sendPacket = async (sock, port, payload, waitEvent = true) => {
        const beforeCount = events.length;
        const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
        await new Promise((resolve, reject) => {
            sock.send(buf, port, '127.0.0.1', (err) => (err ? reject(err) : resolve()));
        });
        if (waitEvent) {
            const seen = await waitFor(() => events.length > beforeCount, 1500, 2);
            assert.equal(seen, true, 'knockd must process and classify every UDP datagram');
        }
    };

    try {
        const [p1, p2, p3] = server.ports;
        assert.equal(new Set([p1, p2, p3]).size, 3);

        // 1. Valid 3-step HMAC-SHA256 sequence via knock-client.mjs -> accepted
        const clientRes = await sendKnockSequence({
            host: '127.0.0.1',
            ports: [p1, p2, p3],
            secret,
            delayMs: 5,
            now: () => fakeNow
        });
        assert.equal(clientRes.ok, true);
        assert.equal(clientRes.sent.length, 3);
        const gotAllow = await waitFor(() => allowed.length === 1, 1500, 5);
        assert.equal(gotAllow, true, 'valid 3-step sequence must trigger onAllowIp');
        assert.equal(allowed[0].ip, '127.0.0.1');
        assert.equal(allowed[0].ttlSec, 900);
        assert.equal(server.listAllowedIps().length, 1);

        // Capture exact previously-accepted packets for replay attacks
        const acceptedPackets = clientRes.sent.map((item) =>
            buildKnockPacket({
                step: item.step,
                port: item.port,
                secret,
                timestampMs: item.timestampMs,
                nonce: item.nonce
            })
        );

        // 2. Fuzz 70+ adversarial attacks -> assert 100% rejection (allowed.length MUST stay 1!)
        let adversarialCount = 0;

        // 2a. Exact replay of previously accepted step 1/2/3 packets (6 attacks)
        for (let pass = 0; pass < 2; pass += 1) {
            for (let idx = 0; idx < 3; idx += 1) {
                const startLen = events.length;
                await sendPacket(clientSock1, [p1, p2, p3][idx], acceptedPackets[idx]);
                const lastEv = events[events.length - 1];
                assert.equal(lastEv.type, 'reject');
                assert.equal(lastEv.reason, 'replay');
                assert.ok(events.length > startLen);
                adversarialCount += 1;
            }
        }

        // 2b. Out-of-order sequences (2->1->3, 1->3->2, 3->2->1, 2->3, 1->3) (12 attacks)
        const badOrders = [
            [2, 1, 3],
            [1, 3, 2],
            [3, 2, 1],
            [2, 3],
            [1, 3]
        ];
        const portByStep = { 1: p1, 2: p2, 3: p3 };
        for (const order of badOrders) {
            for (const step of order) {
                const pkt = buildKnockPacket({
                    step,
                    port: portByStep[step],
                    secret,
                    timestampMs: fakeNow,
                    nonce: rng.hex(16)
                });
                await sendPacket(clientSock1, portByStep[step], pkt);
                adversarialCount += 1;
            }
            // Flush any dangling step-1 state via an invalid packet so sequences don't accidentally chain
            await sendPacket(clientSock1, p1, 'reset-invalid');
        }
        assert.equal(allowed.length, 1, 'no out-of-order sequence may ever allow IP');

        // 2c. Wrong step signed for target port (6 attacks)
        for (const [sentStep, targetIdx] of [[2, 0], [3, 0], [1, 1], [3, 1], [1, 2], [2, 2]]) {
            const targetPort = [p1, p2, p3][targetIdx];
            const pkt = buildKnockPacket({
                step: sentStep,
                port: targetPort,
                secret,
                timestampMs: fakeNow,
                nonce: rng.hex(16)
            });
            await sendPacket(clientSock1, targetPort, pkt);
            assert.equal(events[events.length - 1].type, 'reject');
            assert.equal(events[events.length - 1].reason, 'wrong_step_for_port');
            adversarialCount += 1;
        }

        // 2d. Expired / future clock-skew timestamps beyond ±clockSkewMs (60s) (12 attacks)
        const clockSkewMs = server.getConfig().clockSkewMs;
        const skewOffsets = [
            -(clockSkewMs + 1),
            clockSkewMs + 1,
            -(clockSkewMs + 5_000),
            clockSkewMs + 5_000,
            -3_600_000,
            3_600_000,
            -rng.int(clockSkewMs + 1_000, 180_000),
            rng.int(clockSkewMs + 1_000, 180_000),
            -86_400_000,
            86_400_000,
            -(clockSkewMs + 60_000),
            clockSkewMs + 60_000
        ];
        for (let i = 0; i < skewOffsets.length; i += 1) {
            const step = (i % 3) + 1;
            const port = portByStep[step];
            const pkt = buildKnockPacket({
                step,
                port,
                secret,
                timestampMs: fakeNow + skewOffsets[i],
                nonce: rng.hex(16)
            });
            await sendPacket(clientSock1, port, pkt);
            assert.equal(events[events.length - 1].type, 'reject');
            assert.equal(events[events.length - 1].reason, 'timestamp_skew');
            adversarialCount += 1;
        }

        // 2e. Window expiration mid-sequence: step 1 valid, advance clock > windowMs, step 2 rejected
        const s1Nonce = rng.hex(16);
        await sendPacket(clientSock1, p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: fakeNow, nonce: s1Nonce }));
        fakeNow += windowMs + 50;
        await sendPacket(clientSock1, p2, buildKnockPacket({ step: 2, port: p2, secret, timestampMs: fakeNow, nonce: rng.hex(16) }));
        assert.equal(events[events.length - 1].type, 'reject');
        assert.equal(events[events.length - 1].reason, 'window_expired');
        adversarialCount += 1;

        // 2f. Wrong HMAC secret & single-bit flipped HMAC signatures (16 attacks)
        const noncesBeforeInvalidHmac = server._getStats().cachedNonces;
        for (let i = 0; i < 6; i += 1) {
            const step = (i % 3) + 1;
            const port = portByStep[step];
            const badPkt = buildKnockPacket({
                step,
                port,
                secret: i % 2 === 0 ? wrongSecret : `${secret.slice(0, -1)}${secret.endsWith('0') ? '1' : '0'}`,
                timestampMs: fakeNow,
                nonce: rng.hex(16)
            });
            await sendPacket(clientSock1, port, badPkt);
            assert.equal(events[events.length - 1].type, 'reject');
            assert.equal(events[events.length - 1].reason, 'hmac');
            adversarialCount += 1;
        }

        for (let i = 0; i < 10; i += 1) {
            const step = (i % 3) + 1;
            const port = portByStep[step];
            const validPkt = buildKnockPacket({
                step,
                port,
                secret,
                timestampMs: fakeNow,
                nonce: rng.hex(16)
            });
            const parts = validPkt.split(':');
            const hmacBytes = Buffer.from(parts[4], 'hex');
            const byteIdx = rng.int(0, hmacBytes.length - 1);
            const bitMask = 1 << rng.int(0, 7);
            hmacBytes[byteIdx] ^= bitMask;
            parts[4] = hmacBytes.toString('hex');
            await sendPacket(clientSock1, port, parts.join(':'));
            assert.equal(events[events.length - 1].type, 'reject');
            assert.equal(events[events.length - 1].reason, 'hmac');
            adversarialCount += 1;
        }
        assert.equal(
            server._getStats().cachedNonces,
            noncesBeforeInvalidHmac,
            'invalid HMAC packets must NEVER pollute replay nonce cache'
        );

        // 2g. Truncated, binary-garbage, malformed, and oversized UDP datagrams (18 attacks)
        const garbagePayloads = [
            Buffer.alloc(0),
            Buffer.from('v1:1'),
            Buffer.from('v2:1:' + fakeNow + ':' + rng.hex(16) + ':' + rng.hex(64)),
            Buffer.from('v1:0:' + fakeNow + ':' + rng.hex(16) + ':' + rng.hex(64)),
            Buffer.from('v1:4:' + fakeNow + ':' + rng.hex(16) + ':' + rng.hex(64)),
            Buffer.from('v1:1:notats:' + rng.hex(16) + ':' + rng.hex(64)),
            Buffer.from('v1:1:' + fakeNow + ':SHORTNONCE:' + rng.hex(64)),
            Buffer.from('v1:1:' + fakeNow + ':' + rng.hex(16) + ':nothex'),
            Buffer.from('v1:1:' + fakeNow + ':' + rng.hex(16).toUpperCase() + ':' + rng.hex(64)),
            Buffer.from('v1:1:' + fakeNow + ':' + rng.hex(16) + ':' + rng.hex(32)),
            Buffer.alloc(MAX_PACKET_BYTES + 1, 0x41),
            Buffer.alloc(1400, 0xff),
            Buffer.from([0x00, 0xff, 0xfe, 0x00, 0x01, 0x02]),
            rng.bytes(48),
            rng.bytes(128),
            rng.bytes(MAX_PACKET_BYTES + 64),
            Buffer.from(':::::'),
            Buffer.from('v1:1:' + fakeNow + ':' + rng.hex(16) + ':' + rng.hex(64) + ':extra')
        ];
        const noncesBeforeGarbage = server._getStats().cachedNonces;
        for (let i = 0; i < garbagePayloads.length; i += 1) {
            const port = [p1, p2, p3][i % 3];
            await sendPacket(clientSock1, port, garbagePayloads[i]);
            assert.equal(events[events.length - 1].type, 'reject');
            adversarialCount += 1;
        }
        assert.equal(server._getStats().cachedNonces, noncesBeforeGarbage, 'garbage datagrams must not pollute nonce cache');
        assert.ok(adversarialCount >= 65, `expected >=65 adversarial attacks, ran ${adversarialCount}`);

        // 2h. Mixed source IPs mid-sequence (live loopback multi-IP on Linux)
        if (process.platform === 'linux') {
            assert.ok(clientSock2 && clientSock3, 'Linux loopback 127.0.0.2 / 127.0.0.3 should be bindable');
        }
        if (clientSock2) {
            // 127.0.0.1 sends step 1, 127.0.0.2 sends step 2, 127.0.0.1 sends step 3 -> rejected!
            await sendPacket(clientSock1, p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: fakeNow, nonce: rng.hex(16) }));
            await sendPacket(clientSock2, p2, buildKnockPacket({ step: 2, port: p2, secret, timestampMs: fakeNow, nonce: rng.hex(16) }));
            assert.equal(events[events.length - 1].type, 'reject');
            assert.equal(events[events.length - 1].reason, 'out_of_order');
            await sendPacket(clientSock1, p3, buildKnockPacket({ step: 3, port: p3, secret, timestampMs: fakeNow, nonce: rng.hex(16) }));
            assert.equal(events[events.length - 1].type, 'reject');
            assert.equal(events[events.length - 1].reason, 'out_of_order');

            // 127.0.0.2 sends step 1 & 2, 127.0.0.1 (or 127.0.0.3) sends step 3 -> rejected!
            const thirdSock = clientSock3 || clientSock1;
            await sendPacket(clientSock2, p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: fakeNow, nonce: rng.hex(16) }));
            await sendPacket(clientSock2, p2, buildKnockPacket({ step: 2, port: p2, secret, timestampMs: fakeNow, nonce: rng.hex(16) }));
            await sendPacket(thirdSock, p3, buildKnockPacket({ step: 3, port: p3, secret, timestampMs: fakeNow, nonce: rng.hex(16) }));
            assert.equal(events[events.length - 1].type, 'reject');
            assert.equal(events[events.length - 1].reason, 'out_of_order');
        }

        // Wait briefly to confirm zero delayed allows & 100% UDP stealth
        await sleep(40);
        assert.equal(allowed.length, 1, 'ZERO adversarial attacks may trigger allowIp');
        assert.equal(udpReplies, 0, 'knockd must remain 100% stealth with zero UDP replies');

        // 3. Pure parser & token codec boundary fuzzing
        assert.equal(parseAndVerifyKnockPacket(Buffer.alloc(0), { secret, expectedPort: p1 }).reason, 'size');
        assert.equal(computeKnockHmac(secret, 1, p1, fakeNow, '0123456789abcdef').length, 64);
        assert.equal(normalizeAndValidateIp('::ffff:127.0.0.1')?.ip, '127.0.0.1');
        assert.equal(normalizeAndValidateIp('127.0.0.1; rm -rf /'), null);

        const validTok = encodeKnockToken({ host: '127.0.0.1', ports: [p1, p2, p3], secret });
        assert.deepEqual(decodeKnockToken(validTok).ports, [p1, p2, p3]);
        for (const badTok of ['', '!!!not-base64', Buffer.from('{}').toString('base64url'), Buffer.from('{"host":"a","ports":[1,1,2],"secret":"x"}').toString('base64url')]) {
            assert.throws(() => decodeKnockToken(badTok));
        }

        // 4. Nonce / state table bounded memory & sweep under flood
        let capNow = 1_750_000_000_000;
        const capEvents = [];
        const capServer = createKnockServer({
            bindHost: '127.0.0.1',
            ports: [0, 0, 0],
            secret,
            windowMs: 2000,
            maxNonces: 100,
            maxTrackedIps: 10,
            maxPacketsPerWindow: 500,
            now: () => capNow,
            onAllowIp: () => {},
            onEvent: (ev) => capEvents.push(ev)
        });
        await capServer.start();
        try {
            const [cp1] = capServer.ports;
            // Flood 140 valid-HMAC step-1 packets with distinct nonces -> cachedNonces must NEVER exceed 100
            for (let i = 0; i < 140; i += 1) {
                const before = capEvents.length;
                const pkt = buildKnockPacket({ step: 1, port: cp1, secret, timestampMs: capNow, nonce: rng.hex(16) });
                await new Promise((resolve, reject) => {
                    clientSock1.send(Buffer.from(pkt, 'utf8'), cp1, '127.0.0.1', (err) => (err ? reject(err) : resolve()));
                });
                await waitFor(() => capEvents.length > before, 1000, 2);
                const stats = capServer._getStats();
                assert.ok(stats.cachedNonces <= 100, `cachedNonces blew up to ${stats.cachedNonces}`);
                assert.ok(stats.trackedIps <= 10);
                assert.ok(stats.rateBuckets <= 10);
            }
            // Advance past nonce TTL (2 * clockSkewMs + windowMs) and sweep -> tables drain completely to 0
            capNow += 130_000;
            capServer.sweepExpired();
            const afterSweep = capServer._getStats();
            assert.equal(afterSweep.cachedNonces, 0);
            assert.equal(afterSweep.trackedIps, 0);
            assert.equal(afterSweep.rateBuckets, 0);
        } finally {
            await capServer.stop();
        }
    } finally {
        const closeSock = (s) => s ? new Promise((r) => { try { s.close(() => r()); } catch { r(); } }) : Promise.resolve();
        await Promise.all([closeSock(clientSock1), closeSock(clientSock2), closeSock(clientSock3)]);
        await server.stop();
    }
});

// ===========================================================================
// SUITE 3: updater.mjs Malicious Release Tarball & Rollback Chaos
// ===========================================================================
test(`Suite 3 [seed=${CHAOS_SEED}]: updater.mjs malicious release tarball, syntax preflight & rollback chaos`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x33333333);
    const sandboxRoot = makeSubTmpDir('suite3-mock-opt-cloud');
    const sqliteSentinel = `LIVE_SQLITE_SENTINEL_${CHAOS_SEED}_${rng.hex(8)}`;
    const envSentinel = `CLOUD_SECRET=keep-strictly-intact-${CHAOS_SEED}\n`;
    const browserHomeSentinel = `BROWSER_PROFILE_DATA_${CHAOS_SEED}\n`;
    const initialGatewayCode = `export const GW_VER = 'v1-${CHAOS_SEED}';\n`;
    const initialServerCode = `export const DESKTOP_VER = 'v1-${CHAOS_SEED}';\n`;
    const initialHtml = `<!doctype html><h1>v1-${CHAOS_SEED}</h1>\n`;

    // Populate isolated mock /opt/camoufox-cloud sandbox
    fs.mkdirSync(path.join(sandboxRoot, 'cloud-server', 'public'), { recursive: true });
    fs.mkdirSync(path.join(sandboxRoot, 'cloud-server', 'data'), { recursive: true });
    fs.mkdirSync(path.join(sandboxRoot, 'desktop'), { recursive: true });
    fs.mkdirSync(path.join(sandboxRoot, 'src'), { recursive: true });
    fs.mkdirSync(path.join(sandboxRoot, 'shared'), { recursive: true });
    fs.mkdirSync(path.join(sandboxRoot, 'browser-home'), { recursive: true });

    fs.writeFileSync(path.join(sandboxRoot, 'package.json'), JSON.stringify({ name: 'mock-cloud', version: '1.0.0', type: 'module' }, null, 2));
    fs.writeFileSync(path.join(sandboxRoot, 'desktop', 'package.json'), JSON.stringify({ name: 'mock-ui', version: '1.1.0', type: 'module' }, null, 2));
    fs.writeFileSync(path.join(sandboxRoot, 'cloud-server', 'gateway.mjs'), initialGatewayCode);
    fs.writeFileSync(path.join(sandboxRoot, 'cloud-server', 'public', 'index.html'), initialHtml);
    fs.writeFileSync(path.join(sandboxRoot, 'cloud-server', 'data', 'cloud-gateway.sqlite'), sqliteSentinel);
    fs.writeFileSync(path.join(sandboxRoot, 'cloud-server', 'data', 'initial-admin.json'), '{"username":"owner1234567"}');
    fs.writeFileSync(path.join(sandboxRoot, 'desktop', 'server.mjs'), initialServerCode);
    fs.writeFileSync(path.join(sandboxRoot, '.env'), envSentinel);
    fs.writeFileSync(path.join(sandboxRoot, 'browser-home', 'sentinel.txt'), browserHomeSentinel);

    const beforeSnapshot = snapshotTree(sandboxRoot);

    let activeStreamsCount = 0;
    const restartCalls = [];
    const auditEvents = [];

    const updater = createCloudUpdater({
        appRoot: sandboxRoot,
        maxArchiveBytes: 2 * 1024 * 1024,
        maxBackups: 3,
        restartDelayMs: 5,
        getActiveStreamCount: () => activeStreamsCount,
        restartHook: (payload) => { restartCalls.push(payload); },
        onAudit: (ev, detail) => { auditEvents.push({ ev, detail }); }
    });

    try {
        // (a) Path traversal & absolute path attacks
        const traversalCases = [
            { name: '../evil.js', expected: 'PATH_TRAVERSAL_FORBIDDEN' },
            { name: 'cloud-server/../../evil.js', expected: 'PATH_TRAVERSAL_FORBIDDEN' },
            { name: 'desktop/a/b/../../../escape.mjs', expected: 'PATH_TRAVERSAL_FORBIDDEN' },
            { name: '/etc/passwd', expected: 'ABSOLUTE_PATH_FORBIDDEN' },
            { name: '/tmp/evil-cloud.mjs', expected: 'ABSOLUTE_PATH_FORBIDDEN' },
            { name: 'cloud-server\\..\\evil.js', expected: 'INVALID_ARCHIVE_PATH' }
        ];
        for (const tc of traversalCases) {
            const buf = buildCustomTarGz([{ name: tc.name, content: 'throw new Error("pwned");\n' }]);
            await assert.rejects(
                () => updater.applyTarballBuffer(buf),
                (err) => err?.code === tc.expected,
                `expected ${tc.expected} for entry ${tc.name}`
            );
        }

        // (b) Symlink & hardlink escape attacks
        const symlinkEscape1 = buildCustomTarGz([
            { name: 'cloud-server/public/index.html', content: '<h1>ok</h1>\n' },
            { name: 'cloud-server/evil-sym', typeFlag: '2', linkName: '/etc/passwd' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(symlinkEscape1),
            (err) => err?.code === 'SYMLINK_FORBIDDEN'
        );

        const symlinkEscape2 = buildCustomTarGz([
            { name: 'desktop/link.mjs', typeFlag: '2', linkName: '../.env' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(symlinkEscape2),
            (err) => err?.code === 'SYMLINK_FORBIDDEN'
        );

        const hardlinkEscape = buildCustomTarGz([
            { name: 'cloud-server/public/index.html', content: '<h1>ok</h1>\n' },
            { name: 'cloud-server/hard-ref', typeFlag: '1', linkName: 'cloud-server/public/index.html' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(hardlinkEscape),
            (err) => err?.code === 'HARDLINK_FORBIDDEN'
        );

        // (c) Forbidden / protected & non-allowlisted target paths
        const forbiddenCases = [
            { name: 'cloud-server/data/cloud-gateway.sqlite', expected: 'PROTECTED_PATH_FORBIDDEN' },
            { name: './cloud-server/data/initial-admin.json', expected: 'PROTECTED_PATH_FORBIDDEN' },
            { name: '.env', expected: 'PROTECTED_PATH_FORBIDDEN' },
            { name: '.env.production', expected: 'PROTECTED_PATH_FORBIDDEN' },
            { name: 'cloud-server/.env.local', expected: 'PROTECTED_PATH_FORBIDDEN' },
            { name: '.git/HEAD', expected: 'PROTECTED_PATH_FORBIDDEN' },
            { name: 'browser-home/x', expected: 'PATH_NOT_ALLOWLISTED' },
            { name: 'browser-home/sentinel.txt', expected: 'PATH_NOT_ALLOWLISTED' },
            { name: 'ops/secret.mjs', expected: 'PATH_NOT_ALLOWLISTED' },
            { name: 'random-unlisted/payload.js', expected: 'PATH_NOT_ALLOWLISTED' }
        ];
        for (const fc of forbiddenCases) {
            assert.equal(isAllowedRelativePath(fc.name.replace(/^\.\//, '')), false);
            const buf = buildCustomTarGz([{ name: fc.name, content: 'OVERWRITTEN' }]);
            await assert.rejects(
                () => updater.applyTarballBuffer(buf),
                (err) => err?.code === fc.expected,
                `expected ${fc.expected} for ${fc.name}`
            );
        }

        // (d) Corrupted, truncated, empty & oversized gzip archives
        await assert.rejects(
            () => updater.applyTarballBuffer(Buffer.alloc(0)),
            (err) => err?.code === 'EMPTY_ARCHIVE'
        );
        for (let i = 0; i < 6; i += 1) {
            const garbage = rng.bytes(rng.int(32, 512));
            await assert.rejects(
                () => updater.applyTarballBuffer(garbage),
                (err) => err?.code === 'INVALID_TARBALL'
            );
        }
        const validSampleTar = buildCustomTarGz([
            { name: 'cloud-server/public/index.html', content: `<h1>${'x'.repeat(2048)}</h1>\n` }
        ]);
        for (const frac of [0.25, 0.5, 0.8]) {
            const truncated = validSampleTar.subarray(0, Math.max(10, Math.floor(validSampleTar.length * frac)));
            await assert.rejects(
                () => updater.applyTarballBuffer(truncated),
                (err) => err?.code === 'INVALID_TARBALL' || err?.code === 'EXTRACT_FAILED'
            );
        }
        await assert.rejects(
            () => updater.applyTarballBuffer(Buffer.alloc(2 * 1024 * 1024 + 64, 0x00)),
            (err) => err?.code === 'ARCHIVE_TOO_LARGE' && err?.status === 413
        );
        const dirOnlyTar = buildCustomTarGz([{ name: 'cloud-server/public/', typeFlag: '5' }]);
        await assert.rejects(
            () => updater.applyTarballBuffer(dirOnlyTar),
            (err) => err?.code === 'EMPTY_ARCHIVE'
        );

        // (e) SHA-256 mismatch & invalid SHA-256 format
        const goodSha = sha256Hex(validSampleTar);
        const flippedSha = `${goodSha[0] === '0' ? '1' : '0'}${goodSha.slice(1)}`;
        await assert.rejects(
            () => updater.applyTarballBuffer(validSampleTar, { sha256: flippedSha }),
            (err) => err?.code === 'SHA256_MISMATCH'
        );
        await assert.rejects(
            () => updater.applyTarballBuffer(validSampleTar, { sha256: 'not-valid-sha256!' }),
            (err) => err?.code === 'INVALID_SHA256'
        );

        // (f) JavaScript syntax-broken desktop/server.mjs & cloud-server/gateway.mjs -> rejected before touching sandbox!
        const brokenDesktopTar = buildCustomTarGz([
            { name: 'cloud-server/public/index.html', content: '<h1>SHOULD_NOT_LAND</h1>\n' },
            { name: 'desktop/server.mjs', content: 'export function brokenSyntax( { return ;;;;\n' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(brokenDesktopTar, { sha256: sha256Hex(brokenDesktopTar) }),
            (err) => err?.code === 'SYNTAX_CHECK_FAILED' && err?.status === 422 && err?.failedFile === 'desktop/server.mjs'
        );

        const brokenGatewayTar = buildCustomTarGz([
            { name: 'cloud-server/gateway.mjs', content: 'const x = [[[unclosed;\n' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(brokenGatewayTar, { sha256: sha256Hex(brokenGatewayTar) }),
            (err) => err?.code === 'SYNTAX_CHECK_FAILED' && err?.status === 422 && err?.failedFile === 'cloud-server/gateway.mjs'
        );

        // Assert sandbox is 100% UNTOUCHED after ALL adversarial rejections (a)-(f)
        const afterAdversarialSnapshot = snapshotTree(sandboxRoot);
        assert.deepEqual(
            afterAdversarialSnapshot,
            beforeSnapshot,
            'ALL sandbox files must remain 100% untouched after adversarial rejections'
        );

        // (g) Valid allowlisted update -> succeeds cleanly, creates backup, preserves cloud-server/data/ & .env & browser-home/
        const validCodeTar = buildCustomTarGz([
            { name: 'desktop/package.json', content: JSON.stringify({ name: 'mock-ui', version: '1.2.0', type: 'module' }, null, 2) },
            { name: 'desktop/server.mjs', content: `export const DESKTOP_VER = 'v2-${CHAOS_SEED}';\n` },
            { name: 'cloud-server/gateway.mjs', content: `export const GW_VER = 'v2-${CHAOS_SEED}';\n` },
            { name: 'cloud-server/public/index.html', content: `<!doctype html><h1>v2-${CHAOS_SEED}</h1>\n` }
        ]);
        const validSha = sha256Hex(validCodeTar);

        // Simulate active streams -> deferred restart until streams drain
        activeStreamsCount = 2;
        const applyRes = await updater.applyTarballBuffer(validCodeTar, {
            sha256: validSha,
            deferWhenBusy: true,
            force: false,
            actor: 'chaos-admin'
        });
        assert.equal(applyRes.ok, true);
        assert.equal(applyRes.version, '1.2.0');
        assert.equal(applyRes.previousVersion, '1.1.0');
        assert.equal(applyRes.deferred, true);
        assert.equal(applyRes.mode, 'deferred-restart');
        assert.ok(applyRes.backupFile && applyRes.backupFile.startsWith('backup-'));
        assert.equal(restartCalls.length, 0);

        // New code landed
        assert.equal(fs.readFileSync(path.join(sandboxRoot, 'desktop', 'server.mjs'), 'utf8'), `export const DESKTOP_VER = 'v2-${CHAOS_SEED}';\n`);
        assert.equal(fs.readFileSync(path.join(sandboxRoot, 'cloud-server', 'gateway.mjs'), 'utf8'), `export const GW_VER = 'v2-${CHAOS_SEED}';\n`);

        // Protected paths strictly preserved
        assert.equal(fs.readFileSync(path.join(sandboxRoot, 'cloud-server', 'data', 'cloud-gateway.sqlite'), 'utf8'), sqliteSentinel);
        assert.equal(fs.readFileSync(path.join(sandboxRoot, '.env'), 'utf8'), envSentinel);
        assert.equal(fs.readFileSync(path.join(sandboxRoot, 'browser-home', 'sentinel.txt'), 'utf8'), browserHomeSentinel);

        // Drain streams -> deferred restart hook fires
        activeStreamsCount = 0;
        const drainRes = updater.notifyStreamCountChanged(0);
        assert.equal(drainRes.scheduled, true);
        const restarted = await waitFor(() => restartCalls.length === 1, 1000, 5);
        assert.equal(restarted, true);

        // Adversarial rollback names rejected
        await assert.rejects(
            () => updater.rollback({ backupName: '../evil.tar.gz' }),
            (err) => err?.code === 'INVALID_BACKUP_NAME'
        );
        await assert.rejects(
            () => updater.rollback({ backupName: 'backup-nonexistent.tar.gz' }),
            (err) => err?.code === 'BACKUP_NOT_FOUND'
        );

        // Valid rollback restores v1 while STILL preserving cloud-server/data/ and .env
        const rbRes = await updater.rollback({ backupName: applyRes.backupFile, force: true, actor: 'chaos-admin' });
        assert.equal(rbRes.ok, true);
        assert.equal(rbRes.rolledBackTo, applyRes.backupFile);
        assert.equal(fs.readFileSync(path.join(sandboxRoot, 'desktop', 'server.mjs'), 'utf8'), initialServerCode);
        assert.equal(fs.readFileSync(path.join(sandboxRoot, 'cloud-server', 'gateway.mjs'), 'utf8'), initialGatewayCode);
        assert.equal(fs.readFileSync(path.join(sandboxRoot, 'cloud-server', 'data', 'cloud-gateway.sqlite'), 'utf8'), sqliteSentinel);
        assert.equal(fs.readFileSync(path.join(sandboxRoot, '.env'), 'utf8'), envSentinel);
        assert.equal(fs.readFileSync(path.join(sandboxRoot, 'browser-home', 'sentinel.txt'), 'utf8'), browserHomeSentinel);

        // Release asset resolution blocks traversal & latest.json
        for (const badAsset of ['', 'latest.json', '../latest.json', '../../etc/passwd', 'a/b.dmg', 'a\\b.dmg']) {
            assert.equal(updater.resolveReleaseAsset(badAsset), null);
        }
        assert.ok(auditEvents.length >= 2);
    } finally {
        updater.cancelPendingRestart();
        await sleep(20);
        try { fs.rmSync(sandboxRoot, { recursive: true, force: true }); } catch {}
    }
});

// ===========================================================================
// SUITE 4: stream-manager.mjs Slot Exhaustion, Concurrency & Crash-Cleanup Chaos
// ===========================================================================
test(`Suite 4 [seed=${CHAOS_SEED}]: stream-manager.mjs slot exhaustion, open/close churn, idle reaper & crash cleanup chaos`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x44444444);

    // 1. Concurrent allocateDisplaySlot up to exact limit + exhaustion (with pre-occupied lock & port)
    const usedDisplays = new Set();
    const blockedLockDisplay = 62;
    const blockedTcpDisplay = 65;
    const allocTasks = Array.from({ length: 12 }, (_, idx) =>
        allocateDisplaySlot(usedDisplays, {
            startNum: 60,
            endNum: 67, // 8 slots total, 2 blocked -> 6 usable
            useUnixSocket: false,
            pathExists: (p) => p === `/tmp/.X${blockedLockDisplay}-lock`,
            checkPortFree: async (port) => {
                await sleep(rng.int(1, 15));
                return port !== 5900 + blockedTcpDisplay;
            }
        }).then((slot) => ({ idx, slot }))
    );
    const allocSettled = await Promise.allSettled(allocTasks);
    const allocated = allocSettled.filter((r) => r.status === 'fulfilled').map((r) => r.value.slot);
    const rejected = allocSettled.filter((r) => r.status === 'rejected');

    assert.equal(allocated.length, 6, 'exactly 6 free display slots must be allocated');
    assert.equal(rejected.length, 6, 'excess 6 concurrent callers must reject cleanly on exhaustion');
    const uniqueDisplayNums = new Set(allocated.map((s) => s.displayNum));
    assert.equal(uniqueDisplayNums.size, 6, 'zero duplicate display slots under concurrency');
    assert.equal(usedDisplays.has(blockedLockDisplay), false);
    assert.equal(usedDisplays.has(blockedTcpDisplay), false);
    for (const rej of rejected) {
        assert.match(String(rej.reason?.message || rej.reason), /没有空闲的云端显示槽位/);
    }

    // 2. Full createCloudStreamManager chaos: slot exhaustion, rapid churn, idle reaper & crash cleanup
    let fakeNow = 5_000_000;
    const spawnedProcs = [];
    const createdTmpDirs = new Set();
    const audits = [];
    const stopRpcs = [];
    const runningBackendProfiles = new Set();
    let failNextLaunchFor = new Set();
    let stubbornOpenboxNext = false;
    let pendingGate = null;

    const mgr = createCloudStreamManager({
        useUnixSocket: true,
        displayStart: 70,
        displayEnd: 75, // 6 total display slots
        reaperIntervalMs: 0,
        openboxSettleMs: 0,
        startupGraceMs: 15_000,
        neverConnectedTimeoutMs: 60_000,
        idleTimeoutMs: 180_000,
        terminateTimeoutMs: 40,
        nowImpl: () => fakeNow,
        pathExistsImpl: () => false,
        onAudit: (ev) => audits.push(ev),
        spawnImpl: (cmd, args) => {
            const ignoreSigterm = cmd === 'openbox' && stubbornOpenboxNext;
            if (ignoreSigterm) stubbornOpenboxNext = false;
            const proc = createFakeProcess({ ignoreSigterm });
            if (cmd === 'Xvnc') {
                const idx = args.indexOf('-rfbunixpath');
                if (idx >= 0 && args[idx + 1]) {
                    createdTmpDirs.add(path.dirname(args[idx + 1]));
                }
            }
            spawnedProcs.push({ cmd, args, proc });
            return proc;
        },
        waitForEndpointImpl: async () => true,
        backendRpc: async (method, params) => {
            if (method === 'launch') {
                if (pendingGate && params.profileId === pendingGate.profileId) {
                    await pendingGate.deferred.promise;
                }
                if (failNextLaunchFor.has(params.profileId)) {
                    failNextLaunchFor.delete(params.profileId);
                    throw new Error(`simulated_launch_boom:${params.profileId}`);
                }
                runningBackendProfiles.add(params.profileId);
                return { ok: true };
            }
            if (method === 'stop') {
                runningBackendProfiles.delete(params.profileId);
                stopRpcs.push(params.profileId);
                return { ok: true };
            }
            if (method === 'profiles') {
                return [...runningBackendProfiles].map((id) => ({ id, running: true }));
            }
            return { ok: true };
        }
    });

    const users = [
        { id: 'u-1', username: 'alice', role: 'member' },
        { id: 'u-2', username: 'bob', role: 'member' },
        { id: 'u-3', username: 'carol', role: 'member' },
        { id: 'u-admin', username: 'admin0', role: 'admin' }
    ];

    try {
        // 2a. Concurrent saturation: fire 10 distinct profiles into 6 slots
        const satResults = await Promise.allSettled(
            Array.from({ length: 10 }, (_, i) =>
                mgr.startStreamSession({ profileId: `sat-${i}`, user: users[i % 3] })
            )
        );
        const satOk = satResults.filter((r) => r.status === 'fulfilled');
        const satFail = satResults.filter((r) => r.status === 'rejected');
        assert.equal(satOk.length, 6);
        assert.equal(satFail.length, 4);
        assert.equal(new Set(mgr.listSessions().map((s) => s.display)).size, 6);

        // Close all 6 saturated sessions and confirm full slot & tmpDir cleanup
        await Promise.all(satOk.map((r) => mgr.stopStreamSession(r.value.profileId)));
        assert.equal(mgr.listSessions().length, 0);
        for (const d of createdTmpDirs) {
            assert.equal(fs.existsSync(d), false, `tmpDir leaked after stop: ${d}`);
        }

        // 2b. Rapid open/close/conflict/failure churn (40 randomized operations)
        const churnProfileIds = ['churn-0', 'churn-1', 'churn-2', 'churn-3', 'churn-4', 'churn-5', 'churn-6'];
        for (let step = 0; step < 40; step += 1) {
            const pid = rng.pick(churnProfileIds);
            const active = mgr.getSession(pid);
            const action = rng.int(0, 3);

            if (active && action === 0) {
                // Conflict check by another non-admin user
                const otherUser = users.find((u) => u.role === 'member' && u.id !== active.userId);
                await assert.rejects(
                    () => mgr.startStreamSession({ profileId: pid, user: otherUser }),
                    (err) => err?.status === 409 && err?.code === 'profile_in_use'
                );
            } else if (active && action === 1) {
                await mgr.stopStreamSession(pid, { reason: 'churn_stop' });
                assert.equal(mgr.getSession(pid), null);
            } else if (!active && action === 2) {
                // Inject launch failure and confirm rollback frees slot
                failNextLaunchFor.add(pid);
                await assert.rejects(
                    () => mgr.startStreamSession({ profileId: pid, user: rng.pick(users) }),
                    /simulated_launch_boom|没有空闲的云端显示槽位/
                );
                assert.equal(mgr.getSession(pid), null);
            } else {
                const u = active ? users.find((x) => x.id === active.userId) : rng.pick(users);
                if (mgr.listSessions().length < 6 || active) {
                    const s = await mgr.startStreamSession({ profileId: pid, user: u });
                    assert.ok(s.displayNum >= 70 && s.displayNum <= 75);
                } else {
                    await assert.rejects(
                        () => mgr.startStreamSession({ profileId: pid, user: u }),
                        /没有空闲的云端显示槽位/
                    );
                }
            }
            // Invariant at every single churn step: distinct displays, <= 6 sessions
            const curList = mgr.listSessions();
            assert.ok(curList.length <= 6);
            assert.equal(new Set(curList.map((s) => s.display)).size, curList.length);
        }

        // Drain all churn sessions cleanly
        for (const s of [...mgr.listSessions()]) {
            await mgr.stopStreamSession(s.profileId);
        }
        assert.equal(mgr.listSessions().length, 0);

        // 2c. Idle-timeout & never-connected reclamation via deterministic clock
        const sNever = await mgr.startStreamSession({ profileId: 'idle-never', user: users[0] });
        const sViewed = await mgr.startStreamSession({ profileId: 'idle-viewed', user: users[1] });
        const sActive = await mgr.startStreamSession({ profileId: 'idle-active', user: users[2] });

        const wsViewed = createFakeWs();
        const wsActive = createFakeWs();
        mgr.registerWsClient(sViewed.profileId, { ws: wsViewed, userId: users[1].id, sessionId: 'ws-v1' });
        mgr.registerWsClient(sActive.profileId, { ws: wsActive, userId: users[2].id, sessionId: 'ws-a1' });

        // +60s -> sNever reaped (neverConnectedTimeoutMs=60s), others stay alive
        fakeNow += 60_000;
        await mgr._runReaperTick();
        assert.equal(mgr.getSession(sNever.profileId), null, 'never-connected session must be reaped');
        assert.ok(mgr.getSession(sViewed.profileId));
        assert.ok(mgr.getSession(sActive.profileId));

        // Viewer disconnects from sViewed
        wsViewed.emit('close');
        fakeNow += 170_000;
        await mgr._runReaperTick();
        assert.ok(mgr.getSession(sViewed.profileId), 'must not reap before idleTimeoutMs');

        fakeNow += 15_000;
        await mgr._runReaperTick();
        assert.equal(mgr.getSession(sViewed.profileId), null, 'abandoned session must be reaped at idleTimeoutMs');
        assert.ok(mgr.getSession(sActive.profileId), 'actively viewed session must remain alive');

        // 2d. Simulated Xvnc crash mid-session with stubborn openbox (escalates SIGTERM -> SIGKILL)
        stubbornOpenboxNext = true;
        const sCrash = await mgr.startStreamSession({ profileId: 'crash-xvnc', user: users[0] });
        const crashWs = createFakeWs();
        mgr.registerWsClient('crash-xvnc', { ws: crashWs, userId: users[0].id, sessionId: 'ws-crash' });
        const crashTmpDir = sCrash.tmpDir;

        sCrash.xvncProc.crash(137);
        const crashCleaned = await waitFor(() => mgr.getSession('crash-xvnc') === null && !fs.existsSync(crashTmpDir), 1500, 10);
        assert.equal(crashCleaned, true, 'crashed Xvnc session must auto-clean session and tmpDir');
        assert.equal(crashWs.closed.length, 1, 'viewer WS must be closed on Xvnc crash');
        assert.deepEqual(sCrash.openboxProc.signals, ['SIGTERM', 'SIGKILL'], 'stubborn openbox must escalate to SIGKILL');
        assert.equal(isProcessAlive(sCrash.openboxProc), false);
        assert.ok(stopRpcs.includes('crash-xvnc'));

        // 2e. Dead browser detection via reaper (transient 1-miss recovery, then 2-miss reap)
        runningBackendProfiles.delete(sActive.profileId);
        fakeNow += 20_000;
        await mgr._runReaperTick();
        assert.ok(mgr.getSession(sActive.profileId), '1 miss must not reap yet');

        // Recover for 1 tick -> resets miss counter
        runningBackendProfiles.add(sActive.profileId);
        fakeNow += 20_000;
        await mgr._runReaperTick();
        assert.ok(mgr.getSession(sActive.profileId));

        // Now truly dead for 2 consecutive ticks -> reaped
        runningBackendProfiles.delete(sActive.profileId);
        fakeNow += 20_000;
        await mgr._runReaperTick();
        assert.ok(mgr.getSession(sActive.profileId));
        fakeNow += 20_000;
        await mgr._runReaperTick();
        assert.equal(mgr.getSession(sActive.profileId), null, 'dead browser must be reaped after 2 consecutive misses');

        // 2f. Pending start cancelled cleanly by shutdownAll
        const gateDef = createDeferred();
        pendingGate = { profileId: 'pending-shutdown', deferred: gateDef };
        const pendingPromise = mgr.startStreamSession({ profileId: 'pending-shutdown', user: users[0] });
        await sleep(15);
        assert.equal(mgr.hasPendingStarts('u-1'), true);

        const shutPromise = mgr.shutdownAll();
        gateDef.resolve();
        await assert.rejects(() => pendingPromise, (err) => err?.code === 'session_cancelled');
        await shutPromise;

        // Verify ZERO leaked tmpDirs and ZERO alive fake child processes
        assert.equal(mgr.listSessions().length, 0);
        for (const d of createdTmpDirs) {
            assert.equal(fs.existsSync(d), false, `tmpDir must be cleaned up on teardown: ${d}`);
        }
        for (const item of spawnedProcs) {
            assert.equal(isProcessAlive(item.proc), false, `spawned ${item.cmd} must not be left alive`);
        }

        // Direct terminateChildProcess null/already-dead safety
        assert.deepEqual(await terminateChildProcess(null, 20), { exited: true, forced: false });
        const deadProc = createFakeProcess();
        deadProc.exitCode = 0;
        assert.deepEqual(await terminateChildProcess(deadProc, 20), { exited: true, forced: false });
    } finally {
        await mgr.shutdownAll();
        for (const d of createdTmpDirs) {
            try { fs.rmSync(d, { recursive: true, force: true }); } catch {}
        }
    }
});

// ===========================================================================
// SUITE 5: gateway.mjs Security & Protocol Boundary Chaos
// ===========================================================================
test(`Suite 5 [seed=${CHAOS_SEED}]: gateway.mjs RBAC, CSRF Origin, body limits, traversal & protocol boundary chaos`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x55555555);
    const gwDir = makeSubTmpDir('suite5-gateway');
    const mockAppRoot = path.join(gwDir, 'app-root');
    const dataDir = path.join(gwDir, 'data');
    fs.mkdirSync(path.join(mockAppRoot, 'desktop'), { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(path.join(mockAppRoot, 'desktop', 'package.json'), JSON.stringify({ name: 'gw-chaos', version: '1.0.99' }));

    const dbPath = path.join(dataDir, 'cloud-gateway.sqlite');
    const credsPath = path.join(dataDir, 'initial-admin.json');

    const mockProjects = [
        { id: 'proj-1', name: 'Group-A' },
        { id: 'proj-2', name: 'Group-B' }
    ];
    const mockProxies = [
        { id: 'px-1', name: 'Proxy-1', kind: 'socks5', host: '198.51.100.10', port: 1080, username: 'u', password: 'secret-px-password' }
    ];
    const mockProfiles = [
        {
            id: 'prof-1',
            name: 'Profile-One',
            project_id: 'proj-1',
            proxy_id: 'px-1',
            proxy: { id: 'px-1', kind: 'socks5', host: '198.51.100.10', port: 1080, display: 'socks5://u:secret-px-password@198.51.100.10:1080' },
            account_email: 'p1@example.com',
            account_password: 'TOP_SECRET_PASSWORD_1',
            account_totp: 'JBSWY3DPEHPK3PXP',
            fp_seed: 101
        },
        {
            id: 'prof-2',
            name: 'Profile-Two',
            project_id: 'proj-2',
            proxy_id: 'px-1',
            proxy: { id: 'px-1', kind: 'socks5', host: '198.51.100.10', port: 1080, display: 'socks5://u:secret-px-password@198.51.100.10:1080' },
            account_email: 'p2@example.com',
            account_password: 'TOP_SECRET_PASSWORD_2',
            account_totp: 'KRSXG5CTMVRXEZLU',
            fp_seed: 202
        }
    ];

    const fakeSessions = new Map();
    const mockStreamManager = {
        getSession: (pid) => fakeSessions.get(pid) || null,
        hasPendingStarts: () => false,
        listSessions: () => [...fakeSessions.values()],
        registerWsClient: () => true,
        disconnectUserSockets: () => 0,
        startStreamSession: async ({ profileId, user, width, height }) => {
            const s = {
                profileId,
                userId: user.id,
                username: user.username,
                display: ':41',
                rfbPort: 5941,
                width,
                height,
                wsClients: new Set(),
                startedAt: new Date().toISOString()
            };
            fakeSessions.set(profileId, s);
            return s;
        },
        stopStreamSession: async (pid) => {
            fakeSessions.delete(pid);
            return { stopped: true };
        },
        terminateUserSessions: async () => [],
        shutdownAll: async () => { fakeSessions.clear(); }
    };

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        dataDir,
        appRoot: mockAppRoot,
        useTls: false,
        disableDirectEgress: true,
        enableHostNicMeter: false,
        streamManager: mockStreamManager,
        backendRpc: async (method, params) => {
            if (method === 'projects') return mockProjects;
            if (method === 'proxies') return mockProxies;
            if (method === 'profiles') return mockProfiles;
            if (method === 'save_profile') return { id: params.profile.id || 'prof-new', ...params.profile };
            if (method === 'export_cookies') return [{ name: 'SID', value: 'secret-cookie-val' }];
            return { ok: true };
        }
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;

    try {
        const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));

        // Publish a real test release asset so download path checks hit live release logic
        const validAssetBytes = Buffer.from(`CAMOUFOX_RELEASE_BYTES_${CHAOS_SEED}`, 'utf8');
        gateway.updater.publishClientRelease({
            version: '1.0.99',
            edition: 'client',
            platform: 'macos-arm64',
            filename: 'camoufox-client-1.0.99.dmg',
            buffer: validAssetBytes,
            actor: ownerCreds.username
        });

        // 1. Unauthenticated access to admin & protected endpoints -> 401
        const unauthChecks = [
            ['GET', '/api/admin/users'],
            ['POST', '/api/admin/users', '{}'],
            ['GET', '/api/admin/audit'],
            ['GET', '/api/admin/streams'],
            ['GET', '/api/admin/telemetry/events'],
            ['DELETE', '/api/admin/telemetry/events'],
            ['GET', '/api/admin/telemetry/logs'],
            ['GET', '/api/admin/telemetry/compression'],
            ['GET', '/api/admin/update/status'],
            ['POST', '/api/admin/update/rollback', '{}'],
            ['GET', '/api/profiles'],
            ['GET', '/api/projects'],
            ['GET', '/api/auth/me'],
            ['GET', '/api/releases/latest'],
            ['GET', '/api/releases/latest?edition=client'],
            ['GET', '/api/releases/latest?edition=admin'],
            ['GET', '/api/releases/download/camoufox-client-1.0.99.dmg'],
            ['HEAD', '/api/releases/download/camoufox-client-1.0.99.dmg'],
            ['GET', '/novnc/vnc.html']
        ];
        for (const [method, rawPath, body] of unauthChecks) {
            const headers = body ? { 'Content-Type': 'application/json' } : {};
            const res = await rawHttpRequest({ port, method, rawPath, headers, body });
            assert.equal(res.status, 401, `unauthenticated ${method} ${rawPath} must return 401, got ${res.status}`);
        }

        // Forged / malformed auth headers & cookies -> 401
        for (const badAuthHeaders of [
            { Authorization: 'Bearer not-a-real-token' },
            { Authorization: "Bearer ' OR 1=1 --" },
            { Cookie: 'cfx_cloud_token=../../../etc/passwd' },
            { Cookie: 'cfx_cloud_token=%ZZ%invalid' }
        ]) {
            const res = await rawHttpRequest({ port, method: 'GET', rawPath: '/api/admin/users', headers: badAuthHeaders });
            assert.equal(res.status, 401);
        }

        // 2. Owner login -> create member & manager sub-accounts -> verify strict 403 on all admin routes
        const ownerLogin = await rawHttpRequest({
            port,
            method: 'POST',
            rawPath: '/api/auth/login',
            headers: {
                'Content-Type': 'application/json',
                Origin: `http://127.0.0.1:${port}`,
                'Sec-Fetch-Site': 'same-origin'
            },
            body: JSON.stringify({ username: ownerCreds.username, password: ownerCreds.password })
        });
        assert.equal(ownerLogin.status, 200);
        const ownerCookie = String(ownerLogin.headers['set-cookie'][0]).split(';')[0];

        const memberUsername = `mem_${rng.hex(6)}`;
        const memberPassword = `MemPass!${rng.hex(8)}9`;
        const createMember = await rawHttpRequest({
            port,
            method: 'POST',
            rawPath: '/api/admin/users',
            headers: { 'Content-Type': 'application/json', Cookie: ownerCookie },
            body: JSON.stringify({
                username: memberUsername,
                password: memberPassword,
                role: 'member'
            })
        });
        assert.equal(createMember.status, 201);
        const memberId = createMember.json.user.id;

        // Grant member ONLY view on prof-1 (no launch, no edit, no reveal_secrets, no access to prof-2)
        const grantRes = await rawHttpRequest({
            port,
            method: 'PUT',
            rawPath: `/api/admin/users/${memberId}/profile-grants`,
            headers: { 'Content-Type': 'application/json', Cookie: ownerCookie },
            body: JSON.stringify({ profile_id: 'prof-1', perms: ['view'] })
        });
        assert.equal(grantRes.status, 200);

        const managerUsername = `mgr_${rng.hex(6)}`;
        const managerPassword = `MgrPass!${rng.hex(8)}9`;
        const createMgr = await rawHttpRequest({
            port,
            method: 'POST',
            rawPath: '/api/admin/users',
            headers: { 'Content-Type': 'application/json', Cookie: ownerCookie },
            body: JSON.stringify({ username: managerUsername, password: managerPassword, role: 'manager' })
        });
        assert.equal(createMgr.status, 201);

        const loginAs = async (username, password) => {
            const r = await rawHttpRequest({
                port,
                method: 'POST',
                rawPath: '/api/auth/login',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, password })
            });
            assert.equal(r.status, 200);
            return String(r.headers['set-cookie'][0]).split(';')[0];
        };
        const memberCookie = await loginAs(memberUsername, memberPassword);
        const managerCookie = await loginAs(managerUsername, managerPassword);

        // Non-admin calling admin routes -> 403
        const adminRoutes = [
            ['GET', '/api/admin/users'],
            ['POST', '/api/admin/users', JSON.stringify({ username: 'x_evil_1', password: 'Password123!' })],
            ['POST', '/api/admin/users/generate', '{}'],
            ['GET', '/api/admin/audit'],
            ['GET', '/api/admin/streams'],
            ['GET', '/api/admin/telemetry/events'],
            ['DELETE', '/api/admin/telemetry/events'],
            ['GET', '/api/admin/telemetry/logs'],
            ['DELETE', '/api/admin/telemetry/logs'],
            ['GET', '/api/admin/telemetry/compression'],
            ['GET', '/api/admin/update/status'],
            ['POST', '/api/admin/update/check', '{}'],
            ['POST', '/api/admin/update/upload', JSON.stringify({ tarballBase64: '' })],
            ['POST', '/api/admin/update/rollback', '{}'],
            ['POST', '/api/projects', JSON.stringify({ name: 'evil-proj' })],
            ['DELETE', '/api/projects/proj-1']
        ];
        for (const cookie of [memberCookie, managerCookie]) {
            for (const [method, rawPath, body] of adminRoutes) {
                const headers = { Cookie: cookie, ...(body ? { 'Content-Type': 'application/json' } : {}) };
                const res = await rawHttpRequest({ port, method, rawPath, headers, body });
                assert.equal(res.status, 403, `non-admin ${method} ${rawPath} must return 403, got ${res.status}`);
            }
        }

        // Cross-profile isolation & secret redaction over HTTP
        const memProfiles = await rawHttpRequest({
            port,
            method: 'GET',
            rawPath: '/api/profiles',
            headers: { Cookie: memberCookie }
        });
        assert.equal(memProfiles.status, 200);
        assert.equal(memProfiles.json.profiles.length, 1);
        assert.equal(memProfiles.json.profiles[0].id, 'prof-1');
        assert.equal(memProfiles.json.profiles[0].account_password, '••••••••', 'password must be redacted');
        assert.equal(memProfiles.json.profiles[0].account_totp, '••••••••', 'totp must be redacted');
        assert.equal(memProfiles.text.includes('TOP_SECRET_PASSWORD_1'), false);
        assert.equal(memProfiles.text.includes('TOP_SECRET_PASSWORD_2'), false);
        assert.equal(memProfiles.text.includes('secret-px-password'), false);

        // Unauthorized profile actions -> 403
        const forbiddenLaunch = await rawHttpRequest({
            port,
            method: 'POST',
            rawPath: '/api/profiles/prof-2/launch',
            headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
            body: '{}'
        });
        assert.equal(forbiddenLaunch.status, 403);

        const forbiddenCookies = await rawHttpRequest({
            port,
            method: 'GET',
            rawPath: '/api/profiles/prof-1/cookies',
            headers: { Cookie: memberCookie }
        });
        assert.equal(forbiddenCookies.status, 403);

        // 3. Cross-origin Origin / Sec-Fetch-Site CSRF protection on state-mutating routes -> 403
        const evilOriginHeadersList = [
            { Origin: 'https://evil.example' },
            { Origin: `http://127.0.0.1.evil.example:${port}` },
            { Origin: 'null' },
            { Origin: 'javascript:alert(1)' },
            { Origin: 'file://' },
            { 'Sec-Fetch-Site': 'cross-site' },
            { Origin: `http://127.0.0.1:${port}`, 'Sec-Fetch-Site': 'cross-site' }
        ];
        const mutatingTargets = [
            ['POST', '/api/auth/login', JSON.stringify({ username: ownerCreds.username, password: ownerCreds.password })],
            ['POST', '/api/admin/users', JSON.stringify({ username: 'csrf_user', password: 'Password123!' })],
            ['DELETE', '/api/admin/telemetry/events', null],
            ['PUT', `/api/admin/users/${memberId}/profile-grants`, JSON.stringify({ profile_id: 'prof-2', perms: ['view'] })]
        ];
        for (const evilHdrs of evilOriginHeadersList) {
            for (const [method, rawPath, body] of mutatingTargets) {
                const headers = {
                    Cookie: ownerCookie,
                    ...(body ? { 'Content-Type': 'application/json' } : {}),
                    ...evilHdrs
                };
                const res = await rawHttpRequest({ port, method, rawPath, headers, body });
                assert.equal(
                    res.status,
                    403,
                    `CSRF ${JSON.stringify(evilHdrs)} on ${method} ${rawPath} must return 403, got ${res.status}`
                );
            }
        }

        // Wrong Content-Type on mutating JSON route -> 415
        for (const badCt of ['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data']) {
            const res = await rawHttpRequest({
                port,
                method: 'POST',
                rawPath: '/api/auth/login',
                headers: { 'Content-Type': badCt },
                body: 'username=a&password=b'
            });
            assert.equal(res.status, 415, `Content-Type ${badCt} must be rejected with 415`);
        }

        // CSWSH protection on WebSocket upgrade /ws/vnc/prof-1 with evil Origin -> 403
        const wsStatusLine = await new Promise((resolve, reject) => {
            const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
                sock.write(
                    `GET /ws/vnc/prof-1 HTTP/1.1\r\n` +
                    `Host: 127.0.0.1:${port}\r\n` +
                    `Upgrade: websocket\r\n` +
                    `Connection: Upgrade\r\n` +
                    `Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n` +
                    `Sec-WebSocket-Version: 13\r\n` +
                    `Origin: https://attacker.example\r\n` +
                    `Cookie: ${ownerCookie}\r\n\r\n`
                );
            });
            let data = '';
            sock.on('data', (chunk) => {
                data += chunk.toString('utf8');
                if (data.includes('\r\n')) {
                    sock.destroy();
                    resolve(data.split('\r\n')[0]);
                }
            });
            sock.on('error', reject);
        });
        assert.match(wsStatusLine, /^HTTP\/1\.1 403\b/, `CSWSH upgrade must return 403, got: ${wsStatusLine}`);

        // 4. Malformed & oversized JSON bodies -> 400 / 413 (zero crashes)
        const malformedBodies = [
            '{bad json',
            '{"unterminated": "abc',
            'undefined',
            '[[[[',
            Buffer.from([0x00, 0xff, 0xfe, 0x7b])
        ];
        for (const badBody of malformedBodies) {
            const res = await rawHttpRequest({
                port,
                method: 'POST',
                rawPath: '/api/auth/login',
                headers: { 'Content-Type': 'application/json' },
                body: badBody
            });
            assert.equal(res.status, 400, `malformed JSON must return 400, got ${res.status}`);
        }

        // Oversized JSON body (> 2 MB limit on readJsonBody, and > 512 KB on /api/telemetry/events)
        const oversizedJson = `{"padding":"${'A'.repeat(2 * 1024 * 1024 + 4096)}"}`;
        let oversizedOutcome = null;
        try {
            const res = await rawHttpRequest({
                port,
                method: 'POST',
                rawPath: '/api/auth/login',
                headers: { 'Content-Type': 'application/json' },
                body: oversizedJson
            });
            oversizedOutcome = { status: res.status };
        } catch (err) {
            // Gateway calls req.destroy() after rejecting 413, which may reset client socket mid-write
            oversizedOutcome = { resetCode: err?.code || err?.message };
        }
        assert.ok(
            oversizedOutcome.status === 413 || Boolean(oversizedOutcome.resetCode),
            `oversized JSON body must fail closed (413 or socket reset), got ${JSON.stringify(oversizedOutcome)}`
        );

        const oversizedTelemetry = `{"events":[{"message":"${'B'.repeat(540 * 1024)}"}]}`;
        let oversizedTelOutcome = null;
        try {
            const res = await rawHttpRequest({
                port,
                method: 'POST',
                rawPath: '/api/telemetry/events',
                headers: { 'Content-Type': 'application/json' },
                body: oversizedTelemetry
            });
            oversizedTelOutcome = { status: res.status };
        } catch (err) {
            oversizedTelOutcome = { resetCode: err?.code || err?.message };
        }
        assert.ok(
            oversizedTelOutcome.status === 413 || Boolean(oversizedTelOutcome.resetCode),
            `oversized telemetry body must fail closed, got ${JSON.stringify(oversizedTelOutcome)}`
        );

        // 5. Path traversal on /api/releases/download/... and static routes -> fail closed (zero leaks!)
        const unauthDl = await rawHttpRequest({
            port,
            method: 'GET',
            rawPath: '/api/releases/download/camoufox-client-1.0.99.dmg'
        });
        assert.equal(unauthDl.status, 401);

        const validDl = await rawHttpRequest({
            port,
            method: 'GET',
            rawPath: '/api/releases/download/camoufox-client-1.0.99.dmg',
            headers: { Cookie: memberCookie }
        });
        assert.equal(validDl.status, 200);
        assert.deepEqual(validDl.buf, validAssetBytes);

        // Range request edge cases
        const partialDl = await rawHttpRequest({
            port,
            method: 'GET',
            rawPath: '/api/releases/download/camoufox-client-1.0.99.dmg',
            headers: { Cookie: memberCookie, Range: 'bytes=0-7' }
        });
        assert.equal(partialDl.status, 206);
        assert.deepEqual(partialDl.buf, validAssetBytes.subarray(0, 8));

        const badRangeDl = await rawHttpRequest({
            port,
            method: 'GET',
            rawPath: '/api/releases/download/camoufox-client-1.0.99.dmg',
            headers: { Cookie: memberCookie, Range: 'bytes=999999-1000000' }
        });
        assert.equal(badRangeDl.status, 416);

        const traversalPaths = [
            '/api/releases/download/../../etc/passwd',
            '/api/releases/download/%2e%2e%2f%2e%2e%2fetc%2fpasswd',
            '/api/releases/download/..%2F..%2Finitial-admin.json',
            '/api/releases/download/..%5c..%5cinitial-admin.json',
            '/api/releases/download/latest.json',
            '/api/releases/download/%2e%2e',
            '/api/releases/download/..',
            '/api/releases/download/%E0%A4%A',
            '/../../etc/passwd',
            '/%2e%2e/%2e%2e/etc/passwd',
            '/../gateway.mjs',
            '/../data/initial-admin.json'
        ];
        for (const tp of traversalPaths) {
            const res = await rawHttpRequest({
                port,
                method: 'GET',
                rawPath: tp,
                headers: { Cookie: ownerCookie }
            });
            assert.ok(res.status >= 400 && res.status < 600, `traversal ${tp} must fail closed, got ${res.status}`);
            assert.equal(res.text.includes('root:x:0:0'), false, `must never leak /etc/passwd on ${tp}`);
            assert.equal(res.text.includes(ownerCreds.password), false, `must never leak owner creds on ${tp}`);
            assert.equal(res.text.includes('createCloudGateway'), false, `must never leak gateway.mjs on ${tp}`);
        }

        // 6. Brute-force login rate limiter (8 failures -> 9th returns 429)
        const bfUser = `bf_${CHAOS_SEED}_${rng.hex(6)}`;
        for (let attempt = 0; attempt < 8; attempt += 1) {
            const r = await rawHttpRequest({
                port,
                method: 'POST',
                rawPath: '/api/auth/login',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username: bfUser, password: `wrong-${attempt}` })
            });
            assert.equal(r.status, 401);
        }
        const lockedRes = await rawHttpRequest({
            port,
            method: 'POST',
            rawPath: '/api/auth/login',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: bfUser, password: 'wrong-final' })
        });
        assert.equal(lockedRes.status, 429, 'brute-force limiter must lock after 8 failures with 429');

        // 7. Fuzz pure exported helper computeBandwidthWatermarkPolicy with degenerate/extreme inputs
        const validLevels = new Set(['idle', 'moderate', 'high', 'critical']);
        const degenerateInputs = [
            {},
            { upMbps: 0, downMbps: -5, txBps: NaN, rxBps: -100 },
            { upMbps: 'invalid', downMbps: NaN, activeUploads: -10, activeDownloads: 999, activeStreams: 50 },
            { upMbps: 10000, downMbps: 10000, txBps: 1e9, rxBps: 1e9, highWatermark: 999, criticalWatermark: -1, ewmaUploadMs: 1e9 }
        ];
        for (let i = 0; i < 40; i += 1) {
            degenerateInputs.push({
                upMbps: rng.pick([0, 1, 12, 100, 1000, -1, NaN]),
                downMbps: rng.pick([0, 1, 12, 100, 1000, -1, NaN]),
                txBps: rng.int(0, 20_000_000),
                rxBps: rng.int(0, 20_000_000),
                activeUploads: rng.int(0, 10),
                activeDownloads: rng.int(0, 10),
                activeStreams: rng.int(0, 10),
                maxConcurrentUploads: rng.int(0, 5),
                ewmaUploadMs: rng.int(0, 30_000),
                highWatermark: rng.pick([0.5, 0.8, 85, -1, NaN]),
                criticalWatermark: rng.pick([0.9, 0.95, 98, 0, NaN])
            });
        }
        for (const input of degenerateInputs) {
            const pol = computeBandwidthWatermarkPolicy(input);
            assert.ok(validLevels.has(pol.level), `invalid watermark level: ${pol.level}`);
            assert.ok(Number.isFinite(pol.recommendedUploadBps) && pol.recommendedUploadBps > 0);
            assert.ok(Number.isFinite(pol.recommendedDownloadBps) && pol.recommendedDownloadBps > 0);
            assert.ok(Number.isFinite(pol.recommendedDelayMs) && pol.recommendedDelayMs >= 0);
            assert.ok(Number.isFinite(pol.watermarkPct));
        }

        // 8. Gateway stays 100% healthy after the entire adversarial barrage
        const healthAfter = await rawHttpRequest({ port, method: 'GET', rawPath: '/api/health' });
        assert.equal(healthAfter.status, 200);
        assert.equal(healthAfter.json?.ok, true);
        assert.equal(healthAfter.json?.service, 'camoufox-cloud-gateway');
    } finally {
        await gateway.close();
        try { fs.rmSync(gwDir, { recursive: true, force: true }); } catch {}
    }
});
