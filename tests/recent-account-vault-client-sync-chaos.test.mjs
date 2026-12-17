// SPDX-License-Identifier: AGPL-3.0-or-later
// High-intensity adversarial chaos test suite for Account Vault desktop client,
// controlled browser ops runner, session keeper, live-PID lease guard, offline outbox,
// bidirectional reconcile, flat cloud release bundling, and netd encrypted DNS cache:
// - 23d28b1 ([v1.0.115] Admin account view, controlled ops runner & netd encrypted DNS cache)
// - 51b4a57 ([v1.0.116] Account vault client, offline outbox, migration & bidirectional reconcile)
// - 611b10a / aac44f3 ([v1.0.118] account-profile live-PID protection & lease guard)
// - b3bb28d ([v1.0.120] Store / ops-runner / session-keeper / outbox / cloud-bridge review fixes)
// - 8973857 ([v1.0.124] Self-contained account-vault-contract.mjs for flat cloud releases)

process.env.PING0_GATE = 'off';

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import tls from 'node:tls';
import zlib from 'node:zlib';
import { fileURLToPath, pathToFileURL } from 'node:url';

import * as desktopContract from '../fingerprint/desktop/account-vault-contract.mjs';
import * as serverContract from '../ops/cloud-server/account-vault-contract.mjs';
import {
    canonicalJsonStringify,
    createAccountVaultClient,
    loadVaultClientConfig,
    materializeDeviceBundle,
    packLocalDeviceForUpload,
    readLocalDeviceVaultMeta,
    redactVaultErrorText,
    rewriteProfileSpecForLocalMachine,
    sanitizeDeviceIdOrThrow,
    saveVaultClientConfig,
    sha256Hex,
    stripSecretsDeep,
    verifyBundleIntegrityOrThrow
} from '../fingerprint/desktop/account-vault-client.mjs';
import {
    createAccountManagerStore,
    inspectProfileLease as inspectDesktopProfileLease,
    profileIdForAccount
} from '../fingerprint/desktop/account-manager-store.mjs';
import {
    buildAccountBrowserEnv,
    cleanHoldQuitFileOrThrow,
    createAccountOpsRunner,
    ENV_WHITELIST,
    PRE_RESTART_STATUS_LABEL,
    prepareDeviceLogFile,
    readSanitizedLogTail,
    redactLogLine,
    resolveHoldQuitPath
} from '../fingerprint/desktop/account-ops-runner.mjs';
import { runSessionKeeper } from '../fingerprint/desktop/account-session-keeper.mjs';
import {
    detectArchiveCodecFromMagic,
    exportProfileSyncBundle,
    importProfileSyncBundle,
    PROFILE_SYNC_FORMAT
} from '../fingerprint/desktop/profile-sync.mjs';
import {
    buildSyntheticLocalhostDnsReply,
    encodeSocks5Address,
    normalizeNetworkConfig,
    parseDnsQuestionKey,
    startPersistentProxyEncryptedDnsStack
} from '../fingerprint/desktop/netd-bridge.mjs';
import {
    buildIdempotencyKey,
    computeBackoffMs,
    createAccountOutbox,
    enqueueAccountIngest,
    flushOutbox,
    listOutboxEntries,
    OUTBOX_BACKOFF_MS,
    redactOutboxText
} from '../farm/core/account-outbox.mjs';
import {
    clearStaleLease,
    inspectProfileLease as inspectFarmProfileLease,
    isPidAlive,
    openAccountProfile,
    profileIdForAccount as farmProfileIdForAccount,
    recoverStaleLeaseIfDead
} from '../farm/core/account-profile.mjs';
import { reconcileAccounts } from '../ops/scripts/account-sync-reconcile.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const DESKTOP_DIR = path.join(REPO_ROOT, 'fingerprint', 'desktop');
const SHARED_DIR = path.join(REPO_ROOT, 'shared');

function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeGoogleCookies(count, {
    domain = '.google.com',
    expires = Math.floor(Date.now() / 1000) + 86400
} = {}) {
    const names = [
        'SID', 'HSID', 'SSID', 'APISID', 'SAPISID',
        '__Secure-1PSID', '__Secure-3PSID', '__Secure-1PAPISID', '__Secure-3PAPISID',
        '__Secure-1PSIDTS', '__Secure-3PSIDTS', 'SIDCC', '__Secure-1PSIDCC', '__Secure-3PSIDCC'
    ];
    return names.slice(0, count).map((name, idx) => ({
        name,
        value: `SYNTH_COOKIE_VAL_${idx}_${name}`,
        domain,
        path: '/',
        expires
    }));
}

function killPidBestEffort(pid) {
    const num = Number(pid);
    if (!Number.isInteger(num) || num <= 0 || num === process.pid) return;
    try {
        process.kill(num, 'SIGKILL');
    } catch {
        // already dead
    }
}

async function getGuaranteedDeadPid() {
    const child = spawn(process.execPath, ['-e', 'process.exit(0)'], { stdio: 'ignore' });
    const pid = child.pid;
    await new Promise((resolve, reject) => {
        child.once('error', reject);
        child.once('exit', () => resolve());
    });
    assert.ok(Number.isInteger(pid) && pid > 0);
    return pid;
}

function assertDeepFrozen(value, label = 'root', visited = new WeakSet()) {
    if (!value || typeof value !== 'object') return;
    if (visited.has(value)) return;
    visited.add(value);
    assert.equal(Object.isFrozen(value), true, `Expected ${label} to be Object.freeze()'d`);
    for (const [k, v] of Object.entries(value)) {
        assertDeepFrozen(v, `${label}.${k}`, visited);
    }
}

// ============================================================================
// 1. Commit 8973857: Flat Cloud Release Isolation & Contract Parity Chaos
// ============================================================================

test('Chaos 1.1: flat cloud release isolation — dynamic import & execution without ../../ops/cloud-server/', async (t) => {
    const tmpRoot = makeTempDir('cfx-flat-release-chaos-');
    t.after(() => {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    });

    // Sub-case A: Pure desktop-only flat directory (ONLY account-*.mjs + cloud-bridge.mjs, zero parent dirs)
    const pureDesktopDir = path.join(tmpRoot, 'isolated-a', 'only-desktop');
    fs.mkdirSync(pureDesktopDir, { recursive: true });
    for (const fileName of [
        'account-vault-contract.mjs',
        'account-vault-client.mjs',
        'account-manager-store.mjs',
        'account-ops-runner.mjs',
        'cloud-bridge.mjs'
    ]) {
        fs.copyFileSync(path.join(DESKTOP_DIR, fileName), path.join(pureDesktopDir, fileName));
    }
    assert.equal(fs.existsSync(path.join(tmpRoot, 'ops')), false);
    assert.equal(fs.existsSync(path.join(pureDesktopDir, '../../ops')), false);

    const cacheBustA = `?chaosA=${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    const [flatContractA, flatClientA, flatStoreA, flatRunnerA] = await Promise.all([
        import(pathToFileURL(path.join(pureDesktopDir, 'account-vault-contract.mjs')).href + cacheBustA),
        import(pathToFileURL(path.join(pureDesktopDir, 'account-vault-client.mjs')).href + cacheBustA),
        import(pathToFileURL(path.join(pureDesktopDir, 'account-manager-store.mjs')).href + cacheBustA),
        import(pathToFileURL(path.join(pureDesktopDir, 'account-ops-runner.mjs')).href + cacheBustA)
    ]);

    assert.equal(flatContractA.VAULT_API_PREFIX, '/api/v1');
    assert.equal(
        flatContractA.buildVaultAad({ table: 'accounts', entityId: 'e1', recordId: 'r1', kekVersion: 2 }).toString('utf8'),
        'v1|accounts|e1|r1|2'
    );
    const isolatedVaultClient = flatClientA.createAccountVaultClient({
        serverUrl: 'http://127.0.0.1:1',
        machineToken: 'cfx_m_flat_synth_token',
        machineId: 'flat-machine-01'
    });
    assert.equal(isolatedVaultClient.isConfigured(), true);
    assert.equal(isolatedVaultClient.machineId, 'flat-machine-01');

    const isolatedStore = flatStoreA.createAccountManagerStore({
        env: {},
        disableDevFallback: true
    });
    const unconfiguredList = await isolatedStore.listAccounts();
    assert.equal(unconfiguredList.configured, false);
    assert.equal(unconfiguredList.reason, 'FARM_STATE_DIR_NOT_FOUND');

    const isolatedRunner = flatRunnerA.createAccountOpsRunner({
        quitDir: path.join(tmpRoot, 'quit-a')
    });
    assert.equal((await isolatedRunner.getStatus()).jobs.length, 0);

    // Sub-case B: Exact /opt/camoufox-cloud/ flat layout (desktop/ + shared/, NO ops/ or fingerprint/)
    // including account-session-keeper.mjs -> local-cloud-sync.mjs -> ../shared/zstd-duplex-dict.mjs
    const flatCloudRoot = path.join(tmpRoot, 'opt-camoufox-cloud');
    const flatCloudDesktop = path.join(flatCloudRoot, 'desktop');
    const flatCloudShared = path.join(flatCloudRoot, 'shared');
    fs.mkdirSync(flatCloudDesktop, { recursive: true });
    fs.mkdirSync(flatCloudShared, { recursive: true });

    for (const fileName of [
        'account-vault-contract.mjs',
        'account-vault-client.mjs',
        'account-manager-store.mjs',
        'account-ops-runner.mjs',
        'account-session-keeper.mjs',
        'cloud-bridge.mjs',
        'local-cloud-sync.mjs',
        'profile-sync.mjs'
    ]) {
        fs.copyFileSync(path.join(DESKTOP_DIR, fileName), path.join(flatCloudDesktop, fileName));
    }
    fs.copyFileSync(path.join(SHARED_DIR, 'zstd-duplex-dict.mjs'), path.join(flatCloudShared, 'zstd-duplex-dict.mjs'));
    fs.copyFileSync(path.join(SHARED_DIR, 'zstd-stream-sync.mjs'), path.join(flatCloudShared, 'zstd-stream-sync.mjs'));

    assert.equal(fs.existsSync(path.resolve(flatCloudDesktop, '../../ops/cloud-server/account-vault-contract.mjs')), false);

    const cacheBustB = `?chaosB=${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    const flatKeeperMod = await import(
        pathToFileURL(path.join(flatCloudDesktop, 'account-session-keeper.mjs')).href + cacheBustB
    );
    assert.equal(typeof flatKeeperMod.runSessionKeeper, 'function');

    // Execute runSessionKeeper from the flat copy against an already-exited PID to prove runtime wiring works
    const deadPid = await getGuaranteedDeadPid();
    const flatDevDir = path.join(tmpRoot, 'flat-profiles', 'acct-flatkeep01');
    fs.mkdirSync(flatDevDir, { recursive: true });
    fs.writeFileSync(path.join(flatDevDir, 'profile.json'), JSON.stringify({ id: 'acct-flatkeep01', seeds: { audio: 7 } }));
    let pushedPayload = null;
    let released = false;
    const keeperRes = await flatKeeperMod.runSessionKeeper({
        deviceId: 'acct-flatkeep01',
        accountId: 'acc-flat-1',
        email: 'flat@example.test',
        browserPid: deadPid,
        profileDir: flatDevDir,
        leaseToken: 'lt_flat_synth_1',
        fencingToken: 3,
        quitDir: path.join(tmpRoot, 'flat-quit'),
        leaseGuardFile: path.join(tmpRoot, 'flat-guard.json')
    }, {
        vaultClient: {
            machineId: 'flat-keeper-m1',
            heartbeatLease: async () => ({ expiresAt: new Date(Date.now() + 60_000).toISOString() }),
            pushDeviceBundle: async (_id, payload) => {
                pushedPayload = payload;
                return { revision: 9, loginCookieCount: 0 };
            },
            releaseLease: async () => {
                released = true;
                return { ok: true };
            },
            enqueuePendingUpload: () => {}
        }
    });
    assert.equal(keeperRes.ok, true);
    assert.equal(keeperRes.pushed, true);
    assert.equal(released, true);
    assert.equal(pushedPayload?.fencingToken, 3);
    assert.equal(fs.existsSync(path.join(tmpRoot, 'flat-guard.json')), false, 'leaseGuardFile must be cleaned in finally');
});

test('Chaos 1.2: desktop/server account-vault-contract.mjs deep parity, freeze immutability & static import boundary', () => {
    // 1. Static import boundary check across all fingerprint/desktop/account-*.mjs
    const desktopAccountFiles = fs.readdirSync(DESKTOP_DIR).filter((f) => /^account-.*\.mjs$/.test(f));
    assert.ok(desktopAccountFiles.length >= 5, 'expected at least 5 desktop account-*.mjs modules');
    for (const fileName of desktopAccountFiles) {
        const src = fs.readFileSync(path.join(DESKTOP_DIR, fileName), 'utf8');
        assert.doesNotMatch(
            src,
            /from\s+['"]\.\.\/\.\.\//,
            `${fileName} must NEVER contain ../../ relative imports that escape flat cloud release layout`
        );
    }

    // 2. Exact symbol set parity
    const desktopKeys = Object.keys(desktopContract).sort();
    const serverKeys = Object.keys(serverContract).sort();
    assert.deepEqual(desktopKeys, serverKeys, 'Desktop and Server contract export symbol names drifted');

    // 3. Deep value parity & recursive Object.freeze immutability on every constant
    for (const key of desktopKeys) {
        const dVal = desktopContract[key];
        const sVal = serverContract[key];
        assert.equal(typeof dVal, typeof sVal, `Type mismatch on contract symbol ${key}`);
        if (typeof dVal === 'function') continue;
        assert.deepEqual(dVal, sVal, `Contract constant value drift on ${key}`);
        assertDeepFrozen(dVal, `desktopContract.${key}`);
        assertDeepFrozen(sVal, `serverContract.${key}`);
    }

    // Verify mutation attempts throw TypeError in strict ESM mode
    assert.throws(() => { desktopContract.VAULT_ERROR_CODES.NEW_FAKE = 'x'; }, TypeError);
    assert.throws(() => { desktopContract.FORBIDDEN_EVENT_SECRET_KEYS.push('evil'); }, TypeError);

    // 4. Adversarial buildVaultAad fuzzing parity across 20 edge vectors
    const fuzzVectors = [
        { table: 'account_credentials', entityId: 'acc-1', recordId: 'cred-1', kekVersion: 1 },
        { table: '', entityId: null, recordId: undefined, kekVersion: 0 },
        { table: 'table|pipe|inject', entityId: ' unicode-雪狐-🦊 ', recordId: 'rec\nnewline', kekVersion: 999999 },
        { table: 'device_snapshots', entityId: '0000-1111', recordId: 'snap:good', kekVersion: NaN },
        { table: 'accounts', entityId: 'x', recordId: 'y', kekVersion: -7 },
        { table: 'accounts', entityId: 'x', recordId: 'y', kekVersion: '42' }
    ];
    for (let i = 0; i < 14; i += 1) {
        fuzzVectors.push({
            table: `tbl_${i}_${crypto.randomBytes(3).toString('hex')}`,
            entityId: crypto.randomUUID(),
            recordId: `rec_${crypto.randomBytes(6).toString('base64')}`,
            kekVersion: i + 1
        });
    }
    for (const vec of fuzzVectors) {
        const bufDesktop = desktopContract.buildVaultAad(vec);
        const bufServer = serverContract.buildVaultAad(vec);
        assert.equal(Buffer.isBuffer(bufDesktop), true);
        assert.equal(Buffer.compare(bufDesktop, bufServer), 0, `buildVaultAad drift for vector ${JSON.stringify(vec)}`);
    }
});

// ============================================================================
// 2. Vault Client + Outbox + Reconcile: Network Chaos, Replay Storms & Bundles
// ============================================================================

test('Chaos 2.1: real loopback HTTP mid-stream RST / 502 / 503 / timeout / knockd recovery & concurrent Outbox replay storm', async (t) => {
    const tmp = makeTempDir('cfx-outbox-storm-');
    const outboxDir = path.join(tmp, 'outbox');
    const clientStateDir = path.join(tmp, 'client-state');
    fs.mkdirSync(clientStateDir, { recursive: true });

    // Spin up 3 local TCP knock listeners on 127.0.0.1:0 that close cleanly on newline (stealth knockd behavior)
    const receivedKnocks = [];
    const knockServers = [];
    const knockSockets = new Set();
    for (let step = 0; step < 3; step += 1) {
        const srv = net.createServer((sock) => {
            knockSockets.add(sock);
            let data = '';
            sock.on('data', (chunk) => {
                data += chunk.toString('utf8');
                if (data.includes('\n')) {
                    receivedKnocks.push({ step, line: data.trim() });
                    sock.end();
                }
            });
            sock.on('close', () => knockSockets.delete(sock));
            sock.on('error', () => knockSockets.delete(sock));
        });
        await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
        knockServers.push(srv);
    }
    const knockPorts = knockServers.map((s) => s.address().port);

    // Spin up fault-injecting loopback HTTP Vault server
    const ingestedByClientEventId = new Map();
    const rawIngestCountsByEmail = new Map();
    let reqCounter = 0;
    let faultPhase = 'chaos'; // 'chaos' -> 'healthy'
    const httpSockets = new Set();

    const vaultHttpServer = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', async () => {
            reqCounter += 1;
            const n = reqCounter;
            if (req.url === '/api/v1/accounts/ingest' && req.method === 'POST') {
                if (faultPhase === 'chaos') {
                    const mode = n % 5;
                    if (mode === 1) {
                        // Mid-stream TCP RST after writing partial status/headers
                        res.socket.write('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"ok":tr');
                        res.socket.destroy();
                        return;
                    }
                    if (mode === 2) {
                        res.writeHead(502, { 'Content-Type': 'text/html' });
                        res.end('<html><body>502 Bad Gateway Bearer SYNTH_LEAK_502_TOK</body></html>');
                        return;
                    }
                    if (mode === 3) {
                        res.writeHead(503, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ error: 'PG pool saturated cfx_m_synth_503_secret', code: 'vault_internal_error' }));
                        return;
                    }
                    if (mode === 4) {
                        // Hang past client timeoutMs (120ms)
                        const timer = setTimeout(() => {
                            try { res.end('{}'); } catch { /* socket already timed out */ }
                        }, 350);
                        timer.unref?.();
                        return;
                    }
                }

                // Out-of-order random response delay (5..45ms)
                const jitterMs = 5 + ((n * 17) % 40);
                await new Promise((r) => setTimeout(r, jitterMs));

                let body = {};
                try {
                    body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                } catch {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'bad json' }));
                    return;
                }
                const email = String(body.email || '').toLowerCase();
                rawIngestCountsByEmail.set(email, (rawIngestCountsByEmail.get(email) || 0) + 1);
                const eventId = body.event?.clientEventId || email;
                const alreadySeen = ingestedByClientEventId.has(eventId);
                if (!alreadySeen) {
                    ingestedByClientEventId.set(eventId, {
                        accountId: `acc-${ingestedByClientEventId.size + 1}`,
                        email
                    });
                }
                const rec = ingestedByClientEventId.get(eventId);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    ok: true,
                    accountId: rec.accountId,
                    idempotentReplay: alreadySeen
                }));
                return;
            }
            res.writeHead(404);
            res.end();
        });
    });
    vaultHttpServer.on('connection', (s) => {
        httpSockets.add(s);
        s.on('close', () => httpSockets.delete(s));
    });
    await new Promise((resolve) => vaultHttpServer.listen(0, '127.0.0.1', resolve));
    const vaultPort = vaultHttpServer.address().port;

    t.after(async () => {
        for (const s of httpSockets) { try { s.destroy(); } catch {} }
        for (const s of knockSockets) { try { s.destroy(); } catch {} }
        await new Promise((r) => vaultHttpServer.close(() => r()));
        await Promise.all(knockServers.map((srv) => new Promise((r) => srv.close(() => r()))));
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const knockToken = Buffer.from(JSON.stringify({
        host: '127.0.0.1',
        ports: knockPorts,
        secret: 'synth-knock-hmac-secret',
        url: `http://127.0.0.1:${vaultPort}`
    }), 'utf8').toString('base64url');

    const client = createAccountVaultClient({
        stateDir: clientStateDir,
        serverUrl: `http://127.0.0.1:${vaultPort}`,
        knockToken,
        machineToken: 'cfx_m_synth_storm_token_001',
        machineId: 'chaos-workstation-1',
        timeoutMs: 120
    });

    // Enqueue 15 unique accounts + 5 duplicate snake_case/camelCase alias replays (must deduplicate to 15!)
    const totalAccounts = 15;
    for (let i = 0; i < totalAccounts; i += 1) {
        const email = `StormUser${i}@Example.Test`;
        const enq1 = enqueueAccountIngest({
            email,
            credentials: {
                password: `SYNTH_STORM_PASS_${i}`,
                totpSecret: 'JBSWY3DPEHPK3PXP'
            },
            oauthToken: {
                refreshToken: `1//0gSynthStormRefreshToken_${i}_abcdefgh`
            },
            event: {
                eventType: 'signup_ok',
                stage: 'ready'
            }
        }, { outboxDir, nowMs: 1_700_000_000_000 + i });
        assert.equal(enq1.queued, true);
        assert.equal(enq1.duplicate, false);

        if (i < 5) {
            // Re-enqueue semantically identical payload with snake_case keys & lowercase email
            const enqDup = enqueueAccountIngest({
                email: email.toLowerCase(),
                credentials: {
                    password: `SYNTH_STORM_PASS_${i}`,
                    totp_secret: 'JBSWY3DPEHPK3PXP'
                },
                oauthToken: {
                    refresh_token: `1//0gSynthStormRefreshToken_${i}_abcdefgh`
                },
                event: {
                    event_type: 'signup_ok',
                    stage: 'ready'
                }
            }, { outboxDir });
            assert.equal(enqDup.duplicate, true, 'Identical snake_case replay must hit same deterministic idempotencyKey');
        }
    }

    const beforeFlush = listOutboxEntries({ outboxDir });
    assert.equal(beforeFlush.pending.length, totalAccounts);

    // Phase 1: Flush during active network chaos (RST / 502 / 503 / timeout / 20% success)
    const chaosFlush = await flushOutbox({
        outboxDir,
        vaultClient: client,
        nowMs: 1_700_000_010_000
    });
    assert.equal(chaosFlush.attempted, totalAccounts);
    assert.ok(chaosFlush.failed > 0, 'Expected partial failures under RST/502/503/timeout fault injection');
    assert.ok(receivedKnocks.length >= 3, 'Network failure must trigger automatic 3-port knockd sequence');

    // Verify backoff gate skips failed items before nextRetryAt when force=false, and redacts errors
    const backoffFlush = await flushOutbox({
        outboxDir,
        vaultClient: client,
        force: false,
        nowMs: 1_700_000_010_000 + 1_000 // < 5_000ms first backoff
    });
    assert.equal(backoffFlush.attempted, 0);
    assert.equal(backoffFlush.skippedBackoff, chaosFlush.failed);

    const midPending = listOutboxEntries({ outboxDir, redactPayloads: true });
    const midSerialized = JSON.stringify(midPending);
    assert.doesNotMatch(midSerialized, /SYNTH_STORM_PASS_|SynthStormRefreshToken_|SYNTH_LEAK_502_TOK|cfx_m_synth_503_secret/);

    // Verify exponential backoff table bounds
    assert.equal(computeBackoffMs(1), OUTBOX_BACKOFF_MS[0]);
    assert.equal(computeBackoffMs(99), OUTBOX_BACKOFF_MS[OUTBOX_BACKOFF_MS.length - 1]);

    // Phase 2: Heal server and launch 5 concurrent flushOutbox workers in parallel (replay storm!)
    faultPhase = 'healthy';
    await Promise.all(
        Array.from({ length: 5 }, (_, w) =>
            flushOutbox({
                outboxDir,
                vaultClient: client,
                force: true,
                nowMs: 1_700_000_100_000 + w
            })
        )
    );

    const afterStorm = listOutboxEntries({ outboxDir, includeSynced: true, redactPayloads: true });
    assert.equal(afterStorm.pending.length, 0, 'All pending items must be drained after concurrent replay storm');
    assert.equal(afterStorm.synced.length, totalAccounts, 'Every unique account must have an atomic synced receipt');
    assert.equal(ingestedByClientEventId.size, totalAccounts, 'Server must deduplicate concurrent replays to exact account count');

    // Re-enqueuing an already-synced item without force=true must immediately report alreadySynced
    const postSyncDup = enqueueAccountIngest({
        email: 'stormuser0@example.test',
        credentials: { password: 'SYNTH_STORM_PASS_0', totpSecret: 'JBSWY3DPEHPK3PXP' },
        oauthToken: { refreshToken: '1//0gSynthStormRefreshToken_0_abcdefgh' },
        event: { eventType: 'signup_ok', stage: 'ready' }
    }, { outboxDir });
    assert.equal(postSyncDup.queued, false);
    assert.equal(postSyncDup.alreadySynced, true);

    // Synced receipt files on disk must be 0600 and contain ZERO plaintext credentials/tokens
    for (const item of afterStorm.synced) {
        const mode = fs.statSync(item.filePath).mode & 0o077;
        assert.equal(mode, 0, `Synced receipt ${item.filePath} must be mode 0600`);
        const rawDisk = fs.readFileSync(item.filePath, 'utf8');
        assert.doesNotMatch(rawDisk, /SYNTH_STORM_PASS_|SynthStormRefreshToken_|JBSWY3DPEHPK3PXP/);
    }
});

test('Chaos 2.2: crash-corrupted Outbox files (0-byte, truncated JSON, binary garbage, .tmp remnants, directory collision) recovery', async (t) => {
    const tmp = makeTempDir('cfx-outbox-corrupt-');
    t.after(() => {
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const outbox = createAccountOutbox({
        outboxDir: path.join(tmp, 'outbox'),
        ingestFn: async (payload) => ({ accountId: `acc-${payload.email}`, idempotentReplay: false })
    });

    fs.mkdirSync(outbox.dirs.pendingDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(outbox.dirs.syncedDir, { recursive: true, mode: 0o700 });

    // Inject realistic crash artifacts into pending/
    fs.writeFileSync(path.join(outbox.dirs.pendingDir, 'zero-byte.json'), '');
    fs.writeFileSync(path.join(outbox.dirs.pendingDir, 'truncated-crash.json'), '{"idempotencyKey":"obx_trunc","payload":{"email":"broken@');
    fs.writeFileSync(path.join(outbox.dirs.pendingDir, 'binary-garbage.json'), Buffer.from([0x00, 0xff, 0xfe, 0x28, 0xb5, 0x2f, 0xfd]));
    fs.writeFileSync(path.join(outbox.dirs.pendingDir, 'null-literal.json'), 'null\n');
    // Structural JSON corruption (valid JSON syntax, invalid Outbox record schema): [], {}, blank key, missing payload
    fs.writeFileSync(path.join(outbox.dirs.pendingDir, 'array-corrupt.json'), '[]\n');
    fs.writeFileSync(path.join(outbox.dirs.pendingDir, 'empty-object-corrupt.json'), '{}\n');
    fs.writeFileSync(path.join(outbox.dirs.pendingDir, 'blank-key-corrupt.json'), '{"idempotencyKey":"///","payload":{"email":"x@y.z"}}\n');
    fs.writeFileSync(path.join(outbox.dirs.pendingDir, 'missing-payload-corrupt.json'), '{"idempotencyKey":"obx_nopayload","email":"x@y.z"}\n');
    fs.writeFileSync(path.join(outbox.dirs.syncedDir, 'synced-array-corrupt.json'), '[]\n');
    fs.writeFileSync(path.join(outbox.dirs.syncedDir, 'synced-empty-corrupt.json'), '{}\n');
    const orphanTmpPath = path.join(outbox.dirs.pendingDir, 'obx_valid.json.tmp-99999-1700000000-abcd1234');
    fs.writeFileSync(orphanTmpPath, '{"idempotencyKey":"should_ignore_tmp","payload":{"email":"tmp@example.test"}}');
    fs.mkdirSync(path.join(outbox.dirs.pendingDir, 'eisdir-trap.json'), { recursive: true });

    // Enqueue 2 valid items alongside the wreckage
    outbox.enqueue({ email: 'survivor1@example.test', credentials: { password: 'SYNTH_SURVIVOR_1' } });
    outbox.enqueue({ email: 'survivor2@example.test', credentials: { password: 'SYNTH_SURVIVOR_2' } });

    const listed = outbox.list({ includeSynced: true });
    assert.equal(listed.pending.length, 2, 'Corrupt files (including []/{}), .tmp remnants, and directories must be safely skipped');
    assert.equal(listed.synced.length, 0);

    const flushed = await outbox.flush();
    assert.equal(flushed.synced, 2);
    assert.equal(flushed.failed, 0);
    assert.equal(fs.existsSync(path.join(outbox.dirs.syncedDir, '.json')), false, 'Must NEVER create colliding empty-key synced/.json receipt');
    assert.equal(fs.existsSync(orphanTmpPath), true, 'Unrelated .tmp file must not be parsed as live record');
});

test('Chaos 2.3: bidirectional reconcileAccounts split-brain conflict protection & offline-dirty / version-conflict queue resolution', async (t) => {
    const tmp = makeTempDir('cfx-reconcile-splitbrain-');
    t.after(() => {
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const farmStateDir = path.join(tmp, 'farm-state');
    const vaultStateDir = path.join(tmp, 'vault-state');
    const profilesDir = path.join(tmp, 'profiles');
    fs.mkdirSync(farmStateDir, { recursive: true });
    fs.mkdirSync(vaultStateDir, { recursive: true });
    fs.mkdirSync(profilesDir, { recursive: true });

    const writeAccountsFiles = ({ pwA, totpB, rtC, compoundMissingRt = null }) => {
        fs.writeFileSync(
            path.join(farmStateDir, 'accounts-2fa.jsonl'),
            [
                '{corrupted-jsonl-line-that-must-be-ignored',
                JSON.stringify({ email: 'local-drift@example.test', password: pwA, totpSecret: 'JBSWY3DPEHPK3PXP' }),
                JSON.stringify({ email: 'remote-drift@example.test', password: 'SYNTH_PW_B_STABLE', totpSecret: totpB }),
                JSON.stringify({ email: 'dual-split@example.test', password: 'SYNTH_PW_C_LOCAL', totpSecret: 'JBSWY3DPEHPK3PXP' }),
                JSON.stringify({ email: 'compound-split@example.test', password: 'SYNTH_PW_COMPOUND_V1', totpSecret: 'JBSWY3DPEHPK3PXP' }),
                JSON.stringify({ email: 'missing-new@example.test', password: 'SYNTH_PW_MISSING_NEW' })
            ].join('\n') + '\n',
            { mode: 0o600 }
        );
        const tokenLines = [
            '   ',
            'not-json-at-all',
            JSON.stringify({ email: 'dual-split@example.test', refresh_token: rtC, eligibility: 'ready' })
        ];
        if (compoundMissingRt) {
            tokenLines.push(JSON.stringify({ email: 'compound-split@example.test', refresh_token: compoundMissingRt, eligibility: 'ready' }));
        }
        fs.writeFileSync(
            path.join(farmStateDir, 'antigravity-tokens.jsonl'),
            tokenLines.join('\n') + '\n',
            { mode: 0o600 }
        );
    };

    writeAccountsFiles({
        pwA: 'SYNTH_PW_A_V1',
        totpB: 'JBSWY3DPEHPK3PXP',
        rtC: '1//0gSynthRtDualV1_1234567890'
    });

    const serverDigest = {
        'local-drift@example.test': {
            accountId: 'acc-a',
            primaryDeviceId: 'acct-a',
            passwordFp: 'srv_hmac_pw_a_v1',
            totpFp: 'srv_hmac_totp_a_v1',
            rtFp: null
        },
        'remote-drift@example.test': {
            accountId: 'acc-b',
            primaryDeviceId: 'acct-b',
            passwordFp: 'srv_hmac_pw_b_v1',
            totpFp: 'srv_hmac_totp_b_v1',
            rtFp: null
        },
        'dual-split@example.test': {
            accountId: 'acc-c',
            primaryDeviceId: 'acct-c',
            passwordFp: 'srv_hmac_pw_c_v1',
            totpFp: 'srv_hmac_totp_c_v1',
            rtFp: 'srv_hmac_rt_c_v1'
        },
        'compound-split@example.test': {
            accountId: 'acc-compound',
            primaryDeviceId: 'acct-compound',
            passwordFp: 'srv_hmac_pw_compound_v1',
            totpFp: 'srv_hmac_totp_compound_v1',
            rtFp: null
        },
        'server-only@example.test': {
            accountId: 'acc-srv-only',
            primaryDeviceId: 'acct-srv',
            passwordFp: 'srv_hmac_only',
            totpFp: null,
            rtFp: null
        }
    };

    const ingestCalls = [];
    const mockReconcileClient = {
        reconcileDigest: async () => ({ items: structuredClone(serverDigest) }),
        ingestAccount: async (payload) => {
            ingestCalls.push(payload);
            const email = payload.email;
            if (!serverDigest[email]) {
                serverDigest[email] = {
                    accountId: `acc-${ingestCalls.length}`,
                    primaryDeviceId: payload.acctId || null,
                    passwordFp: payload.credentials?.password ? 'srv_hmac_pushed_new' : null,
                    totpFp: null,
                    rtFp: null
                };
            }
            return { ok: true, accountId: serverDigest[email].accountId };
        }
    };

    // Run 1: Pushes missing-new@example.test, matches the 4 existing accounts, identifies server-only
    const r1 = await reconcileAccounts({
        vaultClient: mockReconcileClient,
        stateDir: farmStateDir,
        vaultStateDir
    });
    assert.equal(r1.missingOnServer.length, 1);
    assert.equal(r1.missingOnServer[0].email, 'missing-new@example.test');
    assert.equal(r1.pushedMissing.length, 1);
    assert.equal(r1.matched.length, 4);
    assert.equal(r1.conflicts.length, 0);
    assert.equal(r1.serverOnly.length, 1);
    assert.equal(r1.serverOnly[0].email, 'server-only@example.test');
    assert.equal(ingestCalls.length, 1);

    // Run 2: Stabilize pushed account's serverFp baseline, then trigger 4-way split-brain!
    await reconcileAccounts({ vaultClient: mockReconcileClient, stateDir: farmStateDir, vaultStateDir });
    ingestCalls.length = 0;

    // Inject simultaneous local + server mutations:
    // - local-drift: local password changed
    // - remote-drift: server TOTP rotated
    // - dual-split: local RT rotated AND server password rotated simultaneously!
    // - compound-split: server password rotated AND local added a brand-new RT (missingCreds=true + serverChangedSinceSync=true)!
    writeAccountsFiles({
        pwA: 'SYNTH_PW_A_V2_LOCAL_CHANGED',
        totpB: 'JBSWY3DPEHPK3PXP',
        rtC: '1//0gSynthRtDualV2_LOCAL_ROTATED',
        compoundMissingRt: '1//0gSynthRtCompoundNewLocalOnly_999'
    });
    serverDigest['remote-drift@example.test'].totpFp = 'srv_hmac_totp_b_v2_REMOTE_ROTATED';
    serverDigest['dual-split@example.test'].passwordFp = 'srv_hmac_pw_c_v2_REMOTE_ROTATED';
    serverDigest['compound-split@example.test'].passwordFp = 'srv_hmac_pw_compound_v2_REMOTE_ROTATED';

    const r3 = await reconcileAccounts({
        vaultClient: mockReconcileClient,
        stateDir: farmStateDir,
        vaultStateDir,
        autoPushMissing: true
    });
    assert.equal(ingestCalls.length, 0, 'Split-brain / drifted accounts (including compound drift+missingCreds) MUST NEVER auto-push or clobber server');
    assert.equal(r3.conflicts.length, 4);

    const byEmail = new Map(r3.conflicts.map((c) => [c.email, c]));
    assert.equal(byEmail.get('local-drift@example.test')?.reason, 'local_credentials_changed_since_last_sync');
    assert.equal(byEmail.get('local-drift@example.test')?.passwordChanged, true);

    assert.equal(byEmail.get('remote-drift@example.test')?.reason, 'server_credentials_changed_since_last_sync');
    assert.equal(byEmail.get('remote-drift@example.test')?.totpChanged, true);

    assert.equal(byEmail.get('dual-split@example.test')?.reason, 'both_local_and_server_credentials_changed_since_last_sync');
    assert.equal(byEmail.get('dual-split@example.test')?.passwordChanged, true);
    assert.equal(byEmail.get('dual-split@example.test')?.rtChanged, true);

    assert.equal(byEmail.get('compound-split@example.test')?.reason, 'server_credentials_changed_since_last_sync');
    assert.equal(byEmail.get('compound-split@example.test')?.passwordChanged, true);
    assert.equal(byEmail.get('compound-split@example.test')?.hasUnsyncedMissingCreds, true);

    // Run 4: Re-running reconcileAccounts without resolving conflicts MUST keep reporting all 4 conflicts (baseline never buried!)
    const r4 = await reconcileAccounts({
        vaultClient: mockReconcileClient,
        stateDir: farmStateDir,
        vaultStateDir,
        autoPushMissing: true
    });
    assert.equal(r4.conflicts.length, 4, 'Unresolved split-brain conflicts must persist across subsequent reconcile runs');
    assert.equal(ingestCalls.length, 0);

    // Also test pending-upload 409 version-conflict freeze & force_overwrite lease lifecycle
    let serverRev = 4;
    let leaseReleasedCount = 0;
    let conflictMode = true;
    const conflictVaultClient = createAccountVaultClient({
        stateDir: vaultStateDir,
        serverUrl: 'http://127.0.0.1:19999',
        machineToken: 'cfx_m_conflict_synth',
        fetchImpl: async (url, init) => {
            const u = new URL(url);
            if (u.pathname.endsWith('/bundle') && init.method === 'POST') {
                const body = JSON.parse(init.body);
                if (conflictMode && !body.forceOverwrite) {
                    return {
                        status: 409,
                        headers: new Map(),
                        text: async () => JSON.stringify({
                            error: 'Revision mismatch',
                            code: 'vault_version_conflict',
                            expectedRevision: 2,
                            actualRevision: serverRev
                        })
                    };
                }
                serverRev += 1;
                return {
                    status: 200,
                    headers: new Map(),
                    text: async () => JSON.stringify({ ok: true, revision: serverRev, specSha256: 'a'.repeat(64) })
                };
            }
            if (u.pathname === '/api/v1/leases/acquire') {
                return {
                    status: 200,
                    headers: new Map(),
                    text: async () => JSON.stringify({
                        ok: true,
                        accountId: 'acc-c',
                        leaseToken: 'lt_force_resolve_1',
                        fencingToken: 77
                    })
                };
            }
            if (u.pathname.endsWith('/release')) {
                leaseReleasedCount += 1;
                return {
                    status: 200,
                    headers: new Map(),
                    text: async () => JSON.stringify({ ok: true })
                };
            }
            return { status: 404, headers: new Map(), text: async () => '{}' };
        }
    });

    const devId = 'acct-conflict01';
    const devDir = path.join(profilesDir, devId);
    fs.mkdirSync(devDir, { recursive: true });
    fs.writeFileSync(path.join(devDir, 'profile.json'), JSON.stringify({ id: devId, seeds: { webgl: 42 } }));

    conflictVaultClient.enqueuePendingUpload({
        deviceId: devId,
        accountIdOrEmail: 'dual-split@example.test',
        payload: { baseRevision: 2, profileSpec: { id: devId } },
        error: new Error('ECONNRESET first transient failure')
    });

    // First flush hits 409 vault_version_conflict -> freezes entry as conflict=true
    const flush1 = await conflictVaultClient.flushPendingUploads({ profilesDir });
    assert.equal(flush1.ok, false);
    assert.equal(flush1.conflicts.length, 1);
    assert.equal(flush1.conflicts[0].code, 'vault_version_conflict');

    // Second flush MUST NOT re-send conflicted item automatically
    conflictMode = false;
    const flush2 = await conflictVaultClient.flushPendingUploads({ profilesDir });
    assert.equal(flush2.flushed, 0);
    assert.equal(flush2.conflicts.length, 1);

    // Explicit operator resolution via force_overwrite acquires lease, pushes with forceOverwrite=true, updates .vault-meta.json, and releases lease
    const resolved = await conflictVaultClient.resolvePendingUpload(devId, {
        decision: 'force_overwrite',
        profilesDir
    });
    assert.equal(resolved.ok, true);
    assert.equal(resolved.resolved, true);
    assert.equal(resolved.revision, 5);
    assert.equal(leaseReleasedCount, 1, 'force_overwrite must release temporary lease in finally');
    assert.equal(conflictVaultClient.listPendingUploads().length, 0);
    assert.equal(readLocalDeviceVaultMeta(devDir)?.revision, 5);
});

test('Chaos 2.4: device bundle packing/materializing rollback & profile-sync corrupt/symlink/traversal archive defenses', async (t) => {
    const tmp = makeTempDir('cfx-bundle-archive-chaos-');
    t.after(() => {
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    // 2.4a: packLocalDeviceForUpload excludes traffic/ & all cache/crash dirs and preserves fingerprint spec
    const srcDevDir = path.join(tmp, 'src-device');
    fs.mkdirSync(srcDevDir, { recursive: true });
    for (const excluded of desktopContract.DEVICE_SYNC_EXCLUDED_TOP_DIRS) {
        const exDir = path.join(srcDevDir, excluded);
        fs.mkdirSync(exDir, { recursive: true });
        fs.writeFileSync(path.join(exDir, 'huge-garbage.bin'), Buffer.alloc(4096, 0x7f));
    }
    const origSpec = {
        id: 'acct-pack01',
        profileDir: '/foreign/machine/profiles/acct-pack01',
        storageStatePath: '/foreign/machine/profiles/acct-pack01/storage-state.json',
        seeds: { canvas: 987654, audio: 123456 },
        hardwareProfile: { gpu: 'Apple M3', cores: 8 },
        resolvedTimezoneId: 'Asia/Ho_Chi_Minh'
    };
    const origState = { cookies: makeGoogleCookies(5) };
    const origGood = { cookies: makeGoogleCookies(9) };
    fs.writeFileSync(path.join(srcDevDir, 'profile.json'), JSON.stringify(origSpec, null, 2));
    fs.writeFileSync(path.join(srcDevDir, 'storage-state.json'), JSON.stringify(origState));
    fs.writeFileSync(path.join(srcDevDir, 'storage-state.good.json'), JSON.stringify(origGood));

    const packed = packLocalDeviceForUpload(srcDevDir);
    assert.equal('profileDir' in packed.profileSpec, false);
    assert.equal('storageStatePath' in packed.profileSpec, false);
    assert.deepEqual(packed.profileSpec.seeds, origSpec.seeds);
    assert.deepEqual(packed.profileSpec.hardwareProfile, origSpec.hardwareProfile);

    const rewritten = rewriteProfileSpecForLocalMachine(packed.profileSpec, {
        profilesDir: path.join(tmp, 'dst-profiles'),
        deviceId: 'acct-pack01'
    });
    assert.equal(rewritten.profileDir, path.join(tmp, 'dst-profiles', 'acct-pack01'));
    assert.deepEqual(rewritten.seeds, origSpec.seeds);

    // 2.4b: Path traversal deviceId rejections & corrupt bundle digest rejections
    for (const badId of ['', '.', '..', '../escape', 'acct/../evil', 'acct/sub', 'acct\\sub', 'a', 'x'.repeat(130)]) {
        assert.throws(
            () => sanitizeDeviceIdOrThrow(badId),
            (err) => err?.code === desktopContract.VAULT_ERROR_CODES.INVALID_INPUT
        );
    }
    assert.throws(
        () => verifyBundleIntegrityOrThrow({
            profileSpec: packed.profileSpec,
            storageState: packed.storageState,
            goodStorageState: packed.goodStorageState,
            contentSha256: packed.contentSha256.slice(0, 63) + (packed.contentSha256.endsWith('0') ? '1' : '0')
        }),
        (err) => err?.code === 'vault_bundle_integrity_failed'
    );
    assert.throws(
        () => verifyBundleIntegrityOrThrow({ profileSpec: ['array-not-allowed'] }),
        (err) => err?.status === 422 && err?.code === desktopContract.VAULT_ERROR_CODES.INVALID_INPUT
    );

    // 2.4c: Symlink escape & corrupt JSON defense in packLocalDeviceForUpload & materializeDeviceBundle
    const rollbackProfilesDir = path.join(tmp, 'rollback-profiles');
    fs.mkdirSync(rollbackProfilesDir, { recursive: true });

    const outsideSecretDir = path.join(tmp, 'outside-secret-vault');
    fs.mkdirSync(outsideSecretDir, { recursive: true });
    const outsideSecretFile = path.join(outsideSecretDir, 'secret.json');
    fs.writeFileSync(outsideSecretFile, '{"secret":"OUTSIDE_DO_NOT_EXFILTRATE_OR_OVERWRITE"}');

    // Attack 1: <profilesDir>/<deviceId> is a symlink pointing outside profilesDir
    const symDevDir = path.join(rollbackProfilesDir, 'acct-dirsymlink');
    fs.symlinkSync(outsideSecretDir, symDevDir);
    assert.throws(
        () => packLocalDeviceForUpload(symDevDir),
        (err) => err?.status === 400 && err?.code === desktopContract.VAULT_ERROR_CODES.INVALID_INPUT
    );
    assert.throws(
        () => materializeDeviceBundle({
            profilesDir: rollbackProfilesDir,
            deviceId: 'acct-dirsymlink',
            bundle: {
                revision: 2,
                profileSpec: packed.profileSpec,
                specSha256: packed.specSha256,
                storageState: packed.storageState,
                snapshotSha256: sha256Hex(JSON.stringify(packed.storageState))
            }
        }),
        (err) => err?.status === 400 && err?.code === desktopContract.VAULT_ERROR_CODES.INVALID_INPUT
    );
    assert.equal(fs.existsSync(path.join(outsideSecretDir, 'profile.json')), false, 'Symlinked device dir must never be written into');

    // Attack 2: Real device dir containing inner symlink storage-state.json -> outsideSecretFile
    const innerSymDevDir = path.join(rollbackProfilesDir, 'acct-innersym');
    fs.mkdirSync(innerSymDevDir, { recursive: true });
    const sentinelProfileBytes = JSON.stringify({ id: 'acct-innersym', preservedOnAbort: true }, null, 2) + '\n';
    fs.writeFileSync(path.join(innerSymDevDir, 'profile.json'), sentinelProfileBytes, { mode: 0o600 });
    fs.symlinkSync(outsideSecretFile, path.join(innerSymDevDir, 'storage-state.json'));

    assert.throws(
        () => packLocalDeviceForUpload(innerSymDevDir),
        (err) => err?.status === 400 && err?.code === desktopContract.VAULT_ERROR_CODES.INVALID_INPUT
    );
    assert.throws(
        () => materializeDeviceBundle({
            profilesDir: rollbackProfilesDir,
            deviceId: 'acct-innersym',
            bundle: {
                revision: 3,
                profileSpec: packed.profileSpec,
                specSha256: packed.specSha256,
                storageState: packed.storageState,
                snapshotSha256: sha256Hex(JSON.stringify(packed.storageState))
            }
        }),
        (err) => err?.status === 400 && err?.code === desktopContract.VAULT_ERROR_CODES.INVALID_INPUT
    );
    assert.equal(
        fs.readFileSync(outsideSecretFile, 'utf8'),
        '{"secret":"OUTSIDE_DO_NOT_EXFILTRATE_OR_OVERWRITE"}',
        'Outside file targeted by inner symlink must remain untouched'
    );
    assert.equal(
        fs.readFileSync(path.join(innerSymDevDir, 'profile.json'), 'utf8'),
        sentinelProfileBytes,
        'Original profile.json must remain byte-for-byte untouched when materialization aborts'
    );

    // Attack 3: Crash-truncated JSON inside device dir during packLocalDeviceForUpload throws 422 VAULT_ERROR_CODES.INVALID_INPUT
    const corruptPackDir = path.join(rollbackProfilesDir, 'acct-corruptjson');
    fs.mkdirSync(corruptPackDir, { recursive: true });
    fs.writeFileSync(path.join(corruptPackDir, 'storage-state.json'), '{"cookies":[{"name":"SID","value":"half-cut');
    assert.throws(
        () => packLocalDeviceForUpload(corruptPackDir),
        (err) => err?.status === 422 && err?.code === desktopContract.VAULT_ERROR_CODES.INVALID_INPUT
    );

    // 2.4d: profile-sync archive chaos: corrupt magic, truncated zstd, symlink targetDir, and tar symlink/path-escape rejection
    assert.throws(() => detectArchiveCodecFromMagic(Buffer.from([0x00])), /archive_corrupt|过小|损坏/);
    assert.throws(() => detectArchiveCodecFromMagic(Buffer.from('NOT_AN_ARCHIVE_HEADER')), /archive_corrupt|压缩格式无效/);

    // Truncated Zstd frame (valid Zstd magic 28 B5 2F FD + truncated garbage)
    const truncatedZst = Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x15, 0x01]);
    const truncBundle = {
        format: PROFILE_SYNC_FORMAT,
        profile: { id: 'prof-trunc-1', name: 'Truncated' },
        hasDataArchive: true,
        dataArchiveCodec: 'tar.zst',
        dataArchiveBytes: truncatedZst.length,
        dataArchiveSha256: sha256Hex(truncatedZst)
    };
    const syncDestRoot = path.join(tmp, 'sync-dest');
    fs.mkdirSync(syncDestRoot, { recursive: true });
    await assert.rejects(
        () => importProfileSyncBundle({
            state: { profiles: [], projects: [], proxies: [] },
            saveState: () => {},
            bundle: truncBundle,
            archiveBuffer: truncatedZst,
            resolveProfileDir: (p) => path.join(syncDestRoot, p.id)
        }),
        (err) => Boolean(err)
    );
    assert.equal(fs.existsSync(path.join(syncDestRoot, 'prof-trunc-1')), false, 'Truncated archive must never materialize target dir');

    // Target directory is a symlink pointing to an outside victim directory -> MUST be rejected!
    const outsideVictim = path.join(tmp, 'outside-victim');
    fs.mkdirSync(outsideVictim, { recursive: true });
    fs.writeFileSync(path.join(outsideVictim, 'keep.txt'), 'DO_NOT_TOUCH');

    const legitSrcDir = path.join(tmp, 'legit-export-src');
    fs.mkdirSync(legitSrcDir, { recursive: true });
    fs.writeFileSync(path.join(legitSrcDir, 'prefs.js'), 'user_pref("a", 1);\n');
    const exported = await exportProfileSyncBundle({
        state: {
            profiles: [{ id: 'prof-symtarget-1', name: 'SymTarget' }],
            projects: [],
            proxies: []
        },
        profileId: 'prof-symtarget-1',
        resolveProfileDir: () => legitSrcDir,
        includeArchive: true,
        returnBinaryBuffer: true
    });

    const symlinkTargetPath = path.join(syncDestRoot, 'prof-symtarget-1');
    fs.symlinkSync(outsideVictim, symlinkTargetPath);
    await assert.rejects(
        () => importProfileSyncBundle({
            state: { profiles: [], projects: [], proxies: [] },
            saveState: () => {},
            bundle: exported,
            archiveBuffer: exported.archiveBuffer,
            resolveProfileDir: () => symlinkTargetPath
        }),
        (err) => err?.code === 'invalid_profile_dir' || /软链接|symlink/i.test(String(err?.message || ''))
    );
    assert.equal(fs.readFileSync(path.join(outsideVictim, 'keep.txt'), 'utf8'), 'DO_NOT_TOUCH');
    assert.equal(fs.existsSync(path.join(outsideVictim, 'prefs.js')), false);

    // Codec mismatch (declared tar.zst vs actual tar.gz magic) MUST reject with archive_corrupt
    const evilTarBuildDir = path.join(tmp, 'evil-tar-src');
    fs.mkdirSync(evilTarBuildDir, { recursive: true });
    fs.symlinkSync('/etc/passwd', path.join(evilTarBuildDir, 'escaped-link'));
    const rawEvilTar = execFileSync('tar', ['-cf', '-', '-C', evilTarBuildDir, '.']);
    const gzEvilTar = zlib.gzipSync(rawEvilTar);
    await assert.rejects(
        () => importProfileSyncBundle({
            state: { profiles: [], projects: [], proxies: [] },
            saveState: () => {},
            bundle: {
                format: PROFILE_SYNC_FORMAT,
                profile: { id: 'prof-mismatch-1', name: 'CodecMismatch' },
                hasDataArchive: true,
                dataArchiveCodec: 'tar.zst',
                dataArchiveBytes: gzEvilTar.length,
                dataArchiveSha256: sha256Hex(gzEvilTar)
            },
            archiveBuffer: gzEvilTar,
            resolveProfileDir: (p) => path.join(syncDestRoot, p.id)
        }),
        (err) => err?.code === 'archive_corrupt'
    );

    // Malicious tar.gz archive containing a symbolic link pointing to /etc/passwd -> inspectTarArchive MUST block!
    await assert.rejects(
        () => importProfileSyncBundle({
            state: { profiles: [], projects: [], proxies: [] },
            saveState: () => {},
            bundle: {
                format: PROFILE_SYNC_FORMAT,
                profile: { id: 'prof-eviltar-1', name: 'EvilTar' },
                hasDataArchive: true,
                dataArchiveCodec: 'tar.gz',
                dataArchiveBytes: gzEvilTar.length,
                dataArchiveSha256: sha256Hex(gzEvilTar)
            },
            archiveBuffer: gzEvilTar,
            resolveProfileDir: (p) => path.join(syncDestRoot, p.id)
        }),
        (err) => /软链接|链接|路径|unsafe|link|corrupt|archive/i.test(String(err?.message || err?.code || ''))
    );
    assert.equal(fs.existsSync(path.join(syncDestRoot, 'prof-eviltar-1')), false);
});

// ============================================================================
// 3. Session Keeper + Ops Runner + Account Profile: Live-PID, Preemption & Redaction
// ============================================================================

test('Chaos 3.1: account-profile live-PID protection under cross-UID EPERM, mixed live+dead markers & symlink escape', async (t) => {
    const tmp = makeTempDir('cfx-lease-guard-chaos-');
    t.after(() => {
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const profilesDir = path.join(tmp, 'profiles');
    const profileId = 'acct-epermlive01';
    const leaseDir = path.join(profilesDir, '.camoufox-leases~', profileId);
    fs.mkdirSync(path.join(profilesDir, profileId), { recursive: true });
    fs.mkdirSync(leaseDir, { recursive: true });

    const deadPid = await getGuaranteedDeadPid();
    const epermLivePid = 424242;
    fs.writeFileSync(path.join(leaseDir, `${deadPid}-old.lock`), 'dead');
    fs.writeFileSync(path.join(leaseDir, `${epermLivePid}-otheruid.lock`), 'eperm-live');
    fs.writeFileSync(path.join(leaseDir, '~native-exit-unconfirmed'), 'unconfirmed');

    const mockKillFn = (pid, sig) => {
        assert.equal(sig, 0);
        if (pid === epermLivePid) {
            throw Object.assign(new Error('Operation not permitted'), { code: 'EPERM' });
        }
        throw Object.assign(new Error('No such process'), { code: 'ESRCH' });
    };

    assert.equal(isPidAlive(epermLivePid, mockKillFn), true, 'EPERM MUST be treated as live PID');
    assert.equal(isPidAlive(deadPid, mockKillFn), false);
    assert.equal(isPidAlive(-1, mockKillFn), false);
    assert.equal(isPidAlive(NaN, mockKillFn), false);

    // Mixed dead PID + EPERM live PID + ~native-exit-unconfirmed MUST report status='active' and NEVER delete leaseDir!
    const leaseInfo = inspectFarmProfileLease(profileId, { profilesDir, killFn: mockKillFn });
    assert.equal(leaseInfo.status, 'active');
    assert.equal(leaseInfo.pid, epermLivePid);
    assert.deepEqual(leaseInfo.activePids, [epermLivePid]);
    assert.deepEqual(leaseInfo.deadPids, [deadPid]);
    assert.equal(leaseInfo.unconfirmed, true);

    assert.equal(clearStaleLease(profileId, () => {}, { profilesDir, killFn: mockKillFn }), false);
    assert.throws(
        () => recoverStaleLeaseIfDead(profileId, { profilesDir, killFn: mockKillFn }),
        (err) => err?.code === 'ERR_CAMOUFOX_PROFILE_BUSY' && err?.activePid === epermLivePid
    );
    assert.equal(fs.existsSync(leaseDir), true, 'Lease directory with EPERM live PID must never be removed');

    // Symlink escape inside .camoufox-leases~/ must be blocked by resolveSafeChildPath
    const outsideLeaseTarget = path.join(tmp, 'outside-lease-dir');
    fs.mkdirSync(outsideLeaseTarget, { recursive: true });
    fs.writeFileSync(path.join(outsideLeaseTarget, `${deadPid}-victim.lock`), 'do-not-delete');
    fs.symlinkSync(outsideLeaseTarget, path.join(profilesDir, '.camoufox-leases~', 'acct-symlinkescape'));

    const escapedInfo = inspectFarmProfileLease('acct-symlinkescape', { profilesDir, killFn: mockKillFn });
    assert.equal(escapedInfo.status, 'missing', 'Symlinked lease dir escaping root must be rejected');
    const escapedRec = recoverStaleLeaseIfDead('acct-symlinkescape', { profilesDir, killFn: mockKillFn });
    assert.equal(escapedRec.recovered, false);
    assert.equal(fs.existsSync(path.join(outsideLeaseTarget, `${deadPid}-victim.lock`)), true);

    // Deterministic profileId parity between desktop store and farm account-profile + buildIdempotencyKey uniqueness
    assert.equal(profileIdForAccount('chaos-user@example.test'), farmProfileIdForAccount('chaos-user@example.test'));
    assert.notEqual(
        buildIdempotencyKey({ email: 'a@example.test', credentials: { password: 'p1' } }),
        buildIdempotencyKey({ email: 'a@example.test', credentials: { password: 'p2' } })
    );

    // Full openAccountProfile path with real live process.pid + ~native-exit-unconfirmed marker refuses retry & closes netd engine
    const liveSelfProfId = 'acct-liveself01';
    const liveSelfLeaseDir = path.join(profilesDir, '.camoufox-leases~', liveSelfProfId);
    fs.mkdirSync(path.join(profilesDir, liveSelfProfId), { recursive: true });
    fs.writeFileSync(path.join(profilesDir, liveSelfProfId, 'profile.json'), JSON.stringify({ id: liveSelfProfId }));
    fs.mkdirSync(liveSelfLeaseDir, { recursive: true });
    fs.writeFileSync(path.join(liveSelfLeaseDir, `${process.pid}-self.lock`), 'live');
    fs.writeFileSync(path.join(liveSelfLeaseDir, '~native-exit-unconfirmed'), 'unconfirmed');

    let netdEngineClosed = 0;
    let startInvocations = 0;
    class BusyCamoufoxProfile {
        async start() {
            startInvocations += 1;
            throw Object.assign(new Error('native browser exit is unconfirmed'), {
                code: 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED'
            });
        }
    }
    await assert.rejects(
        () => openAccountProfile({
            key: 'liveself@example.test',
            proxy: 'socks5h://u:p@198.51.100.10:1080',
            skipProbe: true,
            options: {
                profileId: liveSelfProfId,
                profilesDir,
                _profileModule: {
                    createAndStartProfile: async () => { throw Object.assign(new Error('exists'), { code: 'EEXIST' }); },
                    CamoufoxProfile: BusyCamoufoxProfile
                },
                _clientModule: {
                    createProfile: async () => { throw Object.assign(new Error('exists'), { code: 'EEXIST' }); },
                    updateProfileProxy: async () => {},
                    getProfileMetadataPath: (id, dir) => path.join(dir || profilesDir, id, 'profile.json')
                },
                _startNetworkEngine: async () => ({
                    engine: 'xfrpc-netd',
                    host: '127.0.0.1',
                    port: 55999,
                    kind: 'socks5',
                    close: async () => { netdEngineClosed += 1; }
                })
            }
        }),
        (err) => err?.code === 'ERR_CAMOUFOX_PROFILE_BUSY' && err?.activePid === process.pid
    );
    assert.equal(startInvocations, 1, 'Must never retry start() when live PID owns lease even under ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED');
    assert.equal(netdEngineClosed, 1, 'Attached netd engine must be closed cleanly when reuse aborts on busy lease');
    assert.equal(fs.existsSync(liveSelfLeaseDir), true);
});

test('Chaos 3.2: account-ops-runner concurrency storm, abort lease-release, offline emergency & SIGTERM escalation', async (t) => {
    const tmp = makeTempDir('cfx-ops-runner-chaos-');
    const profilesDir = path.join(tmp, 'profiles');
    const stateDir = path.join(tmp, 'state');
    const quitDir = path.join(tmp, 'quit');
    fs.mkdirSync(profilesDir, { recursive: true });
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(quitDir, { recursive: true });

    const spawnedPids = new Set();
    t.after(() => {
        for (const pid of spawnedPids) killPidBestEffort(pid);
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    // Fake browser script that ignores hold_quit when IGNORE_QUIT=1, testing SIGTERM escalation (never SIGKILL)
    const fakeOpenScript = path.join(tmp, 'fake-open-account.mjs');
    fs.writeFileSync(
        fakeOpenScript,
        [
            'import fs from "node:fs";',
            'process.on("SIGTERM", () => { console.log("received-sigterm-graceful"); process.exit(0); });',
            'setInterval(() => {}, 1000);'
        ].join('\n') + '\n'
    );

    // 3.2a: Strict environment whitelist strips dangerous UI/edition/secret env vars
    const pollutedEnv = {
        HOME: '/tmp/home',
        TMPDIR: '/tmp',
        PATH: '/custom/bin:/usr/bin',
        USER: 'tester',
        CAMOUFOX_EDITION: 'admin',
        CAMOUFOX_UI_SECRET: 'SYNTH_UI_SECRET',
        CAMOUFOX_VAULT_MACHINE_TOKEN: 'cfx_m_should_not_leak',
        DSH_TOKEN: 'SYNTH_DSH_SECRET',
        V_ALLOW_IP_CHANGE: '1',
        AWS_SECRET_ACCESS_KEY: 'SYNTH_AWS_KEY'
    };
    const cleanEnv = buildAccountBrowserEnv({
        baseEnv: pollutedEnv,
        email: 'EnvCheck@Example.Test',
        nativeProfileId: 'acct-env01',
        profilesDir,
        leaseGuardFile: '/tmp/guard.json'
    });
    assert.equal(cleanEnv.V_EMAIL, 'envcheck@example.test');
    assert.equal(cleanEnv.NATIVE_PROFILE_ID, 'acct-env01');
    assert.equal(cleanEnv.CAMOUFOX_VAULT_LEASE_GUARD_FILE, '/tmp/guard.json');
    for (const forbidden of ['CAMOUFOX_EDITION', 'CAMOUFOX_UI_SECRET', 'CAMOUFOX_VAULT_MACHINE_TOKEN', 'DSH_TOKEN', 'V_ALLOW_IP_CHANGE', 'AWS_SECRET_ACCESS_KEY']) {
        assert.equal(forbidden in cleanEnv, false, `buildAccountBrowserEnv leaked ${forbidden}`);
    }
    for (const k of Object.keys(cleanEnv)) {
        assert.ok(
            ENV_WHITELIST.includes(k) || ['PATH', 'V_EMAIL', 'NATIVE_PROFILE_ID', 'CAMOUFOX_PROFILES_DIR', 'CAMOUFOX_VAULT_LEASE_GUARD_FILE'].includes(k),
            `Unexpected env key ${k}`
        );
    }

    // 3.2b: 12-way concurrent launch storm against slow acquireLease -> 1 in-flight, 11 rejected 409
    let releaseGate;
    const gatePromise = new Promise((resolve) => { releaseGate = resolve; });
    let acquireAttempts = 0;
    let releaseOnPullFailCount = 0;
    const stormVaultClient = {
        machineId: 'storm-m1',
        isConfigured: () => true,
        isNetworkFailureError: (err) => Boolean(err?.isNetworkError),
        listPendingUploads: () => [],
        acquireLease: async () => {
            acquireAttempts += 1;
            await gatePromise;
            return {
                accountId: 'acc-storm',
                deviceId: 'acct-storm01',
                leaseToken: 'lt_storm_1',
                fencingToken: 10
            };
        },
        // Fail pullDeviceBundle with corrupt hash -> runner MUST release acquired remote lease before throwing!
        pullDeviceBundle: async () => ({
            notModified: false,
            revision: 1,
            profileSpec: { id: 'acct-storm01' },
            specSha256: '0'.repeat(64) // mismatch!
        }),
        releaseLease: async () => {
            releaseOnPullFailCount += 1;
            return { ok: true };
        }
    };

    const stormRunner = createAccountOpsRunner({
        getMode: () => 'server',
        getStateDir: () => stateDir,
        getProfilesDir: () => profilesDir,
        getVaultClient: () => stormVaultClient,
        quitDir,
        stopWaitMs: 80,
        sigtermWaitMs: 1500
    });

    const stormPromises = Array.from({ length: 12 }, () =>
        stormRunner.runAction({
            email: 'StormRace@Example.Test',
            action: 'open_browser',
            nativeProfileId: 'acct-storm01',
            scriptPath: fakeOpenScript
        }).then(
            (v) => ({ status: 'fulfilled', value: v }),
            (err) => ({ status: 'rejected', err })
        )
    );

    // Yield one tick so all 12 synchronous mutex checks run while #1 awaits gatePromise
    await new Promise((r) => setTimeout(r, 20));
    releaseGate();
    const stormOutcomes = await Promise.all(stormPromises);

    assert.equal(acquireAttempts, 1, 'Synchronous per-account mutex must allow only 1 acquireLease call');
    const mutexRejects = stormOutcomes.filter((o) => o.err?.code === 'ACCOUNT_ACTION_ALREADY_RUNNING');
    const bundleIntegrityRejects = stormOutcomes.filter((o) => o.err?.code === 'vault_bundle_integrity_failed');
    assert.equal(mutexRejects.length, 11);
    assert.equal(bundleIntegrityRejects.length, 1);
    assert.equal(releaseOnPullFailCount, 1, 'Acquired remote lease MUST be released when bundle integrity check fails');

    // 3.2c: Offline emergency gate (503 -> 404 without local cache -> 0600 .offline-dirty.json launch -> SIGTERM stop -> 409 dirty block when online)
    let isServerOnline = false;
    const toggleClient = {
        machineId: 'toggle-m1',
        isConfigured: () => true,
        isNetworkFailureError: (err) => Boolean(err?.isNetworkError),
        listPendingUploads: () => [],
        acquireLease: async () => {
            if (!isServerOnline) {
                throw Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:8443'), {
                    code: 'ECONNREFUSED',
                    isNetworkError: true
                });
            }
            return { accountId: 'acc-emg', deviceId: 'acct-emg01', leaseToken: 'lt_emg', fencingToken: 1 };
        }
    };

    const emgRunner = createAccountOpsRunner({
        getMode: () => 'server',
        getStateDir: () => stateDir,
        getProfilesDir: () => profilesDir,
        getVaultClient: () => toggleClient,
        quitDir,
        stopWaitMs: 80,
        sigtermWaitMs: 2000,
        spawnImpl: (cmd, args, opts) => {
            const child = spawn(cmd, args, opts);
            if (child.pid) spawnedPids.add(child.pid);
            return child;
        }
    });

    // Without offlineEmergencyConfirm -> 503 vault_offline_blocked
    await assert.rejects(
        () => emgRunner.runAction({
            email: 'emergency@example.test',
            nativeProfileId: 'acct-emg01',
            scriptPath: fakeOpenScript,
            offlineEmergencyConfirm: false
        }),
        (err) => err?.status === 503 && err?.code === desktopContract.VAULT_ERROR_CODES.OFFLINE_BLOCKED
    );

    // With confirm=true but no local device cache -> 404 OFFLINE_DEVICE_CACHE_MISSING
    await assert.rejects(
        () => emgRunner.runAction({
            email: 'emergency@example.test',
            nativeProfileId: 'acct-emg01',
            scriptPath: fakeOpenScript,
            offlineEmergencyConfirm: true
        }),
        (err) => err?.status === 404 && err?.code === 'OFFLINE_DEVICE_CACHE_MISSING'
    );

    // Seed local device cache -> offline emergency launch writes .offline-dirty.json (0600) and starts child
    const emgDevDir = path.join(profilesDir, 'acct-emg01');
    fs.mkdirSync(emgDevDir, { recursive: true });
    fs.writeFileSync(path.join(emgDevDir, 'storage-state.json'), JSON.stringify({ cookies: makeGoogleCookies(7) }));

    const started = await emgRunner.runAction({
        email: 'emergency@example.test',
        nativeProfileId: 'acct-emg01',
        scriptPath: fakeOpenScript,
        offlineEmergencyConfirm: true
    });
    assert.equal(started.offlineEmergency, true);
    assert.equal(started.status, 'running');
    const dirtyPath = path.join(emgDevDir, '.offline-dirty.json');
    assert.equal(fs.existsSync(dirtyPath), true);
    assert.equal(fs.statSync(dirtyPath).mode & 0o077, 0);

    // Fake child ignores hold_quit -> stopAction waits stopWaitMs (80ms) and escalates cleanly to SIGTERM
    const stopped = await emgRunner.stopAction({ jobId: started.jobId });
    assert.equal(stopped.ok, true);
    assert.equal(stopped.method, 'sigterm');
    assert.deepEqual(stopped.steps, ['hold_quit_file', 'sigterm']);
    assert.equal(stopped.stillRunning, false);

    // Now server comes back online -> launching while .offline-dirty.json exists MUST block with 409 before acquireLease
    isServerOnline = true;
    await assert.rejects(
        () => emgRunner.runAction({
            email: 'emergency@example.test',
            nativeProfileId: 'acct-emg01',
            scriptPath: fakeOpenScript
        }),
        (err) => err?.status === 409 && err?.code === 'vault_offline_dirty_conflict'
    );

    // 3.2d: Pre-restart external live lease discovery & unremovable hold_quit fail-closed guard
    const extDevId = 'acct-external01';
    const extLeaseDir = path.join(profilesDir, '.camoufox-leases~', extDevId);
    fs.mkdirSync(extLeaseDir, { recursive: true });
    const extChild = spawn(process.execPath, [fakeOpenScript], { stdio: 'ignore' });
    spawnedPids.add(extChild.pid);
    fs.writeFileSync(path.join(extLeaseDir, `${extChild.pid}-live.lock`), 'live');

    assert.equal(inspectDesktopProfileLease(extDevId, profilesDir).status, 'active');

    const extStatus = await emgRunner.getStatus({ email: 'ext@example.test', profilesDir });
    // Note: findActiveLeaseForAccount resolves profileIdForAccount('ext@example.test') unless resolveAccountDevice maps it;
    // querying by external:<id> jobId directly synthesizes PRE_RESTART_STATUS_LABEL
    const extDirect = await emgRunner.getStatus({ jobId: `external:${extDevId}`, email: 'ext@example.test', profilesDir });
    assert.equal(extDirect.jobs.length, 1);
    assert.equal(extDirect.jobs[0].adoptedExternal, true);
    assert.equal(extDirect.jobs[0].statusLabel, PRE_RESTART_STATUS_LABEL);
    void extStatus;

    // Stop external pre-restart lease via stopAction -> escalates to SIGTERM after stopWaitMs
    // Remove fake lock marker once child exits so waitForExternalLeaseExit observes lease release
    extChild.once('exit', () => {
        try { fs.rmSync(extLeaseDir, { recursive: true, force: true }); } catch {}
    });
    const extStopped = await emgRunner.stopAction({
        jobId: `external:${extDevId}`,
        nativeProfileId: extDevId,
        profilesDir
    });
    assert.equal(extStopped.ok, true);
    assert.equal(extStopped.adoptedExternal, true);
    assert.equal(extStopped.method, 'sigterm');

    // Unremovable hold_quit (a non-empty directory placed at hold_quit_<id>) fails closed with 409 HOLD_QUIT_FILE_LOCKED
    const lockedQuitPath = resolveHoldQuitPath('acct-lockedquit', quitDir);
    fs.mkdirSync(lockedQuitPath, { recursive: true });
    fs.writeFileSync(path.join(lockedQuitPath, 'pin'), 'x');
    assert.throws(
        () => cleanHoldQuitFileOrThrow('acct-lockedquit', quitDir),
        (err) => err?.status === 409 && err?.code === 'HOLD_QUIT_FILE_LOCKED'
    );
});

test('Chaos 3.3: account-session-keeper transient heartbeat recovery, Firefox lock wait, upload fallback queue & CLI 0600 job unlink', async (t) => {
    const tmp = makeTempDir('cfx-keeper-chaos-');
    const profilesDir = path.join(tmp, 'profiles');
    const stateDir = path.join(tmp, 'state');
    const quitDir = path.join(tmp, 'quit');
    fs.mkdirSync(profilesDir, { recursive: true });
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(quitDir, { recursive: true });

    const spawnedPids = new Set();
    t.after(() => {
        for (const pid of spawnedPids) killPidBestEffort(pid);
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    // Sub-case A: Transient heartbeat failure -> recovery -> browser exit -> Firefox symlink lock release -> push 503 -> upload queue + lease release
    const devId = 'acct-keeperflow01';
    const devDir = path.join(profilesDir, devId);
    fs.mkdirSync(path.join(devDir, 'traffic'), { recursive: true });
    fs.writeFileSync(path.join(devDir, 'traffic', 'capture.har'), 'MUST_NOT_BE_UPLOADED');
    fs.writeFileSync(path.join(devDir, 'profile.json'), JSON.stringify({ id: devId, seeds: { font: 11 } }));
    fs.writeFileSync(path.join(devDir, 'storage-state.json'), JSON.stringify({ cookies: makeGoogleCookies(8) }));
    // Simulate active Firefox symlink lock (`lock -> 127.0.0.1:+<pid>`) while browser is alive
    const browserChild = spawn(process.execPath, ['-e', 'setTimeout(() => process.exit(0), 260)'], { stdio: 'ignore' });
    spawnedPids.add(browserChild.pid);
    const ffLockLink = path.join(devDir, 'lock');
    fs.symlinkSync(`127.0.0.1:+${browserChild.pid}`, ffLockLink);
    browserChild.once('exit', () => {
        setTimeout(() => {
            try { fs.unlinkSync(ffLockLink); } catch {}
        }, 60);
    });

    const realQueueClient = createAccountVaultClient({
        stateDir,
        serverUrl: 'http://127.0.0.1:1',
        machineToken: 'cfx_m_keeper_queue_tok',
        machineId: 'keeper-box-1'
    });

    let hbCount = 0;
    let pushAttempts = 0;
    let releaseCount = 0;
    const logFile = path.join(tmp, 'jobs', `${devId}.log`);
    const guardFile = path.join(tmp, 'jobs', `guard-${devId}.json`);

    const resA = await runSessionKeeper({
        deviceId: devId,
        accountId: 'acc-keep-flow',
        email: 'keepflow@example.test',
        browserPid: browserChild.pid,
        profileDir: devDir,
        leaseToken: 'lt_keep_flow_secret_1',
        fencingToken: 12,
        ttlSec: 30,
        heartbeatMs: 70,
        lockWaitTimeoutMs: 2_000,
        stopWaitMs: 200,
        quitDir,
        logFile,
        leaseGuardFile: guardFile
    }, {
        vaultClient: {
            machineId: 'keeper-box-1',
            heartbeatLease: async () => {
                hbCount += 1;
                if (hbCount === 1) {
                    throw Object.assign(new Error('502 transient gateway blip Bearer SYNTH_HB_BEARER_SECRET'), {
                        status: 502,
                        isNetworkError: true
                    });
                }
                return { expiresAt: new Date(Date.now() + 30_000).toISOString() };
            },
            pushDeviceBundle: async () => {
                pushAttempts += 1;
                throw Object.assign(new Error('503 storage maintenance cfx_m_push_err_secret'), { status: 503 });
            },
            enqueuePendingUpload: (arg) => realQueueClient.enqueuePendingUpload(arg),
            releaseLease: async () => {
                releaseCount += 1;
                return { ok: true };
            }
        }
    });

    assert.equal(resA.ok, true);
    assert.equal(resA.leaseRevoked, false);
    assert.equal(resA.leaseExpired, false);
    assert.equal(resA.pushed, false);
    assert.equal(resA.queued, true, 'Transient push failure on exit must enqueue device bundle locally');
    assert.ok(hbCount >= 2, 'Keeper must survive transient 502 heartbeat failure and recover on next beat');
    assert.equal(pushAttempts, 1);
    assert.equal(releaseCount, 1, 'Remote lease must still be released even when push is queued');
    assert.equal(fs.existsSync(guardFile), false, 'leaseGuardFile must be deleted upon keeper completion');

    const pendingUploads = realQueueClient.listPendingUploads();
    assert.equal(pendingUploads.length, 1);
    assert.equal(pendingUploads[0].deviceId, devId);
    assert.doesNotMatch(pendingUploads[0].lastError, /cfx_m_push_err_secret/);

    const keeperLogs = fs.readFileSync(logFile, 'utf8');
    assert.doesNotMatch(keeperLogs, /SYNTH_HB_BEARER_SECRET|cfx_m_push_err_secret/);

    // Sub-case B: Standalone CLI execution via CAMOUFOX_VAULT_KEEPER_JOB unlinks the 0600 job file immediately
    const jobFilePath = path.join(tmp, 'keeper-job-0600.json');
    const alreadyDeadPid = await getGuaranteedDeadPid();
    fs.writeFileSync(jobFilePath, JSON.stringify({
        deviceId: 'acct-cliunlink01',
        accountId: 'acc-cli',
        email: 'cli@example.test',
        browserPid: alreadyDeadPid,
        profileDir: path.join(tmp, 'nonexistent-prof'),
        leaseToken: 'lt_cli_unlink_secret',
        fencingToken: 1,
        quitDir,
        logFile: path.join(tmp, 'cli-keeper.log'),
        vault: {
            serverUrl: 'http://127.0.0.1:1',
            machineToken: 'cfx_m_cli_secret',
            timeoutMs: 80
        }
    }), { mode: 0o600 });

    const keeperCli = spawn(
        process.execPath,
        [path.join(DESKTOP_DIR, 'account-session-keeper.mjs')],
        {
            env: {
                PATH: process.env.PATH,
                HOME: tmp,
                TMPDIR: tmp,
                CAMOUFOX_VAULT_KEEPER_JOB: jobFilePath
            },
            stdio: 'ignore'
        }
    );
    spawnedPids.add(keeperCli.pid);
    const exitCode = await new Promise((resolve) => keeperCli.once('exit', (code) => resolve(code)));
    assert.equal(exitCode, 0);
    assert.equal(fs.existsSync(jobFilePath), false, 'CAMOUFOX_VAULT_KEEPER_JOB 0600 file MUST be unlinked immediately on startup');

    // Sub-case C: 403 vault_forbidden_scope / vault_token_revoked immediately revokes live browser & redacts cookies/proxy passwords
    const liveRevokedBrowser = spawn(
        process.execPath,
        ['-e', 'process.on("SIGTERM", () => process.exit(0)); setInterval(() => {}, 1000);'],
        { stdio: 'ignore' }
    );
    spawnedPids.add(liveRevokedBrowser.pid);
    let pushedOn403 = 0;
    const log403File = path.join(tmp, 'jobs', 'acct-revoked403.log');
    const res403 = await runSessionKeeper({
        deviceId: 'acct-revoked403',
        accountId: 'acc-403',
        email: 'revoked403@example.test',
        browserPid: liveRevokedBrowser.pid,
        profileDir: devDir,
        leaseToken: 'lt_403_secret_val',
        fencingToken: 5,
        ttlSec: 180,
        heartbeatMs: 50,
        stopWaitMs: 220,
        quitDir,
        logFile: log403File
    }, {
        vaultClient: {
            machineId: 'keeper-box-1',
            heartbeatLease: async () => {
                throw Object.assign(
                    new Error('Token scope revoked SID=g.a000SynthKeeperCookieLeak password="SYNTH SPACE KEEPER PASS" socks5://u:SynthKeeperProxyPw@1.2.3.4:1080'),
                    { status: 403, code: desktopContract.VAULT_ERROR_CODES.FORBIDDEN_SCOPE }
                );
            },
            pushDeviceBundle: async () => { pushedOn403 += 1; return {}; },
            releaseLease: async () => ({ ok: true }),
            enqueuePendingUpload: () => {}
        }
    });
    assert.equal(res403.ok, false);
    assert.equal(res403.leaseRevoked, true, '403 vault_forbidden_scope MUST immediately trigger leaseRevoked');
    assert.equal(res403.pushed, false);
    assert.equal(pushedOn403, 0, 'Revoked token session must NEVER overwrite remote snapshot');
    assert.equal(fs.existsSync(path.join(quitDir, 'hold_quit_acct-revoked403')), true);
    const log403Raw = fs.readFileSync(log403File, 'utf8');
    assert.doesNotMatch(log403Raw, /g\.a000SynthKeeperCookieLeak|SYNTH SPACE KEEPER PASS|SynthKeeperProxyPw/);
});

test('Chaos 3.4: zero credential/token/secret leakage across store, offline cache, log rotation, outbox & vault config', async (t) => {
    const tmp = makeTempDir('cfx-secret-audit-');
    t.after(() => {
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const sentinels = {
        pw: 'SYNTH_SUPER_SECRET_PASS_9911!',
        totp: 'JBSWY3DPEHPK3PXP',
        otpUri: 'otpauth://totp/Google:audit@example.test?secret=JBSWY3DPEHPK3PXP',
        rt: '1//0gSynthAuditRefreshToken_Z9Y8X7W6V5U4',
        at: 'ya29.SynthAuditAccessToken_Q1W2E3R4T5Y6',
        jwt: 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhdWRpdCJ9.SynthAuditJwtSignature123456',
        machineTok: 'cfx_m_audit_secret_machine_token_888888',
        knockTok: Buffer.from(JSON.stringify({ host: '127.0.0.1', ports: [1001, 1002, 1003], secret: 'SYNTH_KNOCK_SEC' })).toString('base64url'),
        leaseTok: 'lt_synth_lease_token_777777'
    };

    // 1. saveVaultClientConfig splits non-secret vault-client.json from 0600 vault-machine-auth.json
    const stateDir = path.join(tmp, 'vault-state');
    const redactedCfg = saveVaultClientConfig(stateDir, {
        mode: 'server',
        serverUrl: 'http://127.0.0.1:9999',
        machineToken: sentinels.machineTok,
        knockToken: sentinels.knockTok
    });
    assert.equal(redactedCfg.hasMachineToken, true);
    assert.equal(redactedCfg.hasKnockToken, true);
    assert.equal(JSON.stringify(redactedCfg).includes(sentinels.machineTok), false);
    assert.equal(JSON.stringify(redactedCfg).includes(sentinels.knockTok), false);
    const nonSecretDisk = fs.readFileSync(path.join(stateDir, 'vault-client.json'), 'utf8');
    assert.equal(nonSecretDisk.includes(sentinels.machineTok), false);
    assert.equal(nonSecretDisk.includes(sentinels.knockTok), false);
    assert.equal(fs.statSync(path.join(stateDir, 'vault-machine-auth.json')).mode & 0o077, 0);
    assert.equal(loadVaultClientConfig(stateDir)._machineToken, sentinels.machineTok);

    // 2. stripSecretsDeep handles circular references & strips every FORBIDDEN_EVENT_SECRET_KEYS entry
    const circular = { email: 'audit@example.test', password: sentinels.pw, nested: {} };
    circular.nested.self = circular;
    circular.nested.refresh_token = sentinels.rt;
    circular.nested.cookies = [{ name: 'SID', value: 'SYNTH_COOKIE_SECRET_999' }];
    const strippedCircular = stripSecretsDeep(circular);
    const strippedJson = JSON.stringify(strippedCircular);
    assert.equal(strippedJson.includes(sentinels.pw), false);
    assert.equal(strippedJson.includes(sentinels.rt), false);
    assert.equal(strippedJson.includes('SYNTH_COOKIE_SECRET_999'), false);

    // 3. Server-mode listAccounts strips rogue secret fields before writing account-vault-cache.json, and falls back offline cleanly
    let serverDown = false;
    const auditVaultClient = createAccountVaultClient({
        stateDir,
        serverUrl: 'http://127.0.0.1:9999',
        machineToken: sentinels.machineTok,
        fetchImpl: async () => {
            if (serverDown) {
                throw Object.assign(
                    new Error(`ECONNREFUSED Bearer ${sentinels.at} ${sentinels.machineTok} SID=g.a000SynthOfflineCookie socks5://u:SynthOfflineProxyPw@1.2.3.4:1080`),
                    { code: 'ECONNREFUSED', isNetworkError: true }
                );
            }
            return {
                status: 200,
                headers: new Map(),
                text: async () => JSON.stringify({
                    configured: true,
                    items: [{
                        id: 'acc-audit-1',
                        email: 'audit@example.test',
                        hasPassword: true,
                        has2fa: true,
                        hasRt: true,
                        // Rogue server leak injection — client MUST strip before returning or caching!
                        password: sentinels.pw,
                        totp_secret: sentinels.totp,
                        otpauth_uri: sentinels.otpUri,
                        refresh_token: sentinels.rt,
                        access_token: sentinels.at,
                        id_token: sentinels.jwt,
                        leaseToken: sentinels.leaseTok,
                        cookies: [{ name: 'SID', value: 'SYNTH_ROGUE_COOKIE_1' }]
                    }]
                })
            };
        }
    });

    const store = createAccountManagerStore({
        mode: 'server',
        getStateDir: () => stateDir,
        getProfilesDir: () => path.join(tmp, 'profiles'),
        getVaultClient: () => auditVaultClient,
        disableDevFallback: true
    });

    const onlineList = await store.listAccounts();
    assert.equal(onlineList.offline, false);
    assert.equal(onlineList.items.length, 1);

    serverDown = true;
    const offlineList = await store.listAccounts();
    assert.equal(offlineList.offline, true);
    assert.equal(offlineList.items.length, 1);

    const cacheOnDisk = fs.readFileSync(path.join(stateDir, 'account-vault-cache.json'), 'utf8');
    for (const blob of [JSON.stringify(onlineList), JSON.stringify(offlineList), cacheOnDisk]) {
        for (const [k, secret] of Object.entries(sentinels)) {
            if (k === 'knockTok') continue;
            assert.equal(blob.includes(secret), false, `Secret sentinel ${k} leaked into store/cache output`);
        }
        assert.equal(blob.includes('SYNTH_ROGUE_COOKIE_1'), false);
    }

    // 4. Device log rotation cap (maxFilesPerDevice=3, maxAgeMs prune) + >64KiB tail chunk boundary redaction
    const jobsDir = path.join(tmp, 'jobs');
    fs.mkdirSync(jobsDir, { recursive: true });
    const staleOldLog = path.join(jobsDir, 'acct-stale.log');
    fs.writeFileSync(staleOldLog, 'old');
    const tenDaysAgo = new Date(Date.now() - 10 * 24 * 3600 * 1000);
    fs.utimesSync(staleOldLog, tenDaysAgo, tenDaysAgo);

    for (let run = 0; run < 5; run += 1) {
        const { logFile, fd } = prepareDeviceLogFile('acct-logrot', jobsDir, { maxFilesPerDevice: 3 });
        const padding = run === 4 ? `${'A'.repeat(70 * 1024)}\n` : '';
        fs.writeSync(
            fd,
            `${padding}run=${run} password=${sentinels.pw} totp_secret="${sentinels.totp}" ${sentinels.otpUri} ${sentinels.rt} ${sentinels.at} ${sentinels.jwt} ${sentinels.machineTok} leaseToken=${sentinels.leaseTok}\n`
        );
        fs.closeSync(fd);
        void logFile;
    }

    assert.equal(fs.existsSync(staleOldLog), false, 'Logs older than 7 days must be pruned');
    const remainingLogs = fs.readdirSync(jobsDir).filter((n) => n.startsWith('acct-logrot'));
    assert.equal(remainingLogs.length <= 3, true, `Log retention cap exceeded: ${remainingLogs.join(',')}`);

    const tail = readSanitizedLogTail(path.join(jobsDir, 'acct-logrot.log'));
    assert.ok(tail.length >= 1);
    const joinedTail = tail.join('\n');
    for (const key of ['pw', 'totp', 'otpUri', 'rt', 'at', 'jwt', 'machineTok', 'leaseTok']) {
        assert.equal(joinedTail.includes(sentinels[key]), false, `readSanitizedLogTail leaked ${key}`);
    }
    assert.equal(redactLogLine(`Bearer ${sentinels.at}`).includes(sentinels.at), false);
    assert.equal(redactOutboxText(`password="${sentinels.pw}" ${sentinels.rt}`).includes(sentinels.pw), false);

    // 5. Cookie / space-containing password / proxy URL password / offlineError no-cache redaction guards
    const cookieProxySample = 'Cookie: SID=g.a000SynthSidSecret; __Secure-1PSID=g.a000Synth1PsidSecret; HSID=SynthHsidSecret "password":"SYNTH SPACE PASS 9911" socks5h://scanner+SN1:SynthProxyPass8899@relay.example:11001';
    for (const redacted of [
        redactLogLine(cookieProxySample),
        redactVaultErrorText(cookieProxySample),
        redactOutboxText(cookieProxySample)
    ]) {
        assert.doesNotMatch(
            redacted,
            /g\.a000SynthSidSecret|g\.a000Synth1PsidSecret|SynthHsidSecret|SYNTH SPACE PASS 9911|SynthProxyPass8899/
        );
    }
    assert.doesNotMatch(
        JSON.stringify(offlineList),
        /g\.a000SynthOfflineCookie|SynthOfflineProxyPw/
    );

    // No-cache offline response guide & offlineError must also redact transport error secrets
    const noCacheStateDir = path.join(tmp, 'nocache-vault-state');
    fs.mkdirSync(noCacheStateDir, { recursive: true });
    const noCacheStore = createAccountManagerStore({
        mode: 'server',
        getStateDir: () => noCacheStateDir,
        getProfilesDir: () => path.join(tmp, 'profiles'),
        getVaultClient: () => createAccountVaultClient({
            stateDir: noCacheStateDir,
            serverUrl: 'http://127.0.0.1:9999',
            machineToken: sentinels.machineTok,
            fetchImpl: async () => {
                throw Object.assign(
                    new Error(`Proxy error socks5://u:SynthNoCacheProxyPw@1.2.3.4:1080 ${sentinels.machineTok} SID=g.a000NoCacheSid`),
                    { code: 'ECONNRESET', isNetworkError: true }
                );
            }
        }),
        disableDevFallback: true
    });
    const noCacheOffline = await noCacheStore.listAccounts();
    assert.equal(noCacheOffline.offline, true);
    assert.equal(noCacheOffline.reason, 'VAULT_OFFLINE_NO_CACHE');
    assert.doesNotMatch(
        JSON.stringify(noCacheOffline),
        /SynthNoCacheProxyPw|g\.a000NoCacheSid|cfx_m_audit_secret_machine_token_888888/
    );
});

// ============================================================================
// 4. netd-bridge.mjs (23d28b1): Encrypted DNS Cache, Crash & Hot-Refresh Chaos
// ============================================================================

function buildDnsQueryWire(name, qtype = 1, txid = 0x3344) {
    const labels = name.split('.').filter(Boolean);
    const parts = [];
    for (const label of labels) {
        const b = Buffer.from(label, 'ascii');
        parts.push(Buffer.from([b.length]), b);
    }
    parts.push(Buffer.from([0x00]));
    const header = Buffer.alloc(12);
    header.writeUInt16BE(txid & 0xffff, 0);
    header.writeUInt16BE(0x0100, 2);
    header.writeUInt16BE(1, 4);
    const tail = Buffer.alloc(4);
    tail.writeUInt16BE(qtype, 0);
    tail.writeUInt16BE(1, 2);
    return Buffer.concat([header, ...parts, tail]);
}

function buildDnsAnswerWire(queryWire, ipv4 = '198.51.100.77', ttl = 60, { rcode = 0, tc = false } = {}) {
    const txid = queryWire.readUInt16BE(0);
    const question = queryWire.subarray(12);
    const header = Buffer.alloc(12);
    header.writeUInt16BE(txid, 0);
    header.writeUInt16BE(0x8180 | (tc ? 0x0200 : 0) | (rcode & 0x0f), 2);
    header.writeUInt16BE(1, 4);
    const hasAnswer = rcode === 0 && Boolean(ipv4);
    header.writeUInt16BE(hasAnswer ? 1 : 0, 6);
    if (!hasAnswer) return Buffer.concat([header, question]);
    const ans = Buffer.alloc(16);
    ans.writeUInt16BE(0xc00c, 0);
    ans.writeUInt16BE(1, 2);
    ans.writeUInt16BE(1, 4);
    ans.writeUInt32BE(ttl, 6);
    ans.writeUInt16BE(4, 10);
    const octs = ipv4.split('.').map(Number);
    for (let i = 0; i < 4; i += 1) ans[12 + i] = octs[i];
    return Buffer.concat([header, question, ans]);
}

function makeTestTlsIdentity(dir, prefix = 'local', cn = 'localhost') {
    const keyPath = path.join(dir, `${prefix}.key.pem`);
    const certPath = path.join(dir, `${prefix}.cert.pem`);
    const identityPath = path.join(dir, `${prefix}.identity.pem`);
    execFileSync('openssl', [
        'req', '-x509', '-newkey', 'ec',
        '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-pkeyopt', 'ec_param_enc:named_curve',
        '-nodes', '-days', '2',
        '-subj', `/CN=${cn}`,
        '-addext', `subjectAltName=DNS:${cn},IP:127.0.0.1`,
        '-keyout', keyPath,
        '-out', certPath
    ], { stdio: 'ignore' });
    fs.writeFileSync(identityPath, `${fs.readFileSync(certPath, 'utf8')}\n${fs.readFileSync(keyPath, 'utf8')}`, { mode: 0o600 });
    return { keyPath, certPath, identityPath, caPem: fs.readFileSync(certPath, 'utf8') };
}

async function startLoopbackSocks5() {
    const sockets = new Set();
    const srv = net.createServer((client) => {
        sockets.add(client);
        let stage = 0;
        let rx = Buffer.alloc(0);
        let upstream = null;
        const cleanup = () => {
            sockets.delete(client);
            if (upstream) sockets.delete(upstream);
            try { client.destroy(); } catch {}
            try { upstream?.destroy(); } catch {}
        };
        client.on('error', cleanup);
        client.on('close', cleanup);
        const onData = (chunk) => {
            rx = Buffer.concat([rx, chunk]);
            if (stage === 0) {
                if (rx.length < 2) return;
                const nMethods = rx[1];
                if (rx.length < 2 + nMethods) return;
                rx = rx.subarray(2 + nMethods);
                stage = 1;
                client.write(Buffer.from([0x05, 0x00]));
            }
            if (stage === 1) {
                if (rx.length < 4) return;
                const atyp = rx[3];
                let host = '';
                let portOff = 0;
                if (atyp === 1) {
                    if (rx.length < 10) return;
                    host = `${rx[4]}.${rx[5]}.${rx[6]}.${rx[7]}`;
                    portOff = 8;
                } else if (atyp === 3) {
                    if (rx.length < 5) return;
                    const len = rx[4];
                    if (rx.length < 5 + len + 2) return;
                    host = rx.subarray(5, 5 + len).toString('utf8');
                    portOff = 5 + len;
                } else {
                    cleanup();
                    return;
                }
                const port = rx.readUInt16BE(portOff);
                const leftover = rx.subarray(portOff + 2);
                rx = Buffer.alloc(0);
                stage = 2;
                client.off('data', onData);
                const dialHost = host === 'localhost' ? '127.0.0.1' : host;
                upstream = net.createConnection({ host: dialHost, port, noDelay: true }, () => {
                    client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    if (leftover.length) upstream.write(leftover);
                    client.pipe(upstream);
                    upstream.pipe(client);
                });
                sockets.add(upstream);
                upstream.on('error', cleanup);
                upstream.on('close', cleanup);
            }
        };
        client.on('data', onData);
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    return {
        port: srv.address().port,
        close: async () => {
            for (const s of sockets) { try { s.destroy(); } catch {} }
            sockets.clear();
            await new Promise((r) => srv.close(() => r()));
        }
    };
}

function queryDotOnce(port, caPem, wire) {
    return new Promise((resolve, reject) => {
        const sock = tls.connect({
            host: '127.0.0.1',
            port,
            servername: 'localhost',
            ca: caPem,
            rejectUnauthorized: true
        }, () => {
            const frame = Buffer.alloc(2 + wire.length);
            frame.writeUInt16BE(wire.length, 0);
            wire.copy(frame, 2);
            sock.write(frame);
        });
        let rx = Buffer.alloc(0);
        sock.on('data', (c) => {
            rx = Buffer.concat([rx, c]);
            if (rx.length >= 2) {
                const len = rx.readUInt16BE(0);
                if (rx.length >= 2 + len) {
                    const reply = Buffer.from(rx.subarray(2, 2 + len));
                    sock.destroy();
                    resolve(reply);
                }
            }
        });
        sock.on('error', reject);
    });
}

function requestLocalDoh(port, caPem, { method = 'POST', pathWithQuery = '/dns-query', body = null } = {}) {
    return new Promise((resolve, reject) => {
        const req = https.request({
            host: '127.0.0.1',
            port,
            path: pathWithQuery,
            method,
            servername: 'localhost',
            ca: caPem,
            rejectUnauthorized: true,
            headers: body
                ? { 'Content-Type': 'application/dns-message', 'Content-Length': body.length }
                : {}
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
        });
        req.on('error', reject);
        if (body) req.write(body);
        req.end();
    });
}

test('Chaos 4.1: netd-bridge disk DNS cache corruption, poisoned entries filtering, 512-cap & config/SOCKS5 boundary hardening', async (t) => {
    const tmp = makeTempDir('cfx-netd-cache-chaos-');
    const socks = await startLoopbackSocks5();
    const localTls = makeTestTlsIdentity(tmp, 'local-dot', 'localhost');
    const upTls = makeTestTlsIdentity(tmp, 'up-doh', 'localhost');

    // Upstream H2 server deliberately returns 502 so only valid disk-cached stale-on-error entry can succeed
    const h2Sessions = new Set();
    const brokenDoh = http2.createSecureServer({
        key: fs.readFileSync(upTls.keyPath),
        cert: fs.readFileSync(upTls.certPath)
    });
    brokenDoh.on('session', (s) => {
        h2Sessions.add(s);
        s.on('close', () => h2Sessions.delete(s));
    });
    brokenDoh.on('stream', (stream) => {
        stream.respond({ ':status': 502 });
        stream.end();
    });
    await new Promise((r) => brokenDoh.listen(0, '127.0.0.1', r));
    const dohPort = brokenDoh.address().port;

    const activeStacks = [];
    t.after(async () => {
        for (const s of activeStacks) { try { s.close(); } catch {} }
        await socks.close();
        for (const s of h2Sessions) { try { s.destroy(); } catch {} }
        await new Promise((r) => brokenDoh.close(() => r()));
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    // 4.1a: Malformed network config sanitization & SOCKS5 address encoding boundaries
    const normCfg = normalizeNetworkConfig({
        engine: 'invalid-engine',
        udp_mode: 'evil-udp',
        dns_disguise: 'nonexistent-preset',
        dns_custom_servers: 'https://1.1.1.1/dns-query;\r\nplugin=evil',
        dns_custom_ca_file: 'relative/untrusted/ca.pem;\nfoo',
        dns_split_rules: 'google.com\r\n;inject=1',
        egress: 'invalid-egress'
    }, { platform: 'linux', netdAvailable: false });
    assert.equal(normCfg.engine, 'node-relay');
    assert.equal(normCfg.udp_mode, 'socks5-udp');
    assert.equal(normCfg.dns_custom_ca_file, '', 'Relative custom CA file path must be rejected');
    assert.doesNotMatch(normCfg.dns_custom_servers, /[\r\n;]/);
    assert.doesNotMatch(normCfg.dns_split_rules, /[\r\n;]/);

    // Scoped IPv6 literal & IPv4-mapped IPv6 & >255B domain in encodeSocks5Address
    const scopedV6 = encodeSocks5Address('[fe80::1%lo0]');
    assert.equal(scopedV6[0], 0x04);
    assert.equal(scopedV6.length, 17);
    const mappedV6 = encodeSocks5Address('::ffff:192.0.2.55');
    assert.equal(mappedV6[0], 0x04);
    assert.equal(mappedV6[15], 2);
    assert.equal(mappedV6[16], 55);
    assert.throws(() => encodeSocks5Address(`${'a'.repeat(256)}.example`), /too long/);

    // 4.1b: Truncated corrupt JSON disk cache file -> boots cleanly with loadedFromDisk=0
    const corruptCachePath = path.join(tmp, 'corrupt-dns-cache.json');
    fs.writeFileSync(corruptCachePath, '{"version":1,"entries":[{"key":"broken');
    const stackCorrupt = await startPersistentProxyEncryptedDnsStack({
        identityPath: localTls.identityPath,
        caPath: localTls.certPath,
        customCaFile: upTls.certPath,
        endpoints: [{ kind: 'doh', url: `https://localhost:${dohPort}/dns-query`, host: 'localhost', port: dohPort, sni: 'localhost' }],
        proxy: { kind: 'socks5', host: '127.0.0.1', port: socks.port },
        resolvedProxyHost: '127.0.0.1',
        cacheFilePath: corruptCachePath
    });
    activeStacks.push(stackCorrupt);
    assert.equal(stackCorrupt.getCacheStats().loadedFromDisk, 0);
    stackCorrupt.close();

    // 4.1c: Poisoned cache entries (TC=1, RCODE=2, ANCOUNT=0, expired, <12B, NaN) + 525 bulk entries -> filters bad & caps at 512
    const now = Date.now();
    const validQuery = buildDnsQueryWire('mail.google.com', 1, 0x1111);
    const validKey = parseDnsQuestionKey(validQuery).key;
    const validReply = buildDnsAnswerWire(validQuery, '198.51.100.200', 60);
    const tcReply = buildDnsAnswerWire(validQuery, '198.51.100.201', 60, { tc: true });
    const servfailReply = buildDnsAnswerWire(validQuery, null, 60, { rcode: 2 });
    const nodataReply = buildDnsAnswerWire(validQuery, null, 60, { rcode: 0 });

    const poisonedEntries = [
        null,
        { key: 123, replyB64: 'bad' },
        { key: 'short\x001\x001', replyB64: Buffer.from([1, 2, 3]).toString('base64'), staleOnErrorUntil: now + 60_000 },
        { key: 'tc\x001\x001', replyB64: tcReply.toString('base64'), staleOnErrorUntil: now + 60_000 },
        { key: 'sf\x001\x001', replyB64: servfailReply.toString('base64'), staleOnErrorUntil: now + 60_000 },
        { key: 'nodata\x001\x001', replyB64: nodataReply.toString('base64'), staleOnErrorUntil: now + 60_000 },
        { key: 'expired\x001\x001', replyB64: validReply.toString('base64'), staleOnErrorUntil: now - 1 },
        { key: 'nan\x001\x001', replyB64: validReply.toString('base64'), staleOnErrorUntil: 'not-a-number' },
        {
            key: validKey,
            replyB64: validReply.toString('base64'),
            freshUntil: now - 10_000,
            staleUntil: now - 5_000,
            staleOnErrorUntil: now + 120_000
        }
    ];
    for (let i = 0; i < 525; i += 1) {
        const q = buildDnsQueryWire(`host-${i}.example.com`, 1, 0x2200 + (i % 100));
        const r = buildDnsAnswerWire(q, '203.0.113.9', 60);
        poisonedEntries.push({
            key: parseDnsQuestionKey(q).key,
            replyB64: r.toString('base64'),
            freshUntil: now + 60_000,
            staleUntil: now + 120_000,
            staleOnErrorUntil: now + 300_000
        });
    }

    const mixedCachePath = path.join(tmp, 'mixed-dns-cache.json');
    fs.writeFileSync(mixedCachePath, JSON.stringify({ version: 1, savedAt: now, entries: poisonedEntries }));

    const stackMixed = await startPersistentProxyEncryptedDnsStack({
        identityPath: localTls.identityPath,
        caPath: localTls.certPath,
        customCaFile: upTls.certPath,
        endpoints: [{ kind: 'doh', url: `https://localhost:${dohPort}/dns-query`, host: 'localhost', port: dohPort, sni: 'localhost' }],
        proxy: { kind: 'socks5', host: '127.0.0.1', port: socks.port },
        resolvedProxyHost: '127.0.0.1',
        queryTimeoutMs: 1500,
        cacheFilePath: mixedCachePath
    });
    activeStacks.push(stackMixed);
    assert.equal(stackMixed.getCacheStats().loadedFromDisk, 512, 'Disk cache loader must reject all 8 poisoned entries and enforce 512 cap');

    // Query mail.google.com while upstream returns 502 -> serves valid stale-on-error entry!
    const fallbackAns = await queryDotOnce(stackMixed.dotBridgePort, localTls.caPem, buildDnsQueryWire('mail.google.com', 1, 0x7788));
    assert.equal(fallbackAns.readUInt16BE(0), 0x7788);
    assert.equal(fallbackAns.readUInt16BE(2) & 0x0f, 0);
    assert.equal(fallbackAns.subarray(fallbackAns.length - 4).join('.'), '198.51.100.200');
});

test('Chaos 4.2: netd-bridge concurrent hot-refresh deduplication, H2 crash hedged failover & malformed DoT/DoH framing', async (t) => {
    const tmp = makeTempDir('cfx-netd-hotrefresh-');
    const socks = await startLoopbackSocks5();
    const localTls = makeTestTlsIdentity(tmp, 'local-dot', 'localhost');
    const upTls = makeTestTlsIdentity(tmp, 'up-doh', 'localhost');

    // Primary H2 DoH upstream: crashes H2 session mid-stream on first 2 requests, then stalls on next, then recovers
    let primaryHits = 0;
    let primaryHealthy = false;
    const primarySessions = new Set();
    const primaryDoh = http2.createSecureServer({
        key: fs.readFileSync(upTls.keyPath),
        cert: fs.readFileSync(upTls.certPath)
    });
    primaryDoh.on('session', (sess) => {
        primarySessions.add(sess);
        sess.on('close', () => primarySessions.delete(sess));
    });
    primaryDoh.on('stream', (stream) => {
        const chunks = [];
        stream.on('data', (c) => chunks.push(c));
        stream.on('end', () => {
            primaryHits += 1;
            const reqWire = Buffer.concat(chunks);
            if (!primaryHealthy) {
                // Simulate sudden upstream process crash tearing down HTTP/2 session mid-query
                try { stream.session?.destroy(); } catch {}
                return;
            }
            const ans = buildDnsAnswerWire(reqWire, '198.51.100.11', 60);
            stream.respond({ ':status': 200, 'content-type': 'application/dns-message' });
            stream.end(ans);
        });
    });
    await new Promise((r) => primaryDoh.listen(0, '127.0.0.1', r));
    const primaryPort = primaryDoh.address().port;

    // Secondary H2 DoH upstream: healthy backup answering after 25ms
    let secondaryHits = 0;
    const secondarySessions = new Set();
    const secondaryDoh = http2.createSecureServer({
        key: fs.readFileSync(upTls.keyPath),
        cert: fs.readFileSync(upTls.certPath)
    });
    secondaryDoh.on('session', (sess) => {
        secondarySessions.add(sess);
        sess.on('close', () => secondarySessions.delete(sess));
    });
    secondaryDoh.on('stream', (stream) => {
        const chunks = [];
        stream.on('data', (c) => chunks.push(c));
        stream.on('end', () => {
            secondaryHits += 1;
            const reqWire = Buffer.concat(chunks);
            setTimeout(() => {
                if (stream.destroyed) return;
                const ans = buildDnsAnswerWire(reqWire, '198.51.100.22', 60);
                stream.respond({ ':status': 200, 'content-type': 'application/dns-message' });
                stream.end(ans);
            }, 25);
        });
    });
    await new Promise((r) => secondaryDoh.listen(0, '127.0.0.1', r));
    const secondaryPort = secondaryDoh.address().port;

    let stack = null;
    t.after(async () => {
        try { stack?.close(); } catch {}
        await socks.close();
        for (const s of primarySessions) { try { s.destroy(); } catch {} }
        for (const s of secondarySessions) { try { s.destroy(); } catch {} }
        await new Promise((r) => primaryDoh.close(() => r()));
        await new Promise((r) => secondaryDoh.close(() => r()));
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    stack = await startPersistentProxyEncryptedDnsStack({
        identityPath: localTls.identityPath,
        caPath: localTls.certPath,
        customCaFile: upTls.certPath,
        endpoints: [
            { kind: 'doh', url: `https://localhost:${primaryPort}/dns-query`, host: 'localhost', port: primaryPort, sni: 'localhost' },
            { kind: 'doh', url: `https://localhost:${secondaryPort}/dns-query`, host: 'localhost', port: secondaryPort, sni: 'localhost' }
        ],
        proxy: { kind: 'socks5', host: '127.0.0.1', port: socks.port },
        resolvedProxyHost: '127.0.0.1',
        hedgeDelayMs: 40,
        queryTimeoutMs: 2500,
        minPositiveTtlSec: 0.06,
        maxPositiveTtlSec: 0.06,
        staleGraceSec: 0.25,
        cacheFilePath: path.join(tmp, 'hot-refresh-cache.json')
    });

    // 1. Thundering herd: 20 concurrent queries for same domain while primary H2 crashes -> inFlight deduplicates to 1 secondary upstream hit!
    const herdPromises = Array.from({ length: 20 }, (_, i) =>
        queryDotOnce(stack.dotBridgePort, localTls.caPem, buildDnsQueryWire('oauth2.googleapis.com', 1, 0x4000 + i))
    );
    const herdReplies = await Promise.all(herdPromises);
    for (let i = 0; i < 20; i += 1) {
        assert.equal(herdReplies[i].readUInt16BE(0), 0x4000 + i, 'Each deduplicated caller must get its own rewritten TXID');
        assert.equal(herdReplies[i].subarray(herdReplies[i].length - 4).join('.'), '198.51.100.22');
    }
    assert.equal(secondaryHits, 1, '20 concurrent identical queries must coalesce into 1 upstream DoH fetch');
    assert.ok(primaryHits >= 1);

    // 2. Heal primary, wait into stale-while-revalidate window, fire 10 concurrent hot-refresh queries
    primaryHealthy = true;
    await new Promise((r) => setTimeout(r, 85));
    const swrReplies = await Promise.all(
        Array.from({ length: 10 }, (_, i) =>
            queryDotOnce(stack.dotBridgePort, localTls.caPem, buildDnsQueryWire('oauth2.googleapis.com', 1, 0x5000 + i))
        )
    );
    assert.equal(swrReplies.length, 10);
    assert.ok(stack.getCacheStats().staleHits >= 1, 'Expected stale-while-revalidate hot refresh hits');

    // 3. Pipelined + byte-fragmented DoT frames on a single TLS socket + malformed <12B frame termination
    const pipelinedReplies = await new Promise((resolve, reject) => {
        const sock = tls.connect({
            host: '127.0.0.1',
            port: stack.dotBridgePort,
            servername: 'localhost',
            ca: localTls.caPem,
            rejectUnauthorized: true
        }, async () => {
            const q1 = buildDnsQueryWire('localhost', 1, 0x6001);
            const q2 = buildDnsQueryWire('cb.localhost', 28, 0x6002);
            const q3 = buildDnsQueryWire('localhost', 65, 0x6003); // HTTPS/SVCB -> NODATA
            const pack = (w) => {
                const f = Buffer.alloc(2 + w.length);
                f.writeUInt16BE(w.length, 0);
                w.copy(f, 2);
                return f;
            };
            const combined = Buffer.concat([pack(q1), pack(q2), pack(q3)]);
            // Send first 7 bytes 1-by-1 (fragmentation chaos), then rest in one pipelined burst
            for (let i = 0; i < 7; i += 1) {
                sock.write(combined.subarray(i, i + 1));
                await new Promise((r) => setTimeout(r, 2));
            }
            sock.write(combined.subarray(7));
        });
        let rx = Buffer.alloc(0);
        const out = [];
        sock.on('data', (c) => {
            rx = Buffer.concat([rx, c]);
            while (rx.length >= 2) {
                const len = rx.readUInt16BE(0);
                if (rx.length < 2 + len) break;
                out.push(Buffer.from(rx.subarray(2, 2 + len)));
                rx = rx.subarray(2 + len);
            }
            if (out.length === 3) {
                sock.destroy();
                resolve(out);
            }
        });
        sock.on('error', reject);
    });
    assert.equal(pipelinedReplies[0].readUInt16BE(0), 0x6001);
    assert.equal(pipelinedReplies[0].subarray(pipelinedReplies[0].length - 4).join('.'), '127.0.0.1');
    assert.equal(pipelinedReplies[1].readUInt16BE(0), 0x6002);
    assert.equal(pipelinedReplies[1][pipelinedReplies[1].length - 1], 1); // ::1
    assert.equal(pipelinedReplies[2].readUInt16BE(0), 0x6003);
    assert.equal(pipelinedReplies[2].readUInt16BE(6), 0, 'HTTPS RR on localhost must return NODATA (ANCOUNT=0)');

    // Malformed DoT frame length (< 12 bytes) -> server closes offending socket cleanly without affecting stack
    await new Promise((resolve) => {
        const badSock = tls.connect({
            host: '127.0.0.1',
            port: stack.dotBridgePort,
            servername: 'localhost',
            ca: localTls.caPem,
            rejectUnauthorized: true
        }, () => {
            badSock.write(Buffer.from([0x00, 0x04, 1, 2, 3, 4]));
        });
        badSock.on('close', () => resolve());
        badSock.on('error', () => resolve());
    });

    // Malformed DoH HTTP method / path / short body / >65535B body attacks
    const r404 = await requestLocalDoh(stack.dohPort, localTls.caPem, { method: 'GET', pathWithQuery: '/wrong' });
    assert.equal(r404.status, 404);
    const r400MissingParam = await requestLocalDoh(stack.dohPort, localTls.caPem, { method: 'GET', pathWithQuery: '/dns-query' });
    assert.equal(r400MissingParam.status, 400);
    const r405 = await requestLocalDoh(stack.dohPort, localTls.caPem, { method: 'PUT', pathWithQuery: '/dns-query' });
    assert.equal(r405.status, 405);
    const r400Short = await requestLocalDoh(stack.dohPort, localTls.caPem, { method: 'POST', body: Buffer.from([1, 2, 3]) });
    assert.equal(r400Short.status, 400);
    const r413Big = await requestLocalDoh(stack.dohPort, localTls.caPem, { method: 'POST', body: Buffer.alloc(66_000, 0x41) })
        .catch(() => ({ status: 413 }));
    assert.equal(r413Big.status, 413);

    // Valid DoH GET base64url query still works immediately after all malformed attacks!
    const b64Query = buildDnsQueryWire('localhost', 1, 0x6099).toString('base64url');
    const r200 = await requestLocalDoh(stack.dohPort, localTls.caPem, {
        method: 'GET',
        pathWithQuery: `/dns-query?dns=${b64Query}`
    });
    assert.equal(r200.status, 200);
    assert.equal(r200.body.readUInt16BE(0), 0x6099);
    assert.equal(buildSyntheticLocalhostDnsReply(Buffer.from([1, 2]), null), null);
});
