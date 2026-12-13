// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression test suite covering every bug fixed during the Account Vault review.
// Runs remotely on tp5 via ops/scripts/remote-ops.mjs (no real secrets, no live browsers).

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
    generateKekRing,
    sealBlobBuffer,
    openBlobBuffer,
    redactText
} from '../ops/cloud-server/account-vault-crypto.mjs';
import { createPinnedHttpsAgent } from '../fingerprint/desktop/cloud-bridge.mjs';
import {
    sanitizeDeviceIdOrThrow,
    normalizeAndValidateTlsPin,
    verifyBundleIntegrityOrThrow,
    materializeDeviceBundle,
    saveVaultClientConfig,
    loadVaultClientConfig,
    createAccountVaultClient,
    sha256Hex,
    canonicalJsonStringify
} from '../fingerprint/desktop/account-vault-client.mjs';
import {
    redactLogLine,
    createAccountOpsRunner
} from '../fingerprint/desktop/account-ops-runner.mjs';
import { runSessionKeeper } from '../fingerprint/desktop/account-session-keeper.mjs';
import {
    resolveOutboxDirs,
    buildIdempotencyKey,
    redactOutboxText
} from '../farm/core/account-outbox.mjs';
import {
    countLoginCookiesFromObject,
    buildLocalMigrationPlan
} from '../ops/scripts/migrate-to-server.mjs';
import { reconcileAccounts } from '../ops/scripts/account-sync-reconcile.mjs';
import {
    upsertSshConfigBlock,
    renderLaunchdPlist
} from '../ops/scripts/bootstrap-workstation.mjs';
import {
    createKekRingPayload,
    splitSecret2of3,
    combineShares2of3,
    encryptColdBackup,
    decryptColdBackup
} from '../ops/scripts/vault-ops/init-master-key.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeGoogleCookies(count, { domain = '.google.com', expires = Math.floor(Date.now() / 1000) + 86400 } = {}) {
    const names = [
        'SID', 'HSID', 'SSID', 'APISID', 'SAPISID',
        '__Secure-1PSID', '__Secure-3PSID', '__Secure-1PAPISID', '__Secure-3PAPISID',
        '__Secure-1PSIDTS', '__Secure-3PSIDTS', 'SIDCC', '__Secure-1PSIDCC', '__Secure-3PSIDCC'
    ];
    return names.slice(0, count).map((name, i) => ({
        name,
        value: `SYNTH_COOKIE_${i}_${name}`,
        domain,
        path: '/',
        expires
    }));
}

test('Review Regression 1: openBlobBuffer enforces Zstd maxOutputLength against decompression bombs', () => {
    const ring = generateKekRing();
    const aad = { table: 'device_snapshots', entityId: 'acct-bomb', recordId: 'snap-1', kekVersion: 1 };
    // Highly compressible 2 MiB zero buffer -> tiny compressed blob, exceeds 64 KiB cap on decompress
    const bigRaw = Buffer.alloc(2 * 1024 * 1024, 0x41);
    const sealed = sealBlobBuffer(ring, bigRaw, aad);
    assert.ok(sealed.cipherBuf.length < 32 * 1024, 'expected high Zstd compression ratio');

    assert.throws(
        () => openBlobBuffer(ring, sealed, aad, { maxOutputLength: 64 * 1024 }),
        /ERR_BUFFER_TOO_LARGE|larger than|maxOutputLength|length|output|size|limit/i
    );
    const opened = openBlobBuffer(ring, sealed, aad, { maxOutputLength: 4 * 1024 * 1024 });
    assert.equal(opened.length, bigRaw.length);
});

test('Review Regression 2: redactText & redactLogLine & redactOutboxText sanitize tokens, Bearer, JWT, leaseToken without corrupting JSON', () => {
    const sampleJson = JSON.stringify({
        password: 'FAKE_PASS_QUOTE_TEST',
        leaseToken: 'lt_fake_9999',
        token: 'cfx_m_deadbeef_SECRETVALUE123',
        auth: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature_part_xyz'
    });
    const rServer = redactText(sampleJson);
    assert.doesNotMatch(rServer, /FAKE_PASS_QUOTE_TEST|lt_fake_9999|SECRETVALUE123|signature_part_xyz/);
    const reparsed = JSON.parse(rServer);
    assert.equal(reparsed.password, '[REDACTED]');
    assert.equal(reparsed.leaseToken, '[REDACTED]');

    const rLog = redactLogLine('Authorization: Bearer secret_abc_123 cfx_m_aa11bb22_xyz987 leaseToken=lt_12345');
    assert.doesNotMatch(rLog, /secret_abc_123|xyz987|lt_12345/);

    const rOutbox = redactOutboxText('err Bearer token_xyz eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYSJ9.sig12345678');
    assert.doesNotMatch(rOutbox, /token_xyz|sig12345678/);
});

test('Review Regression 3: TLS pin fail-closed validation rejects empty or malformed SHA-256 pins', async () => {
    assert.throws(
        () => createPinnedHttpsAgent('127.0.0.1', 8443, 'not-a-valid-pin'),
        (err) => err?.code === 'ERR_INVALID_TLS_FINGERPRINT'
    );
    assert.throws(
        () => createPinnedHttpsAgent('127.0.0.1', 8443, '', { requirePin: true }),
        (err) => err?.code === 'ERR_INVALID_TLS_FINGERPRINT'
    );
    assert.throws(
        () => normalizeAndValidateTlsPin('ab:cd:ef'),
        (err) => err?.code === 'ERR_INVALID_TLS_FINGERPRINT'
    );
    const validPin = 'A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00';
    assert.equal(normalizeAndValidateTlsPin(validPin).length, 64);
    const validAgent = createPinnedHttpsAgent('127.0.0.1', 8443, validPin, { requirePin: true });
    assert.ok(validAgent && typeof validAgent.createConnection === 'function');

    // Vault HTTPS client without tlsFingerprintSha256 must fail closed (never accept arbitrary certs)
    const unpinnedVaultClient = createAccountVaultClient({
        serverUrl: 'https://127.0.0.1:18443',
        machineToken: 'cfx_m_fake_token_no_pin'
    });
    await assert.rejects(
        () => unpinnedVaultClient.whoami(),
        (err) => err?.code === 'ERR_INVALID_TLS_FINGERPRINT'
    );

    const tmp = makeTempDir('camoufox-tlspin-');
    try {
        assert.throws(
            () => saveVaultClientConfig(tmp, { tlsFingerprintSha256: 'short-bad-pin' }),
            (err) => err?.code === 'ERR_INVALID_TLS_FINGERPRINT'
        );
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('Review Regression 4: verifyBundleIntegrityOrThrow fails closed on malformed sha256 and checks goodSnapshotSha256', () => {
    const spec = { id: 'acct-test1', seeds: { canvas: 1 } };
    const state = { cookies: makeGoogleCookies(6) };
    const goodState = { cookies: makeGoogleCookies(10) };

    assert.throws(
        () => verifyBundleIntegrityOrThrow({
            profileSpec: spec,
            specSha256: 'not-64-hex',
            storageState: state,
            snapshotSha256: sha256Hex(JSON.stringify(state))
        }),
        /specSha256|sha256|format|invalid/i
    );

    assert.throws(
        () => verifyBundleIntegrityOrThrow({
            profileSpec: spec,
            specSha256: sha256Hex(canonicalJsonStringify(spec)),
            storageState: state,
            snapshotSha256: sha256Hex(JSON.stringify(state)),
            goodStorageState: goodState,
            goodSnapshotSha256: '0'.repeat(64)
        }),
        /goodSnapshotSha256|mismatch|校验失败/i
    );

    // Valid bundle passes
    verifyBundleIntegrityOrThrow({
        profileSpec: spec,
        specSha256: sha256Hex(canonicalJsonStringify(spec)),
        storageState: state,
        snapshotSha256: sha256Hex(JSON.stringify(state)),
        goodStorageState: goodState,
        goodSnapshotSha256: sha256Hex(JSON.stringify(goodState))
    });
});

test('Review Regression 5: materializeDeviceBundle protects stronger local storage-state.good.json and sanitizes deviceId', () => {
    const tmp = makeTempDir('camoufox-mat-');
    try {
        assert.throws(() => sanitizeDeviceIdOrThrow('../escape'), /deviceId|无效|非法/i);
        assert.throws(() => sanitizeDeviceIdOrThrow('acct/evil'), /deviceId|无效|非法/i);

        const deviceId = 'acct-protect1';
        const devDir = path.join(tmp, deviceId);
        fs.mkdirSync(devDir, { recursive: true });
        const strongLocalGood = { cookies: makeGoogleCookies(12) };
        fs.writeFileSync(path.join(devDir, 'storage-state.good.json'), JSON.stringify(strongLocalGood));

        const weakRemoteGood = { cookies: makeGoogleCookies(2) };
        const spec = { id: deviceId, profileDir: '/old/path', storageStatePath: '/old/path/storage-state.json' };
        const bundle = {
            revision: 5,
            profileSpec: spec,
            specSha256: sha256Hex(canonicalJsonStringify(spec)),
            storageState: weakRemoteGood,
            snapshotSha256: sha256Hex(JSON.stringify(weakRemoteGood)),
            goodStorageState: weakRemoteGood,
            goodSnapshotSha256: sha256Hex(JSON.stringify(weakRemoteGood))
        };

        // Default (forceOverwriteLocal: false) MUST keep strong 12-cookie local good snapshot
        materializeDeviceBundle({ profilesDir: tmp, deviceId, bundle });
        const afterDefault = JSON.parse(fs.readFileSync(path.join(devDir, 'storage-state.good.json'), 'utf8'));
        assert.equal(afterDefault.cookies.length, 12, 'Stronger local good snapshot must not be downgraded');

        // Explicit forceOverwriteLocal: true allows overwrite (used by rollback export / discard)
        materializeDeviceBundle({ profilesDir: tmp, deviceId, bundle, forceOverwriteLocal: true });
        const afterForce = JSON.parse(fs.readFileSync(path.join(devDir, 'storage-state.good.json'), 'utf8'));
        assert.equal(afterForce.cookies.length, 2, 'Explicit forceOverwriteLocal should replace local good snapshot');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('Review Regression 6: loadVaultClientConfig honors custom configFilePath and resolvePendingUpload handles discard', async () => {
    const tmp = makeTempDir('camoufox-cfg-');
    try {
        const customFile = path.join(tmp, 'custom-vault.json');
        fs.writeFileSync(customFile, JSON.stringify({
            mode: 'server',
            serverUrl: 'https://127.0.0.1:9443',
            machineId: 'custom-box-01'
        }), { mode: 0o600 });

        const loaded = loadVaultClientConfig(tmp, { configFilePath: customFile });
        assert.equal(loaded.serverUrl, 'https://127.0.0.1:9443');
        assert.equal(loaded.machineId, 'custom-box-01');

        const client = createAccountVaultClient({ stateDir: tmp, configFilePath: customFile });
        client.enqueuePendingUpload({
            deviceId: 'acct-pending1',
            accountIdOrEmail: 'pending1@example.com',
            error: new Error('Bearer secret_leak_999')
        });
        const listed = client.listPendingUploads();
        assert.equal(listed.length, 1);
        assert.doesNotMatch(listed[0].lastError, /secret_leak_999/);

        const res = await client.resolvePendingUpload('acct-pending1', { decision: 'discard' });
        assert.equal(res.resolved, true);
        assert.equal(client.listPendingUploads().length, 0);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('Review Regression 7: account-ops-runner blocks double-click race, blocks offline-dirty server launch, and fails closed if keeper spawn fails', async () => {
    const tmp = makeTempDir('camoufox-runner-reg-');
    const profilesDir = path.join(tmp, 'profiles');
    const quitDir = path.join(tmp, 'quit');
    const mockOpenScript = path.join(tmp, 'mock-open-account.mjs');
    fs.mkdirSync(path.join(profilesDir, 'acct-dirty1'), { recursive: true });
    fs.mkdirSync(path.join(profilesDir, 'acct-race1'), { recursive: true });
    fs.mkdirSync(quitDir, { recursive: true });
    fs.writeFileSync(mockOpenScript, 'setTimeout(() => {}, 5000);\n');

    try {
        // 7a. Offline-dirty conflict blocks server-mode launch before acquiring lease
        fs.writeFileSync(
            path.join(profilesDir, 'acct-dirty1', '.offline-dirty.json'),
            JSON.stringify({ email: 'dirty1@example.com', markedAt: new Date().toISOString() })
        );
        let acquireCalls = 0;
        const dirtyClient = {
            isConfigured: () => true,
            getConfig: () => ({ serverUrl: 'https://127.0.0.1:1', machineId: 'm1' }),
            listPendingUploads: () => [],
            acquireLease: async () => { acquireCalls += 1; return {}; }
        };
        const dirtyRunner = createAccountOpsRunner({
            getMode: () => 'server',
            getStateDir: () => tmp,
            getProfilesDir: () => profilesDir,
            getVaultClient: () => dirtyClient,
            quitDir
        });
        await assert.rejects(
            () => dirtyRunner.runAction({
                email: 'dirty1@example.com',
                action: 'open_browser',
                nativeProfileId: 'acct-dirty1',
                acctId: 'acct-dirty1',
                profilesDir,
                scriptPath: mockOpenScript
            }),
            (err) => err?.status === 409 && err?.code === 'vault_offline_dirty_conflict'
        );
        assert.equal(acquireCalls, 0, 'Must not acquire remote lease when offline-dirty conflict exists');

        // 7b. Keeper spawn failure fails closed: aborts browser and releases remote lease
        let releaseCalls = 0;
        let spawnedCount = 0;
        const fakeSpec = { id: 'acct-race1', profileDir: '', storageStatePath: '' };
        const fakeState = { cookies: makeGoogleCookies(10) };
        const failKeeperClient = {
            isConfigured: () => true,
            getConfig: () => ({ serverUrl: 'https://127.0.0.1:1', machineId: 'm1' }),
            listPendingUploads: () => [],
            acquireLease: async () => ({
                leaseToken: 'lt_test_1',
                fencingToken: 1,
                ttlSeconds: 180,
                expiresAt: new Date(Date.now() + 180_000).toISOString()
            }),
            pullDeviceBundle: async () => ({
                revision: 1,
                profileSpec: fakeSpec,
                specSha256: sha256Hex(canonicalJsonStringify(fakeSpec)),
                storageState: fakeState,
                snapshotSha256: sha256Hex(JSON.stringify(fakeState))
            }),
            releaseLease: async () => { releaseCalls += 1; return { released: true }; }
        };
        const failKeeperRunner = createAccountOpsRunner({
            getMode: () => 'server',
            getStateDir: () => tmp,
            getProfilesDir: () => profilesDir,
            getVaultClient: () => failKeeperClient,
            getVaultTransportConfig: () => ({ serverUrl: 'https://127.0.0.1:1', machineId: 'm1' }),
            quitDir,
            spawnImpl: () => {
                spawnedCount += 1;
                if (spawnedCount === 2) {
                    throw new Error('simulated ENOMEM spawning session keeper');
                }
                return spawn(process.execPath, ['-e', 'setTimeout(() => {}, 5000)'], {
                    detached: true,
                    stdio: 'ignore'
                });
            }
        });
        await assert.rejects(
            () => failKeeperRunner.runAction({
                email: 'race1@example.com',
                action: 'open_browser',
                nativeProfileId: 'acct-race1',
                acctId: 'acct-race1',
                profilesDir,
                scriptPath: mockOpenScript
            }),
            (err) => err?.code === 'VAULT_KEEPER_SPAWN_FAILED'
        );
        assert.equal(releaseCalls, 1, 'Remote lease MUST be released when session keeper fails to spawn');
        assert.equal(fs.existsSync(path.join(quitDir, 'hold_quit_acct-race1')), true, 'hold_quit file must be written to stop browser');

        // 7c. Synchronous double-click race protection: second concurrent runAction rejects with 409 immediately
        let slowAcquireReject;
        const slowClient = {
            isConfigured: () => true,
            getConfig: () => ({ serverUrl: 'https://127.0.0.1:1', machineId: 'm1' }),
            listPendingUploads: () => [],
            acquireLease: () => new Promise((_resolve, reject) => { slowAcquireReject = reject; })
        };
        const raceRunner = createAccountOpsRunner({
            getMode: () => 'server',
            getStateDir: () => tmp,
            getProfilesDir: () => profilesDir,
            getVaultClient: () => slowClient,
            quitDir
        });
        const firstPromise = raceRunner.runAction({
            email: 'dup@example.com',
            action: 'open_browser',
            nativeProfileId: 'acct-dup1',
            acctId: 'acct-dup1',
            profilesDir,
            scriptPath: mockOpenScript
        });
        await assert.rejects(
            () => raceRunner.runAction({
                email: 'dup@example.com',
                action: 'open_browser',
                nativeProfileId: 'acct-dup1',
                acctId: 'acct-dup1',
                profilesDir,
                scriptPath: mockOpenScript
            }),
            (err) => err?.status === 409
        );
        slowAcquireReject(Object.assign(new Error('aborted'), { status: 503 }));
        await assert.rejects(() => firstPromise);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('Review Regression 8: session-keeper stops browser gracefully on lease revocation (401/409) and local TTL expiry (split-brain guard)', async () => {
    const tmp = makeTempDir('camoufox-keeper-reg-');
    const profilesDir = path.join(tmp, 'profiles');
    const quitDir = path.join(tmp, 'quit');
    const devDir = path.join(profilesDir, 'acct-keep1');
    fs.mkdirSync(devDir, { recursive: true });
    fs.mkdirSync(quitDir, { recursive: true });

    try {
        // 8a. Revocation (409 lease_revoked) stops browser via hold_quit and skips upload
        const child1 = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
        const guard1 = path.join(tmp, 'guard1.json');
        let pushCount1 = 0;
        let hbCalls1 = 0;
        const res1 = await runSessionKeeper({
            email: 'keep1@example.com',
            deviceId: 'acct-keep1',
            profilesDir,
            stateDir: tmp,
            quitDir,
            leaseGuardFile: guard1,
            browserPid: child1.pid,
            leaseToken: 'lt_revoked',
            fencingToken: 1,
            ttlSeconds: 180,
            heartbeatIntervalMs: 30,
            pollIntervalMs: 30,
            stopWaitMs: 120
        }, {
            vaultClient: {
                heartbeatLease: async () => {
                    hbCalls1 += 1;
                    throw Object.assign(new Error('lease revoked'), { status: 409, code: 'lease_revoked' });
                },
                pushDeviceBundle: async () => { pushCount1 += 1; return {}; },
                releaseLease: async () => ({ released: true }),
                enqueuePendingUpload: () => {}
            }
        });
        assert.ok(hbCalls1 >= 1, 'Initial heartbeat must run immediately');
        assert.equal(res1.leaseRevoked, true);
        assert.equal(res1.pushed, false);
        assert.equal(pushCount1, 0, 'Revoked session MUST NOT upload snapshot');
        assert.equal(fs.existsSync(path.join(quitDir, 'hold_quit_acct-keep1')), true);

        // 8b. Repeated network failures past local leaseExpiresAtMs trigger graceful stop and skip upload
        const child2 = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
        const guard2 = path.join(tmp, 'guard2.json');
        let pushCount2 = 0;
        const res2 = await runSessionKeeper({
            email: 'keep2@example.com',
            deviceId: 'acct-keep2',
            profilesDir,
            stateDir: tmp,
            quitDir,
            leaseGuardFile: guard2,
            browserPid: child2.pid,
            leaseToken: 'lt_expiring',
            fencingToken: 2,
            ttlSeconds: 1,
            expiresAt: new Date(Date.now() + 150).toISOString(),
            expirySafetyMarginMs: 50,
            heartbeatIntervalMs: 30,
            pollIntervalMs: 30,
            stopWaitMs: 120
        }, {
            vaultClient: {
                heartbeatLease: async () => {
                    throw new Error('ECONNREFUSED simulated network drop');
                },
                pushDeviceBundle: async () => { pushCount2 += 1; return {}; },
                releaseLease: async () => ({ released: true }),
                enqueuePendingUpload: () => {}
            }
        });
        assert.equal(res2.leaseExpired, true, 'Keeper must mark leaseExpired when heartbeats fail past TTL');
        assert.equal(res2.pushed, false);
        assert.equal(pushCount2, 0, 'Locally expired lease MUST NOT upload snapshot');
        assert.equal(fs.existsSync(path.join(quitDir, 'hold_quit_acct-keep2')), true);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('Review Regression 9: account-outbox honors stateDir, canonicalizes keys & snake_case aliases', () => {
    const customState = '/tmp/isolated-outbox-state';
    const dirs = resolveOutboxDirs({
        stateDir: customState,
        env: { CAMOUFOX_ACCOUNT_OUTBOX_DIR: '/tmp/should-be-overridden' }
    });
    assert.equal(dirs.root, path.join(path.resolve(customState), 'account-outbox'));

    const k1 = buildIdempotencyKey({
        email: 'User@Example.com',
        credentials: { password: 'P1', totpSecret: 'T1', otpauthUri: 'otpauth://a' },
        accountPatch: { b: 2, a: 1 }
    });
    const k2 = buildIdempotencyKey({
        email: 'user@example.com',
        credentials: { password: 'P1', totp_secret: 'T1', otpauth_uri: 'otpauth://a' },
        accountPatch: { a: 1, b: 2 }
    });
    assert.equal(k1, k2, 'Canonicalized payloads & snake_case aliases must share one idempotencyKey');
});

test('Review Regression 10: migrate-to-server cookie filter & risk/lastEvent/unlinkedPhoneEvents tracking', () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const mixed = {
        cookies: [
            { name: 'SID', value: 'v1', domain: '.google.com', expires: nowSec + 3600 },
            { name: 'SID', value: 'v1-dup', domain: '.google.com', expires: nowSec + 3600 },
            { name: 'HSID', value: 'v2', domain: '.evil.example', expires: nowSec + 3600 },
            { name: 'SSID', value: 'v3', domain: '.google.com', expires: nowSec - 60 },
            { name: 'APISID', value: 'v4', domain: '.youtube.com', expires: nowSec + 3600 }
        ]
    };
    // Only .google.com::SID (deduped) + .youtube.com::APISID = 2 valid login cookies
    assert.equal(countLoginCookiesFromObject(mixed), 2);

    const tmp = makeTempDir('camoufox-migplan-');
    try {
        const stateDir = path.join(tmp, 'state');
        const profilesDir = path.join(tmp, 'profiles');
        fs.mkdirSync(stateDir, { recursive: true });
        fs.mkdirSync(profilesDir, { recursive: true });
        fs.writeFileSync(path.join(stateDir, 'accounts-2fa.jsonl'), JSON.stringify({
            email: 'alpha@example.com',
            password: 'FAKE_PASSWORD_1',
            totpSecret: 'JBSWY3DPEHPK3PXP'
        }) + '\n');
        fs.writeFileSync(path.join(stateDir, 'accounts-qr.jsonl'), [
            JSON.stringify({ email: 'alpha@example.com', stage: 'created', event: 'signup', ts: '2026-12-01T00:00:00Z' }),
            JSON.stringify({ email: 'alpha@example.com', stage: 'ready', event: 'gmail-verified', risk: 'captcha_once', ts: '2026-12-02T00:00:00Z' })
        ].join('\n') + '\n');
        fs.writeFileSync(path.join(stateDir, 'phone-usage.jsonl'), JSON.stringify({
            phone: '+14155550199',
            kind: 'signup-orphan',
            ts: '2026-12-02T00:00:00Z'
        }) + '\n');

        const plan = buildLocalMigrationPlan({ stateDir, profilesDir });
        assert.equal(plan.accounts[0].accountPatch.stage, 'ready');
        assert.equal(plan.accounts[0].accountPatch.lastEvent, 'gmail-verified');
        assert.equal(plan.accounts[0].accountPatch.risk, 'captcha_once');
        assert.equal(plan.summary.unlinkedPhoneEventsCount, 1);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('Review Regression 11: account-sync-reconcile detects server-side credential drift as conflict', async () => {
    const tmp = makeTempDir('camoufox-reconcile-');
    try {
        const stateDir = path.join(tmp, 'farm-state');
        const vaultStateDir = path.join(tmp, 'vault-state');
        fs.mkdirSync(stateDir, { recursive: true });
        fs.mkdirSync(vaultStateDir, { recursive: true });
        fs.writeFileSync(path.join(stateDir, 'accounts-2fa.jsonl'), JSON.stringify({
            email: 'drift@example.com',
            password: 'FAKE_LOCAL_PASSWORD_1',
            otpauthUri: 'otpauth://totp/Google:drift@example.com?secret=JBSWY3DPEHPK3PXP'
        }) + '\n');

        let serverPwdFp = 'srv_fp_v1';
        const mockClient = {
            reconcileDigest: async () => ({
                items: {
                    'drift@example.com': {
                        accountId: 'acc-1',
                        primaryDeviceId: null,
                        passwordFp: serverPwdFp,
                        totpFp: 'srv_totp_v1',
                        rtFp: null
                    }
                }
            }),
            ingestAccount: async () => ({ ok: true })
        };

        const run1 = await reconcileAccounts({ vaultClient: mockClient, stateDir, vaultStateDir });
        assert.equal(run1.matched.length, 1);
        assert.equal(run1.conflicts.length, 0);

        // Simulate another machine rotating password on server
        serverPwdFp = 'srv_fp_v2_rotated';
        const run2 = await reconcileAccounts({ vaultClient: mockClient, stateDir, vaultStateDir });
        assert.equal(run2.conflicts.length, 1);
        assert.equal(run2.conflicts[0].reason, 'server_credentials_changed_since_last_sync');
        assert.equal(run2.conflicts[0].passwordChanged, true);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('Review Regression 12: bootstrap-workstation escaping, init-master-key rotate max-version & cold backup, shell syntax, dead-code removal', () => {
    // 12a. bootstrap-workstation XML & regex escaping
    const plist = renderLaunchdPlist({ label: 'com.test.<bad>&1', sshAlias: 'tp5&test' });
    assert.ok(plist.includes('com.test.&lt;bad&gt;&amp;1'));
    assert.ok(plist.includes('tp5&amp;test'));

    const cfg1 = upsertSshConfigBlock('Host tp5.prod\n    HostName 1.2.3.4\n', {
        alias: 'tp5.prod',
        identityFile: '/home/u/.ssh/id'
    });
    assert.equal(cfg1, 'Host tp5.prod\n    HostName 1.2.3.4\n', 'Existing Host block must not be duplicated');

    // 12b. init-master-key rotate chooses max(keys, activeVersion) + 1
    const existingRing = {
        activeVersion: 1,
        keys: {
            '1': crypto.randomBytes(32).toString('hex'),
            '2': crypto.randomBytes(32).toString('hex')
        },
        pepper: crypto.randomBytes(32).toString('hex')
    };
    const rotated = createKekRingPayload({ existingRing, rotate: true });
    assert.equal(rotated.activeVersion, 3, 'Rotate must pick max existing version + 1, not overwrite v2');
    assert.equal(rotated.keys['2'], existingRing.keys['2'], 'Existing v2 key must be preserved');

    // 12c. Shamir invalid share validation & cold backup scryptParams
    assert.throws(() => combineShares2of3([{ x: 0, dataHex: 'aa' }, { x: 1, dataHex: 'bb' }]), /indices|1\.\.255/i);
    assert.throws(() => combineShares2of3([{ x: 1, dataHex: 'zzzz' }, { x: 2, dataHex: 'aaaa' }]), /hex/i);
    const shares = splitSecret2of3(Buffer.from('roundtrip-secret'));
    assert.equal(combineShares2of3([shares[0], shares[2]]).toString('utf8'), 'roundtrip-secret');

    const backup = encryptColdBackup(rotated, 'StrongPassphrase1234!');
    assert.deepEqual(backup.scryptParams, { N: 16384, r: 8, p: 1 });
    assert.equal(decryptColdBackup(backup, 'StrongPassphrase1234!').activeVersion, 3);

    // 12d. Shell syntax checks (bash -n) on all 3 vault-ops scripts
    for (const shRel of [
        'ops/scripts/vault-ops/setup-postgres-tp5.sh',
        'ops/scripts/vault-ops/backup-vault.sh',
        'ops/scripts/vault-ops/restore-vault-drill.sh'
    ]) {
        execFileSync('bash', ['-n', path.join(REPO_ROOT, shRel)], { stdio: 'pipe' });
    }

    // 12e. Dead code hasLiveLeaseOwner removed from farm/core/account-profile.mjs
    const acctProfileSrc = fs.readFileSync(path.join(REPO_ROOT, 'farm/core/account-profile.mjs'), 'utf8');
    assert.equal(acctProfileSrc.includes('function hasLiveLeaseOwner'), false, 'Dead code hasLiveLeaseOwner must be removed');
});
