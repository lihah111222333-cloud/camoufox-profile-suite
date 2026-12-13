// SPDX-License-Identifier: AGPL-3.0-or-later
// Real PostgreSQL + Cloud Gateway + Desktop Client + Migration E2E suite.
//
// Runs against a disposable PostgreSQL instance supplied via ACCOUNT_VAULT_TEST_PG_URL.
// When ACCOUNT_VAULT_TEST_PG_URL is unset, skips cleanly (unless ACCOUNT_VAULT_REQUIRE_PG=1).
// Use `node ops/scripts/vault-ops/run-e2e-pg-tp5.mjs` to execute on TP5 against ephemeral PG 16.
//
// Strictly uses synthetic fake test fixtures — ZERO real account data.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';
import { createVaultPgPool } from '../ops/cloud-server/account-vault-pg.mjs';
import {
    generateTotpCode,
    loadKekRing,
    writeKekRingFile
} from '../ops/cloud-server/account-vault-crypto.mjs';
import { createAccountVaultBlobStore } from '../ops/cloud-server/account-vault-blobs.mjs';
import { createAccountVaultStore } from '../ops/cloud-server/account-vault-store.mjs';
import { VAULT_ERROR_CODES } from '../ops/cloud-server/account-vault-contract.mjs';
import {
    createAccountVaultClient,
    materializeDeviceBundle,
    packLocalDeviceForUpload,
    saveVaultClientConfig
} from '../fingerprint/desktop/account-vault-client.mjs';
import { createAccountOpsRunner } from '../fingerprint/desktop/account-ops-runner.mjs';
import {
    createAccountManagerStore,
    profileIdForAccount,
    readOfflineDirtyMarker
} from '../fingerprint/desktop/account-manager-store.mjs';
import {
    applyMigration,
    buildLocalMigrationPlan,
    verifyMigration
} from '../ops/scripts/migrate-to-server.mjs';
import { exportFromServer } from '../ops/scripts/export-from-server.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const DESKTOP_SERVER_PATH = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs');

const PG_URL = String(process.env.ACCOUNT_VAULT_TEST_PG_URL || '').trim();
const REQUIRE_PG = process.env.ACCOUNT_VAULT_REQUIRE_PG === '1';

if (!PG_URL && REQUIRE_PG) {
    throw new Error('ACCOUNT_VAULT_TEST_PG_URL is required when ACCOUNT_VAULT_REQUIRE_PG=1');
}

const GOOGLE_LOGIN_COOKIE_NAMES = [
    'SID',
    'HSID',
    'SSID',
    'APISID',
    'SAPISID',
    '__Secure-1PSID',
    '__Secure-3PSID',
    '__Secure-1PAPISID',
    '__Secure-3PAPISID',
    '__Secure-1PSIDTS',
    '__Secure-3PSIDTS',
    'SIDCC',
    '__Secure-1PSIDCC',
    '__Secure-3PSIDCC'
];

// Strictly synthetic fake account fixtures (zero real account data)
const SYNTH = {
    emailA: 'synthetic-alpha@example.test',
    emailB: 'synthetic-beta@example.test',
    passwordA: 'SynthPass!987654',
    passwordB: 'SynthPassBeta!654321',
    totpA: 'JBSWY3DPEHPK3PXP',
    otpauthA: 'otpauth://totp/Google:synthetic-alpha@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Google',
    totpB: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    rtA: '1//0gSyntheticRefreshToken999',
    rtB: '1//0gSyntheticRefreshToken888',
    accessTokenA: 'ya29.SyntheticAccessTokenForE2EOnly000',
    proxyPass: 'SynthProxySecret!444',
    sidPrefix: 'FAKE_SID_TOKEN_ALPHA_',
    degradedSid: 'FAKE_SID_TOKEN_DEGRADED_001',
    trafficSentinel: 'TRAFFIC_DIR_MUST_NOT_SYNC_SENTINEL_XYZ',
    cacheSentinel: 'CACHE_DIR_MUST_NOT_SYNC_SENTINEL_XYZ'
};

const SECRET_NEEDLES = [
    SYNTH.passwordA,
    SYNTH.passwordB,
    SYNTH.totpA,
    SYNTH.totpB,
    SYNTH.rtA,
    SYNTH.rtB,
    SYNTH.accessTokenA,
    SYNTH.proxyPass,
    SYNTH.sidPrefix,
    SYNTH.degradedSid,
    SYNTH.trafficSentinel,
    SYNTH.cacheSentinel
];

function makeGoodStorageState(cookiePrefix = SYNTH.sidPrefix) {
    // 14 standard Google login cookies + 1 YouTube SID = 15 login cookies
    const cookies = GOOGLE_LOGIN_COOKIE_NAMES.map((name, idx) => ({
        name,
        value: `${cookiePrefix}${String(idx + 1).padStart(3, '0')}`,
        domain: '.google.com',
        path: '/',
        secure: true,
        httpOnly: true
    }));
    cookies.push({
        name: 'SID',
        value: `${cookiePrefix}015`,
        domain: '.youtube.com',
        path: '/',
        secure: true,
        httpOnly: true
    });
    return {
        cookies,
        origins: [{ origin: 'https://accounts.google.com', localStorage: [] }]
    };
}

function makeDegradedStorageState(count = 1) {
    const cookies = [];
    if (count >= 1) {
        cookies.push({
            name: 'SID',
            value: SYNTH.degradedSid,
            domain: '.google.com',
            path: '/',
            secure: true,
            httpOnly: true
        });
    }
    return { cookies, origins: [] };
}

function assertNoSecretsInText(haystack, label, extraNeedles = []) {
    const text = String(haystack || '');
    for (const needle of [...SECRET_NEEDLES, ...extraNeedles]) {
        if (!needle) continue;
        assert.equal(
            text.includes(needle),
            false,
            `Secret/excluded sentinel "${needle}" leaked in ${label}`
        );
    }
}

function collectFilesRecursive(dirPath) {
    const files = [];
    if (!fs.existsSync(dirPath)) return files;
    for (const ent of fs.readdirSync(dirPath, { withFileTypes: true })) {
        const full = path.join(dirPath, ent.name);
        if (ent.isDirectory()) {
            files.push(...collectFilesRecursive(full));
        } else if (ent.isFile()) {
            files.push(full);
        }
    }
    return files;
}

function createNoopStreamManager() {
    return {
        getSession: () => null,
        listSessions: () => [],
        registerWsClient: () => false,
        disconnectUserSockets: () => {},
        startStreamSession: async () => ({}),
        stopStreamSession: async () => ({ stopped: false }),
        terminateUserSessions: async () => [],
        shutdownAll: async () => {}
    };
}

function getUnusedLoopbackPort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const addr = srv.address();
            const port = typeof addr === 'object' && addr ? addr.port : 0;
            srv.close((err) => {
                if (err) reject(err);
                else resolve(port);
            });
        });
    });
}

async function startIsolatedDesktopServer({ edition, farmStateDir, profilesDir, stateDir }) {
    const internalToken = `test-rpc-${crypto.randomBytes(8).toString('hex')}`;
    const child = spawn(process.execPath, [DESKTOP_SERVER_PATH], {
        cwd: REPO_ROOT,
        env: {
            ...process.env,
            NODE_ENV: 'test',
            CAMOUFOX_UI_PORT: '0',
            CAMOUFOX_UI_HOST: '127.0.0.1',
            CAMOUFOX_STUDIO_FORCE_LISTEN: '1',
            CAMOUFOX_EDITION: edition,
            GMAIL_CREATOR_STATE_DIR: stateDir,
            CAMOUFOX_PROFILES_DIR: profilesDir,
            CAMOUFOX_FARM_STATE_DIR: farmStateDir,
            STUDIO_INTERNAL_TOKEN: internalToken,
            CAMOUFOX_DISABLE_AUTO_RESTART: '1'
        },
        stdio: ['ignore', 'pipe', 'pipe']
    });

    const port = await new Promise((resolve, reject) => {
        let out = '';
        let err = '';
        const timer = setTimeout(
            () => reject(new Error(`Desktop server start timeout (${edition}). stdout=${out} stderr=${err}`)),
            20_000
        );
        child.stdout.on('data', (chunk) => {
            out += chunk.toString('utf8');
            const m = /URL\s*:\s*http:\/\/127\.0\.0\.1:(\d+)/.exec(out);
            if (m) {
                clearTimeout(timer);
                resolve(Number(m[1]));
            }
        });
        child.stderr.on('data', (chunk) => {
            err += chunk.toString('utf8');
        });
        child.once('exit', (code) => {
            clearTimeout(timer);
            reject(new Error(`Desktop server exited early (${code}). stderr=${err}`));
        });
    });

    const callRpc = async (method, params = {}) => {
        const res = await fetch(`http://127.0.0.1:${port}/rpc`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'x-camoufox-internal-token': internalToken
            },
            body: JSON.stringify({ method, params })
        });
        const json = await res.json();
        return { status: res.status, headers: res.headers, json };
    };

    const stop = async () => {
        if (child.exitCode === null) {
            child.kill('SIGTERM');
            await new Promise((resolve) => {
                const t = setTimeout(() => {
                    try { child.kill('SIGKILL'); } catch { /* ignore */ }
                    resolve();
                }, 3000);
                child.once('exit', () => {
                    clearTimeout(t);
                    resolve();
                });
            });
        }
    };

    return { port, callRpc, stop };
}

test(
    'Account Vault full PostgreSQL + Cloud Gateway + Client + Migration E2E',
    !PG_URL
        ? {
            skip: 'ACCOUNT_VAULT_TEST_PG_URL is not set; run node ops/scripts/vault-ops/run-e2e-pg-tp5.mjs'
        }
        : async () => {
            const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-vault-e2e-'));
            const blobDir = path.join(tmpRoot, 'vault-blobs');
            const keyFile = path.join(tmpRoot, 'kek-ring.json');
            const gatewayDbPath = path.join(tmpRoot, 'gateway.sqlite');
            const gatewayCredsPath = path.join(tmpRoot, 'gateway-owner.json');
            const machineAStateDir = path.join(tmpRoot, 'machine-a-state');
            const machineAProfilesDir = path.join(tmpRoot, 'machine-a-profiles');
            const machineBStateDir = path.join(tmpRoot, 'machine-b-state');
            const machineBProfilesDir = path.join(tmpRoot, 'machine-b-profiles');
            const signupStateDir = path.join(tmpRoot, 'signup-state');

            for (const dir of [
                blobDir,
                machineAStateDir,
                machineAProfilesDir,
                machineBStateDir,
                machineBProfilesDir,
                signupStateDir
            ]) {
                fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
            }

            // Capture console output across gateway/store operations for zero-secret verification
            const capturedLogs = [];
            const origLog = console.log;
            const origWarn = console.warn;
            const origError = console.error;
            const wrapConsole = (fn, tag) => (...args) => {
                capturedLogs.push(`[${tag}] ${args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ')}`);
                return fn.apply(console, args);
            };
            console.log = wrapConsole(origLog, 'log');
            console.warn = wrapConsole(origWarn, 'warn');
            console.error = wrapConsole(origError, 'error');

            // Write 0600 KEK ring with v1 active and v2 staged for rotation test
            const kekV1 = crypto.randomBytes(32).toString('hex');
            const kekV2 = crypto.randomBytes(32).toString('hex');
            writeKekRingFile(keyFile, {
                activeVersion: 1,
                keys: { 1: kekV1, 2: kekV2 }
            });
            assert.equal(fs.statSync(keyFile).mode & 0o777, 0o600);
            const kekRing = loadKekRing(keyFile);

            const db = createVaultPgPool({ pgUrl: PG_URL, max: 6 });
            let gateway = null;
            let desktopClientSrv = null;
            let spawnedTempChildren = [];
            const issuedRawTokens = [];

            try {
                const blobStore = createAccountVaultBlobStore({ blobDir });
                const vaultStore = createAccountVaultStore({ db, kekRing, blobStore });
                await vaultStore.runMigrations();

                gateway = createCloudGateway({
                    dbPath: gatewayDbPath,
                    credentialsFile: gatewayCredsPath,
                    useTls: false,
                    disableDirectEgress: true,
                    streamManager: createNoopStreamManager(),
                    accountVaultStore: vaultStore,
                    backendRpc: async () => ({ ok: true })
                });
                await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
                const gwPort = gateway.server.address().port;
                const gwBase = `http://127.0.0.1:${gwPort}`;

                // Owner login
                const savedCreds = JSON.parse(fs.readFileSync(gatewayCredsPath, 'utf8'));
                const ownerLoginRes = await fetch(`${gwBase}/api/auth/login`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username: savedCreds.username, password: savedCreds.password })
                });
                assert.equal(ownerLoginRes.status, 200);
                const adminCookie = ownerLoginRes.headers.get('set-cookie').split(';')[0];

                // Create machine tokens: machine-a (full), machine-b (full), signup-bot (limited), temp-revokable
                async function createTokenViaHttp(payload) {
                    const res = await fetch(`${gwBase}/api/v1/admin/machine-tokens`, {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                            Cookie: adminCookie
                        },
                        body: JSON.stringify(payload)
                    });
                    assert.equal(res.status, 201, `createMachineToken failed: ${res.status}`);
                    const json = await res.json();
                    assert.equal(json.ok, true);
                    assert.match(json.token, /^cfx_m_/);
                    issuedRawTokens.push(json.token);
                    return json;
                }

                const tokA = await createTokenViaHttp({
                    name: 'machine-a-e2e-tok',
                    machineId: 'machine-a-e2e',
                    scopes: [
                        'accounts:read',
                        'accounts:write',
                        'credentials:write',
                        'credentials:reveal',
                        'leases:acquire',
                        'devices:pull',
                        'devices:push'
                    ]
                });
                const tokB = await createTokenViaHttp({
                    name: 'machine-b-e2e-tok',
                    machineId: 'machine-b-e2e',
                    scopes: [
                        'accounts:read',
                        'accounts:write',
                        'credentials:write',
                        'credentials:reveal',
                        'leases:acquire',
                        'devices:pull',
                        'devices:push'
                    ]
                });
                const tokSignup = await createTokenViaHttp({
                    name: 'signup-bot-e2e-tok',
                    machineId: 'signup-bot-e2e',
                    scopes: ['accounts:write', 'credentials:write', 'devices:push']
                });
                const tokRevoke = await createTokenViaHttp({
                    name: 'revokable-e2e-tok',
                    machineId: 'revokable-e2e',
                    scopes: ['accounts:read']
                });

                // ------------------------------------------------------------------
                // 9. Machine token hash-only storage & instant revocation
                // ------------------------------------------------------------------
                const { rows: tokenRowsDb } = await db.query(
                    'SELECT id, name, machine_id, token_prefix, token_hash, scopes, revoked_at FROM vault.machine_tokens'
                );
                assert.equal(tokenRowsDb.length, 4);
                const serializedTokenTable = JSON.stringify(tokenRowsDb);
                for (const rawTok of issuedRawTokens) {
                    assert.equal(
                        serializedTokenTable.includes(rawTok),
                        false,
                        'Raw cfx_m_ machine token MUST NEVER be stored in PostgreSQL'
                    );
                }
                for (const row of tokenRowsDb) {
                    assert.match(row.token_hash, /^[0-9a-f]{64}$/);
                    assert.ok(row.token_prefix.length <= 16);
                }

                const whoamiBeforeRevoke = await fetch(`${gwBase}/api/v1/auth/whoami`, {
                    headers: { Authorization: `Bearer ${tokRevoke.token}` }
                });
                assert.equal(whoamiBeforeRevoke.status, 200);

                const revokeRes = await fetch(
                    `${gwBase}/api/v1/admin/machine-tokens/${encodeURIComponent(tokRevoke.record.id)}`,
                    {
                        method: 'DELETE',
                        headers: { Cookie: adminCookie }
                    }
                );
                assert.equal(revokeRes.status, 200);

                const whoamiAfterRevoke = await fetch(`${gwBase}/api/v1/auth/whoami`, {
                    headers: { Authorization: `Bearer ${tokRevoke.token}` }
                });
                assert.equal(whoamiAfterRevoke.status, 401);
                const listAfterRevoke = await fetch(`${gwBase}/api/v1/accounts`, {
                    headers: { Authorization: `Bearer ${tokRevoke.token}` }
                });
                assert.equal(listAfterRevoke.status, 401);

                // Configure Desktop vault clients for Machine A, Machine B, and Signup Bot
                saveVaultClientConfig(machineAStateDir, {
                    mode: 'server',
                    serverUrl: gwBase,
                    machineId: 'machine-a-e2e',
                    machineToken: tokA.token
                });
                saveVaultClientConfig(machineBStateDir, {
                    mode: 'server',
                    serverUrl: gwBase,
                    machineId: 'machine-b-e2e',
                    machineToken: tokB.token
                });
                const clientA = createAccountVaultClient({ stateDir: machineAStateDir });
                const clientB = createAccountVaultClient({ stateDir: machineBStateDir });
                const clientSignup = createAccountVaultClient({
                    stateDir: signupStateDir,
                    serverUrl: gwBase,
                    machineId: 'signup-bot-e2e',
                    machineToken: tokSignup.token
                });

                // Verify split-storage config hides secret token from vault-client.json
                const clientJsonA = fs.readFileSync(path.join(machineAStateDir, 'vault-client.json'), 'utf8');
                assert.equal(clientJsonA.includes(tokA.token), false);
                assert.equal(fs.statSync(path.join(machineAStateDir, 'vault-machine-auth.json')).mode & 0o777, 0o600);

                // ------------------------------------------------------------------
                // 7. Signup-bot scope restriction & secret-in-event rejection
                // ------------------------------------------------------------------
                const acctIdA = profileIdForAccount(SYNTH.emailA);
                await assert.rejects(
                    () => clientSignup.ingestAccount({
                        email: SYNTH.emailA,
                        acctId: acctIdA,
                        event: {
                            clientEventId: 'e2e-evt-bad-secret-1',
                            eventType: 'signup-complete',
                            stage: 'ready',
                            payload: {
                                password: SYNTH.passwordA,
                                totpSecret: SYNTH.totpA
                            }
                        }
                    }),
                    (err) => err?.status === 400 && err?.code === VAULT_ERROR_CODES.SECRET_REJECTED
                );

                const ingestRes = await clientSignup.ingestAccount({
                    email: SYNTH.emailA,
                    acctId: acctIdA,
                    credentials: {
                        password: SYNTH.passwordA,
                        totpSecret: SYNTH.totpA,
                        otpauthUri: SYNTH.otpauthA,
                        via: 'signup-bot-e2e'
                    },
                    oauthToken: {
                        refreshToken: SYNTH.rtA,
                        accessToken: SYNTH.accessTokenA,
                        eligibility: 'ready',
                        validationRequired: false,
                        projectId: 'synth-proj-01',
                        modelsCount: 5
                    },
                    accountPatch: {
                        stage: 'ready',
                        gmailOk: true,
                        exitSn: 'SN01',
                        exitIp: '198.51.100.10',
                        recoveryPhone: '+15550199999',
                        recoveryEmail: 'recovery-alpha@example.test'
                    },
                    event: {
                        clientEventId: 'e2e-evt-signup-alpha-1',
                        eventType: 'signup-complete',
                        stage: 'ready',
                        payload: {
                            note: 'synthetic signup ok'
                        }
                    }
                });
                assert.equal(ingestRes.ok, true);
                assert.ok(ingestRes.accountId);

                // Signup-bot CANNOT reveal credentials -> 403
                await assert.rejects(
                    () => clientSignup.revealSecret(SYNTH.emailA, 'password'),
                    (err) => err?.status === 403 && err?.code === VAULT_ERROR_CODES.FORBIDDEN_SCOPE
                );
                // Signup-bot CANNOT list accounts -> 403
                await assert.rejects(
                    () => clientSignup.listAccounts(),
                    (err) => err?.status === 403 && err?.code === VAULT_ERROR_CODES.FORBIDDEN_SCOPE
                );

                // Authorized Machine A CAN reveal secrets with Cache-Control: no-store
                const revealedPassRes = await fetch(
                    `${gwBase}/api/v1/accounts/${encodeURIComponent(SYNTH.emailA)}/reveal`,
                    {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                            Authorization: `Bearer ${tokA.token}`
                        },
                        body: JSON.stringify({ field: 'password' })
                    }
                );
                assert.equal(revealedPassRes.status, 200);
                assert.match(String(revealedPassRes.headers.get('cache-control') || ''), /no-store/i);
                const revealedPassJson = await revealedPassRes.json();
                assert.equal(revealedPassJson.value, SYNTH.passwordA);

                const revealedTotp = await clientA.revealSecret(SYNTH.emailA, 'totp_code');
                assert.match(String(revealedTotp.value), /^\d{6}$/);
                assert.equal(revealedTotp.value, generateTotpCode(SYNTH.totpA).code);

                const revealedRt = await clientA.revealSecret(SYNTH.emailA, 'refresh_token');
                assert.equal(revealedRt.value, SYNTH.rtA);

                // ------------------------------------------------------------------
                // 6. Cross-machine path rewrite & traffic/ exclusion
                // ------------------------------------------------------------------
                const deviceIdA = acctIdA;
                const machineADevDir = path.join(machineAProfilesDir, deviceIdA);
                fs.mkdirSync(path.join(machineADevDir, 'traffic'), { recursive: true });
                fs.mkdirSync(path.join(machineADevDir, 'cache2'), { recursive: true });
                fs.writeFileSync(path.join(machineADevDir, 'traffic', 'dump.bin'), SYNTH.trafficSentinel);
                fs.writeFileSync(path.join(machineADevDir, 'cache2', 'tmp.bin'), SYNTH.cacheSentinel);

                const originalProfileSpecA = {
                    id: deviceIdA,
                    title: acctIdA,
                    deviceModel: 'MacBookPro18,3',
                    os: 'macos',
                    resolvedLocale: 'en-US',
                    resolvedTimezoneId: 'America/Los_Angeles',
                    profileDir: `/Users/machineA/custom-profiles/${deviceIdA}`,
                    storageStatePath: `/Users/machineA/custom-profiles/${deviceIdA}/storage-state.json`,
                    seeds: { canvas: 918273, audio: 556677, webgl: 112233 },
                    hardwareProfile: { model: 'Synthetic-M3-Pro', cores: 12, ramGb: 32 },
                    proxy: {
                        kind: 'socks5',
                        host: '127.0.0.1',
                        port: 10808,
                        username: 'scanner+SN01',
                        password: SYNTH.proxyPass
                    }
                };
                const goodStorageStateA = makeGoodStorageState(SYNTH.sidPrefix);
                fs.writeFileSync(
                    path.join(machineADevDir, 'profile.json'),
                    JSON.stringify(originalProfileSpecA, null, 2)
                );
                fs.writeFileSync(
                    path.join(machineADevDir, 'storage-state.json'),
                    JSON.stringify(goodStorageStateA)
                );
                fs.writeFileSync(
                    path.join(machineADevDir, 'storage-state.good.json'),
                    JSON.stringify(goodStorageStateA)
                );

                const packedA = packLocalDeviceForUpload(machineADevDir);
                assert.equal('profileDir' in packedA.profileSpec, false);
                assert.equal('storageStatePath' in packedA.profileSpec, false);
                assert.equal(JSON.stringify(packedA).includes(SYNTH.trafficSentinel), false);
                assert.equal(JSON.stringify(packedA).includes(SYNTH.cacheSentinel), false);

                const pushGoodRes = await clientA.pushDeviceBundle(deviceIdA, {
                    accountIdOrEmail: SYNTH.emailA,
                    profileSpec: packedA.profileSpec,
                    storageState: packedA.storageState,
                    goodStorageState: packedA.goodStorageState,
                    storageMode: 'snapshot'
                });
                assert.equal(pushGoodRes.ok, true);
                assert.equal(pushGoodRes.goodPromoted, true);
                assert.equal(pushGoodRes.loginCookieCount, 15);
                assert.equal(pushGoodRes.goodCookieCount, 15);

                // Machine B pulls & materializes into its own local profilesDir
                const leaseB1 = await clientB.acquireLease({
                    accountIdOrEmail: SYNTH.emailA,
                    deviceId: deviceIdA,
                    ttlSec: 30,
                    hostname: 'host-machine-b',
                    pid: 22222
                });
                const pulledB1 = await clientB.pullDeviceBundle(deviceIdA, {
                    accountIdOrEmail: SYNTH.emailA
                });
                assert.equal(pulledB1.notModified, false);
                assert.equal(pulledB1.loginCookieCount, 15);
                assert.equal(pulledB1.goodCookieCount, 15);

                const matB = materializeDeviceBundle({
                    profilesDir: machineBProfilesDir,
                    deviceId: deviceIdA,
                    bundle: pulledB1
                });
                const expectedDevDirB = path.join(path.resolve(machineBProfilesDir), deviceIdA);
                assert.equal(matB.profileDir, expectedDevDirB);
                const specOnB = JSON.parse(fs.readFileSync(path.join(expectedDevDirB, 'profile.json'), 'utf8'));
                assert.equal(specOnB.profileDir, expectedDevDirB);
                assert.equal(specOnB.storageStatePath, path.join(expectedDevDirB, 'storage-state.json'));
                assert.deepEqual(specOnB.seeds, originalProfileSpecA.seeds);
                assert.deepEqual(specOnB.hardwareProfile, originalProfileSpecA.hardwareProfile);
                assert.deepEqual(specOnB.proxy, originalProfileSpecA.proxy);

                assert.equal(fs.existsSync(path.join(expectedDevDirB, 'traffic')), false);
                assert.equal(fs.existsSync(path.join(expectedDevDirB, 'cache2')), false);
                assert.equal(fs.statSync(expectedDevDirB).mode & 0o777, 0o700);
                assert.equal(fs.statSync(path.join(expectedDevDirB, 'profile.json')).mode & 0o777, 0o600);
                assert.equal(fs.statSync(path.join(expectedDevDirB, 'storage-state.json')).mode & 0o777, 0o600);
                assert.equal(fs.statSync(path.join(expectedDevDirB, 'storage-state.good.json')).mode & 0o777, 0o600);

                // ------------------------------------------------------------------
                // 5. Good-state monotonic protection (15 -> 1 -> 0 cookies preserves 15)
                // ------------------------------------------------------------------
                const degradedPush1 = await clientB.pushDeviceBundle(deviceIdA, {
                    accountIdOrEmail: SYNTH.emailA,
                    storageState: makeDegradedStorageState(1),
                    leaseToken: leaseB1.leaseToken,
                    fencingToken: leaseB1.fencingToken,
                    baseRevision: pulledB1.revision
                });
                assert.equal(degradedPush1.ok, true);
                assert.equal(degradedPush1.goodPromoted, false);
                assert.equal(degradedPush1.loginCookieCount, 1);
                assert.equal(degradedPush1.goodCookieCount, 15);
                assert.equal(degradedPush1.warning, 'preserved_previous_good_snapshot');

                const degradedPush0 = await clientB.pushDeviceBundle(deviceIdA, {
                    accountIdOrEmail: SYNTH.emailA,
                    storageState: makeDegradedStorageState(0),
                    leaseToken: leaseB1.leaseToken,
                    fencingToken: leaseB1.fencingToken,
                    baseRevision: degradedPush1.revision
                });
                assert.equal(degradedPush0.ok, true);
                assert.equal(degradedPush0.goodPromoted, false);
                assert.equal(degradedPush0.loginCookieCount, 0);
                assert.equal(degradedPush0.goodCookieCount, 15);
                assert.equal(degradedPush0.warning, 'preserved_previous_good_snapshot');

                const { rows: devSnapCheck } = await db.query(
                    `SELECT d.latest_snapshot_id, d.good_snapshot_id,
                            ls.login_cookie_count AS latest_cookies,
                            gs.login_cookie_count AS good_cookies
                     FROM vault.devices d
                     JOIN vault.device_snapshots ls ON ls.id = d.latest_snapshot_id
                     JOIN vault.device_snapshots gs ON gs.id = d.good_snapshot_id
                     WHERE d.device_id = $1`,
                    [deviceIdA]
                );
                assert.equal(devSnapCheck.length, 1);
                assert.notEqual(devSnapCheck[0].latest_snapshot_id, devSnapCheck[0].good_snapshot_id);
                assert.equal(devSnapCheck[0].latest_cookies, 0);
                assert.equal(devSnapCheck[0].good_cookies, 15);

                const pulledAfterDegrade = await clientB.pullDeviceBundle(deviceIdA, {
                    accountIdOrEmail: SYNTH.emailA
                });
                assert.equal(pulledAfterDegrade.goodCookieCount, 15);
                assert.equal(pulledAfterDegrade.goodStorageState.cookies.length, 15);
                assert.ok(
                    pulledAfterDegrade.goodStorageState.cookies.every((c) =>
                        String(c.value || '').startsWith(SYNTH.sidPrefix)
                    )
                );

                await clientB.releaseLease(leaseB1.accountId, {
                    leaseToken: leaseB1.leaseToken,
                    fencingToken: leaseB1.fencingToken
                });

                // ------------------------------------------------------------------
                // 3. Cross-machine lock conflict (A holds -> B gets 409 with A holder)
                // ------------------------------------------------------------------
                const leaseA1 = await clientA.acquireLease({
                    accountIdOrEmail: SYNTH.emailA,
                    deviceId: deviceIdA,
                    ttlSec: 30,
                    hostname: 'host-machine-a',
                    pid: 11111
                });
                await assert.rejects(
                    () => clientB.acquireLease({
                        accountIdOrEmail: SYNTH.emailA,
                        deviceId: deviceIdA,
                        ttlSec: 30,
                        hostname: 'host-machine-b',
                        pid: 22222
                    }),
                    (err) => {
                        assert.equal(err?.status, 409);
                        assert.equal(err?.code, VAULT_ERROR_CODES.LEASE_CONFLICT);
                        assert.equal(err?.holder?.machineId, 'machine-a-e2e');
                        assert.equal(err?.holder?.hostname, 'host-machine-a');
                        assert.equal(err?.holder?.pid, 11111);
                        return true;
                    }
                );
                await clientA.releaseLease(leaseA1.accountId, {
                    leaseToken: leaseA1.leaseToken,
                    fencingToken: leaseA1.fencingToken
                });

                // ------------------------------------------------------------------
                // 4. Heartbeat stop -> TTL expiration -> B acquires with unclean warning
                // ------------------------------------------------------------------
                const leaseAShort = await clientA.acquireLease({
                    accountIdOrEmail: SYNTH.emailA,
                    deviceId: deviceIdA,
                    ttlSec: 2,
                    hostname: 'host-machine-a',
                    pid: 11112
                });
                assert.equal(leaseAShort.previousLeaseExpiredUncleanly, false);
                // Intentionally stop heartbeating and wait past 2s TTL
                await new Promise((r) => setTimeout(r, 2500));

                const leaseBAfterExpiry = await clientB.acquireLease({
                    accountIdOrEmail: SYNTH.emailA,
                    deviceId: deviceIdA,
                    ttlSec: 30,
                    hostname: 'host-machine-b',
                    pid: 22223
                });
                assert.equal(leaseBAfterExpiry.previousLeaseExpiredUncleanly, true);
                assert.ok(leaseBAfterExpiry.fencingToken > leaseAShort.fencingToken);

                // ------------------------------------------------------------------
                // Bonus: Force-release bumps fencing_token; old holder gets 409 revoked
                // ------------------------------------------------------------------
                const forceRelRes = await fetch(
                    `${gwBase}/api/v1/leases/${encodeURIComponent(SYNTH.emailA)}/force-release`,
                    {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                            Cookie: adminCookie
                        },
                        body: JSON.stringify({ reason: 'e2e_fencing_verification' })
                    }
                );
                assert.equal(forceRelRes.status, 200);
                const forceRelJson = await forceRelRes.json();
                assert.ok(forceRelJson.fencingToken > leaseBAfterExpiry.fencingToken);

                await assert.rejects(
                    () => clientB.heartbeatLease(leaseBAfterExpiry.accountId, {
                        leaseToken: leaseBAfterExpiry.leaseToken,
                        fencingToken: leaseBAfterExpiry.fencingToken
                    }),
                    (err) => err?.status === 409 && (
                        err?.code === VAULT_ERROR_CODES.LEASE_REVOKED ||
                        err?.code === VAULT_ERROR_CODES.LEASE_NOT_ACTIVE
                    )
                );
                await assert.rejects(
                    () => clientB.pushDeviceBundle(deviceIdA, {
                        accountIdOrEmail: SYNTH.emailA,
                        storageState: makeGoodStorageState(SYNTH.sidPrefix),
                        leaseToken: leaseBAfterExpiry.leaseToken,
                        fencingToken: leaseBAfterExpiry.fencingToken
                    }),
                    (err) => err?.status === 409 && (
                        err?.code === VAULT_ERROR_CODES.LEASE_REVOKED ||
                        err?.code === VAULT_ERROR_CODES.LEASE_NOT_ACTIVE
                    )
                );

                // ------------------------------------------------------------------
                // Bonus: KEK v1 -> v2 rotation rewraps DEKs without re-encrypting blobs
                // ------------------------------------------------------------------
                const blobFilesBeforeRotate = collectFilesRecursive(blobDir).map((file) => {
                    const buf = fs.readFileSync(file);
                    return {
                        file,
                        sha256: crypto.createHash('sha256').update(buf).digest('hex')
                    };
                });
                assert.ok(blobFilesBeforeRotate.length >= 2);

                const rotateRes = await fetch(`${gwBase}/api/v1/admin/vault-rotate-kek`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        Cookie: adminCookie
                    },
                    body: JSON.stringify({ targetKekVersion: 2 })
                });
                assert.equal(rotateRes.status, 200);
                const rotateJson = await rotateRes.json();
                assert.equal(rotateJson.targetKekVersion, 2);
                assert.ok(rotateJson.rewrappedCount > 0);

                // Blobs on disk are untouched (same sha256) yet decrypt cleanly after KEK rotation
                for (const entry of blobFilesBeforeRotate) {
                    const afterHash = crypto
                        .createHash('sha256')
                        .update(fs.readFileSync(entry.file))
                        .digest('hex');
                    assert.equal(afterHash, entry.sha256, 'Blob ciphertext must NOT be re-encrypted on KEK rotation');
                }
                const postRotatePass = await clientA.revealSecret(SYNTH.emailA, 'password');
                assert.equal(postRotatePass.value, SYNTH.passwordA);
                const postRotatePull = await clientB.pullDeviceBundle(deviceIdA, { accountIdOrEmail: SYNTH.emailA });
                assert.equal(postRotatePull.goodCookieCount, 15);

                // ------------------------------------------------------------------
                // 8. Client Edition & Gateway non-admin rejection
                // ------------------------------------------------------------------
                const memberCreateRes = await fetch(`${gwBase}/api/admin/users`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        Cookie: adminCookie
                    },
                    body: JSON.stringify({
                        username: 'e2e_member_user',
                        password: 'MemberPass!998877',
                        display_name: 'Member User',
                        role: 'member'
                    })
                });
                assert.equal(memberCreateRes.status, 201);
                const memberLoginRes = await fetch(`${gwBase}/api/auth/login`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username: 'e2e_member_user', password: 'MemberPass!998877' })
                });
                assert.equal(memberLoginRes.status, 200);
                const memberCookie = memberLoginRes.headers.get('set-cookie').split(';')[0];

                const memberListRes = await fetch(`${gwBase}/api/v1/accounts`, {
                    headers: { Cookie: memberCookie }
                });
                assert.equal(memberListRes.status, 403);
                const memberRevealRes = await fetch(
                    `${gwBase}/api/v1/accounts/${encodeURIComponent(SYNTH.emailA)}/reveal`,
                    {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                            Cookie: memberCookie
                        },
                        body: JSON.stringify({ field: 'password' })
                    }
                );
                assert.equal(memberRevealRes.status, 403);

                // Desktop server.mjs running in CAMOUFOX_EDITION=client must reject vault RPCs with 403
                const clientFarmDir = path.join(tmpRoot, 'client-farm');
                const clientDesktopStateDir = path.join(tmpRoot, 'client-desktop-state');
                const clientDesktopProfilesDir = path.join(tmpRoot, 'client-desktop-profiles');
                fs.mkdirSync(clientFarmDir, { recursive: true });
                fs.mkdirSync(clientDesktopStateDir, { recursive: true });
                fs.mkdirSync(clientDesktopProfilesDir, { recursive: true });

                desktopClientSrv = await startIsolatedDesktopServer({
                    edition: 'client',
                    farmStateDir: clientFarmDir,
                    profilesDir: clientDesktopProfilesDir,
                    stateDir: clientDesktopStateDir
                });
                for (const [method, params] of [
                    ['accounts_list', { forceRefresh: true }],
                    ['accounts_vault_config', {}],
                    ['accounts_lease_force_release', { email: SYNTH.emailA, reason: 'should_block' }]
                ]) {
                    const rpcRes = await desktopClientSrv.callRpc(method, params);
                    assert.equal(rpcRes.status, 403, `Expected 403 for ${method} in client edition`);
                    assert.equal(rpcRes.json.code, 'client_edition_rpc_forbidden');
                }
                await desktopClientSrv.stop();
                desktopClientSrv = null;

                // ------------------------------------------------------------------
                // Bonus: Offline fail-closed vs offlineEmergencyConfirm + .offline-dirty.json
                // ------------------------------------------------------------------
                const closedPort = await getUnusedLoopbackPort();
                const offlineStateDir = path.join(tmpRoot, 'offline-state');
                fs.mkdirSync(offlineStateDir, { recursive: true, mode: 0o700 });
                saveVaultClientConfig(offlineStateDir, {
                    mode: 'server',
                    serverUrl: `http://127.0.0.1:${closedPort}`,
                    machineId: 'machine-b-e2e',
                    machineToken: tokB.token
                });
                const offlineClient = createAccountVaultClient({
                    stateDir: offlineStateDir,
                    timeoutMs: 1200
                });
                const dummyLaunchScript = path.join(tmpRoot, 'dummy-open-account.mjs');
                fs.writeFileSync(dummyLaunchScript, 'setTimeout(() => process.exit(0), 250);\n', { mode: 0o700 });
                const dummyKeeperScript = path.join(tmpRoot, 'dummy-keeper.mjs');
                fs.writeFileSync(dummyKeeperScript, 'process.exit(0);\n', { mode: 0o700 });

                const runner = createAccountOpsRunner({
                    getStateDir: () => offlineStateDir,
                    getProfilesDir: () => machineBProfilesDir,
                    getMode: () => 'server',
                    getVaultClient: () => offlineClient,
                    keeperScriptPath: dummyKeeperScript,
                    quitDir: tmpRoot
                });

                await assert.rejects(
                    () => runner.runAction({
                        email: SYNTH.emailA,
                        action: 'open_browser',
                        nativeProfileId: deviceIdA,
                        profilesDir: machineBProfilesDir,
                        stateDir: offlineStateDir,
                        scriptPath: dummyLaunchScript,
                        mode: 'server',
                        offlineEmergencyConfirm: false
                    }),
                    (err) => err?.status === 503 &&
                        err?.code === VAULT_ERROR_CODES.OFFLINE_BLOCKED &&
                        err?.requiresEmergencyConfirm === true
                );

                const emergencyLaunch = await runner.runAction({
                    email: SYNTH.emailA,
                    action: 'open_browser',
                    nativeProfileId: deviceIdA,
                    profilesDir: machineBProfilesDir,
                    stateDir: offlineStateDir,
                    scriptPath: dummyLaunchScript,
                    mode: 'server',
                    offlineEmergencyConfirm: true
                });
                assert.equal(emergencyLaunch.offlineEmergency, true);
                if (emergencyLaunch.pid) spawnedTempChildren.push(emergencyLaunch.pid);
                const dirtyMarker = readOfflineDirtyMarker(expectedDevDirB);
                assert.ok(dirtyMarker);
                assert.equal(dirtyMarker.email, SYNTH.emailA);
                assert.equal(dirtyMarker.deviceId, deviceIdA);
                assert.equal(dirtyMarker.reason, 'offline_emergency_launch');
                await new Promise((r) => setTimeout(r, 400));

                // Also verify Desktop AccountManagerStore in server mode keeps zero secrets in list response
                const mgrStore = createAccountManagerStore({
                    getStateDir: () => machineBStateDir,
                    getProfilesDir: () => machineBProfilesDir,
                    getMode: () => 'server',
                    getVaultClient: () => clientB
                });
                const mgrList = await mgrStore.listAccounts({ forceRefresh: true });
                assert.equal(mgrList.mode, 'server');
                assertNoSecretsInText(JSON.stringify(mgrList), 'desktop AccountManagerStore listAccounts');

                // ------------------------------------------------------------------
                // Bonus: migrate-to-server (dry-run / apply / verify) + export-from-server roundtrip
                // ------------------------------------------------------------------
                const migSourceState = path.join(tmpRoot, 'mig-src-state');
                const migSourceProfiles = path.join(tmpRoot, 'mig-src-profiles');
                const migOutState = path.join(tmpRoot, 'mig-rollback-state');
                const migOutProfiles = path.join(tmpRoot, 'mig-rollback-profiles');
                const devIdB = profileIdForAccount(SYNTH.emailB);
                fs.mkdirSync(migSourceState, { recursive: true, mode: 0o700 });
                fs.mkdirSync(path.join(migSourceProfiles, devIdB, 'traffic'), { recursive: true, mode: 0o700 });

                fs.writeFileSync(
                    path.join(migSourceState, 'accounts-2fa.jsonl'),
                    `${JSON.stringify({
                        email: SYNTH.emailB,
                        password: SYNTH.passwordB,
                        totpSecret: SYNTH.totpB,
                        otpauthUri: `otpauth://totp/Google:${SYNTH.emailB}?secret=${SYNTH.totpB}&issuer=Google`,
                        exit: 'SN02',
                        profileId: devIdB,
                        createdAt: '2026-01-01T00:00:00.000Z',
                        via: 'synthetic-mig-src'
                    })}\n`,
                    { mode: 0o600 }
                );
                fs.writeFileSync(
                    path.join(migSourceState, 'accounts-qr.jsonl'),
                    `${JSON.stringify({
                        email: SYNTH.emailB,
                        event: 'eligibility-check',
                        stage: 'ready',
                        gmailOk: true,
                        nativeProfile: devIdB,
                        exit: 'SN02',
                        exitIp: '198.51.100.22',
                        eligibility: 'ready',
                        projectId: 'synth-proj-mig',
                        modelsCount: 7,
                        // Legacy plaintext secrets in ledger MUST be stripped during migration
                        password: SYNTH.passwordB,
                        totpSecret: SYNTH.totpB,
                        refresh_token: SYNTH.rtB,
                        ts: '2026-01-02T00:00:00.000Z'
                    })}\n`,
                    { mode: 0o600 }
                );
                fs.writeFileSync(
                    path.join(migSourceState, 'antigravity-tokens.jsonl'),
                    `${JSON.stringify({
                        email: SYNTH.emailB,
                        refresh_token: SYNTH.rtB,
                        eligibility: 'ready',
                        project_id: 'synth-proj-mig',
                        models_count: 7,
                        native_profile: devIdB,
                        exit: 'SN02',
                        ts: '2026-01-02T00:00:00.000Z'
                    })}\n`,
                    { mode: 0o600 }
                );
                fs.writeFileSync(
                    path.join(migSourceState, 'tunnel-lost.json'),
                    JSON.stringify({}),
                    { mode: 0o600 }
                );
                fs.writeFileSync(
                    path.join(migSourceProfiles, devIdB, 'traffic', 'trace.pcap'),
                    SYNTH.trafficSentinel
                );
                const migSpecB = {
                    id: devIdB,
                    title: devIdB,
                    profileDir: `/Users/legacy-host/profiles/${devIdB}`,
                    storageStatePath: `/Users/legacy-host/profiles/${devIdB}/storage-state.json`,
                    seeds: { canvas: 777111 },
                    proxy: { kind: 'socks5', host: '127.0.0.1', port: 10809, username: 'scanner+SN02' }
                };
                fs.writeFileSync(
                    path.join(migSourceProfiles, devIdB, 'profile.json'),
                    JSON.stringify(migSpecB, null, 2),
                    { mode: 0o600 }
                );
                const goodStateB = makeGoodStorageState('FAKE_SID_TOKEN_BETA_');
                fs.writeFileSync(
                    path.join(migSourceProfiles, devIdB, 'storage-state.json'),
                    JSON.stringify(goodStateB),
                    { mode: 0o600 }
                );
                fs.writeFileSync(
                    path.join(migSourceProfiles, devIdB, 'storage-state.good.json'),
                    JSON.stringify(goodStateB),
                    { mode: 0o600 }
                );

                const migPlan = buildLocalMigrationPlan({
                    stateDir: migSourceState,
                    profilesDir: migSourceProfiles
                });
                assert.equal(migPlan.summary.totalAccounts, 1);
                assert.ok(migPlan.summary.strippedSecretFieldsFromQr >= 3);
                assert.ok(migPlan.summary.excludedTrafficBytes > 0);
                assertNoSecretsInText(JSON.stringify(migPlan.redactedAccounts), 'migration redacted plan');
                assertNoSecretsInText(
                    JSON.stringify(migPlan.accounts[0].events),
                    'stripped migration ledger events'
                );

                const migApply = await applyMigration({
                    plan: migPlan,
                    vaultClient: clientA,
                    machineId: 'machine-a-e2e'
                });
                assert.equal(migApply.appliedAccounts, 1);
                assert.equal(migApply.appliedDevices, 1);

                const migVerify = await verifyMigration({
                    plan: migPlan,
                    vaultClient: clientA
                });
                assert.equal(migVerify.ok, true);
                assert.equal(migVerify.mismatchCount, 0);

                const expRes = await exportFromServer({
                    vaultClient: clientA,
                    outStateDir: migOutState,
                    outProfilesDir: migOutProfiles,
                    includeSecrets: true
                });
                assert.ok(expRes.exportedAccounts >= 2);
                const exportedCreds = fs.readFileSync(path.join(migOutState, 'accounts-2fa.jsonl'), 'utf8');
                assert.ok(exportedCreds.includes(SYNTH.passwordB));
                assert.ok(exportedCreds.includes(SYNTH.totpB));
                const exportedTokens = fs.readFileSync(path.join(migOutState, 'antigravity-tokens.jsonl'), 'utf8');
                assert.ok(exportedTokens.includes(SYNTH.rtB));
                const exportedProfileB = JSON.parse(
                    fs.readFileSync(path.join(migOutProfiles, devIdB, 'profile.json'), 'utf8')
                );
                assert.equal(exportedProfileB.profileDir, path.join(path.resolve(migOutProfiles), devIdB));
                assert.equal(
                    exportedProfileB.storageStatePath,
                    path.join(path.resolve(migOutProfiles), devIdB, 'storage-state.json')
                );
                assert.deepEqual(exportedProfileB.seeds, migSpecB.seeds);
                assert.equal(fs.existsSync(path.join(migOutProfiles, devIdB, 'traffic')), false);

                // ------------------------------------------------------------------
                // 9. Review Regressions (Real PostgreSQL + Gateway)
                // ------------------------------------------------------------------
                // 9a. GET /api/v1/admin/vault-audit requires tokens:manage (accounts:read alone gets 403)
                const auditDeniedRes = await fetch(`${gwBase}/api/v1/admin/vault-audit?limit=5`, {
                    headers: { Authorization: `Bearer ${tokA.token}` }
                });
                assert.equal(auditDeniedRes.status, 403, 'vault-audit must reject accounts:read-only machine token');
                const auditAdminRes = await fetch(`${gwBase}/api/v1/admin/vault-audit?limit=5`, {
                    headers: { Cookie: adminCookie }
                });
                assert.equal(auditAdminRes.status, 200, 'vault-audit must allow admin session');

                // 9b. Cross-account device hijack blocked (409)
                await assert.rejects(
                    () => clientA.pushDeviceBundle(devIdB, {
                        accountIdOrEmail: SYNTH.emailA,
                        profileSpec: migSpecB,
                        storageState: goodStateB
                    }),
                    (err) => err?.status === 409,
                    'Cross-account device hijack must fail with 409'
                );

                // 9c. Post-force-release unleased push blocked (409), and forceOverwrite requires admin/force scope (403)
                const leaseForRevoke = await clientA.acquireLease({ email: SYNTH.emailB, deviceId: devIdB, ttlSec: 180 });
                const forceRelRegRes = await fetch(`${gwBase}/api/v1/leases/${encodeURIComponent(SYNTH.emailB)}/force-release`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
                    body: JSON.stringify({ reason: 'review-regression-test' })
                });
                assert.equal(forceRelRegRes.status, 200);
                // Old leaseToken must fail with 409
                await assert.rejects(
                    () => clientA.pushDeviceBundle(devIdB, {
                        accountIdOrEmail: SYNTH.emailB,
                        profileSpec: migSpecB,
                        storageState: goodStateB,
                        leaseToken: leaseForRevoke.leaseToken,
                        fencingToken: leaseForRevoke.fencingToken
                    }),
                    (err) => err?.status === 409
                );
                // Unleased push right after force_release must also fail with 409
                await assert.rejects(
                    () => clientA.pushDeviceBundle(devIdB, {
                        accountIdOrEmail: SYNTH.emailB,
                        profileSpec: migSpecB,
                        storageState: goodStateB
                    }),
                    (err) => err?.status === 409,
                    'Unleased push after force_release must be blocked without forceOverwrite'
                );
                // Non-admin token requesting forceOverwrite must get 403
                await assert.rejects(
                    () => clientA.pushDeviceBundle(devIdB, {
                        accountIdOrEmail: SYNTH.emailB,
                        profileSpec: migSpecB,
                        storageState: goodStateB,
                        forceOverwrite: true
                    }),
                    (err) => err?.status === 403,
                    'forceOverwrite must be denied for tokens without leases:force_release or tokens:manage'
                );

                // 9d. Idempotent duplicate push returns deduplicated: true without bumping revision
                const leaseDedup = await clientA.acquireLease({ email: SYNTH.emailB, deviceId: devIdB, ttlSec: 180 });
                const push1 = await clientA.pushDeviceBundle(devIdB, {
                    accountIdOrEmail: SYNTH.emailB,
                    profileSpec: migSpecB,
                    storageState: goodStateB,
                    goodStorageState: goodStateB,
                    leaseToken: leaseDedup.leaseToken,
                    fencingToken: leaseDedup.fencingToken
                });
                const push2 = await clientA.pushDeviceBundle(devIdB, {
                    accountIdOrEmail: SYNTH.emailB,
                    profileSpec: migSpecB,
                    storageState: goodStateB,
                    goodStorageState: goodStateB,
                    leaseToken: leaseDedup.leaseToken,
                    fencingToken: leaseDedup.fencingToken
                });
                assert.equal(push2.deduplicated, true, 'Identical consecutive push must deduplicate');
                assert.equal(push2.revision, push1.revision, 'Deduplicated push must not bump revision');
                await clientA.releaseLease(SYNTH.emailB, {
                    leaseToken: leaseDedup.leaseToken,
                    fencingToken: leaseDedup.fencingToken
                });

                // 9e. historicalEventOnly does not clobber newer stage/risk/lastEvent
                await clientA.ingestAccount({
                    email: SYNTH.emailB,
                    accountPatch: { stage: 'ready', lastEvent: 'final-ready-check', risk: 'none_flagged' }
                });
                await clientA.ingestAccount({
                    email: SYNTH.emailB,
                    historicalEventOnly: true,
                    event: {
                        clientEventId: 'hist-old-evt-1',
                        eventType: 'old-signup-event',
                        stage: 'created',
                        risk: 'old_risk_flag',
                        occurredAt: '2025-01-01T00:00:00.000Z',
                        payload: { note: 'historical replay' }
                    }
                });
                const listAfterHist = await clientA.listAccounts({ forceRefresh: true });
                const afterHist = (listAfterHist?.items || []).find((it) => it.email === SYNTH.emailB);
                assert.ok(afterHist, 'Account B should be present in listAccounts');
                assert.equal(afterHist.stage, 'ready', 'historicalEventOnly must not clobber stage');
                assert.equal(afterHist.lastEvent, 'final-ready-check', 'historicalEventOnly must not clobber lastEvent');
                assert.equal(afterHist.risk, 'none_flagged', 'historicalEventOnly must not clobber risk');

                // 9f. recovery_phone + id_token reveal, phone-usage endpoint, and lossless exportFromServer
                const synthPhoneB = '+14155550142';
                const synthAccessB = 'ya29.FAKE_ACCESS_TOKEN_BETA_999';
                const synthIdTokB = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeW50aC1iZXRhIn0.FAKE_ID_SIG_BETA';
                await clientA.ingestAccount({
                    email: SYNTH.emailB,
                    rotate: true,
                    accountPatch: {
                        recoveryPhone: synthPhoneB,
                        tunnelLostSince: '2026-02-02T03:04:05.000Z'
                    },
                    oauthToken: {
                        provider: 'antigravity',
                        refreshToken: SYNTH.rtB,
                        accessToken: synthAccessB,
                        idToken: synthIdTokB,
                        scope: 'openid email profile',
                        tierId: 'pro-tier',
                        expiresAt: '2026-12-31T00:00:00.000Z'
                    },
                    phoneUsage: {
                        clientEventId: 'phone-usage-beta-1',
                        phoneE164: synthPhoneB,
                        kind: 'recovery-phone',
                        deviceId: devIdB,
                        carrier: 'synth-carrier',
                        ok: true,
                        occurredAt: '2026-02-02T03:00:00.000Z'
                    }
                });
                const revealedPhone = await clientA.revealSecret(SYNTH.emailB, 'recovery_phone');
                assert.equal(revealedPhone.value, synthPhoneB);
                const revealedIdTok = await clientA.revealSecret(SYNTH.emailB, 'id_token');
                assert.equal(revealedIdTok.value, synthIdTokB);

                const fullExportState = path.join(tmpRoot, 'full-export-state');
                const fullExportProfiles = path.join(tmpRoot, 'full-export-profiles');
                const fullExp = await exportFromServer({
                    vaultClient: clientA,
                    outStateDir: fullExportState,
                    outProfilesDir: fullExportProfiles,
                    includeSecrets: true
                });
                assert.ok(fullExp.exportedPhoneUsage >= 1, 'exportFromServer must export phone-usage.jsonl');
                const expQrRows = fs.readFileSync(path.join(fullExportState, 'accounts-qr.jsonl'), 'utf8');
                assert.ok(expQrRows.includes(synthPhoneB), 'Exported accounts-qr.jsonl must preserve plaintext recoveryPhone');
                const expTokRows = fs.readFileSync(path.join(fullExportState, 'antigravity-tokens.jsonl'), 'utf8');
                assert.ok(expTokRows.includes(synthAccessB) && expTokRows.includes(synthIdTokB) && expTokRows.includes('pro-tier'));
                const expTunnelLost = JSON.parse(fs.readFileSync(path.join(fullExportState, 'tunnel-lost.json'), 'utf8'));
                assert.equal(expTunnelLost[SYNTH.emailB]?.at, '2026-02-02T03:04:05.000Z');
                assert.equal(fs.existsSync(path.join(fullExportState, 'phone-usage.jsonl')), true);
                const expPhoneUsage = fs.readFileSync(path.join(fullExportState, 'phone-usage.jsonl'), 'utf8');
                assert.ok(expPhoneUsage.includes(synthPhoneB), 'Exported phone-usage.jsonl must contain phone number');

                // 9g. Invalid CIDR rejected (400), IPv6 CIDR accepted (201)
                const badCidrRes = await fetch(`${gwBase}/api/v1/admin/machine-tokens`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
                    body: JSON.stringify({
                        name: 'bad-cidr-tok',
                        machineId: 'bad-cidr-box',
                        scopes: ['accounts:read'],
                        allowedCidrs: ['not-a-cidr/99']
                    })
                });
                assert.equal(badCidrRes.status, 400, 'Invalid CIDR must be rejected with 400');
                const ipv6Tok = await createTokenViaHttp({
                    name: 'ipv6-cidr-tok',
                    machineId: 'ipv6-box',
                    scopes: ['accounts:read'],
                    allowedCidrs: ['::1/128', '2001:db8::/32']
                });
                assert.ok(ipv6Tok.record.allowedCidrs.includes('2001:db8::/32'));

                // 9h. rotateKek updates kekRing.activeVersion in memory after commit
                const rotRes = await vaultStore.rotateKek({ targetKekVersion: 2, actor: 'e2e-admin' });
                assert.equal(rotRes.targetKekVersion, 2);
                assert.equal(kekRing.activeVersion, 2, 'kekRing.activeVersion must advance in memory after rotateKek');

                // ------------------------------------------------------------------
                // 1. Ciphertext-only at rest in PostgreSQL & encrypted blob files
                // ------------------------------------------------------------------
                const vaultTablesToInspect = [
                    'vault.accounts',
                    'vault.account_credentials',
                    'vault.account_oauth_tokens',
                    'vault.devices',
                    'vault.device_snapshots',
                    'vault.account_events',
                    'vault.phone_usage_events',
                    'vault.account_leases'
                ];
                for (const tableName of vaultTablesToInspect) {
                    const { rows } = await db.query(`SELECT * FROM ${tableName}`);
                    const dump = JSON.stringify(rows, (_k, v) => {
                        if (Buffer.isBuffer(v)) {
                            // Include UTF-8 / latin1 view of BYTEA buffers to prove no plaintext hides inside binary columns
                            return `${v.toString('hex')}|${v.toString('latin1')}`;
                        }
                        if (v && v.type === 'Buffer' && Array.isArray(v.data)) {
                            const buf = Buffer.from(v.data);
                            return `${buf.toString('hex')}|${buf.toString('latin1')}`;
                        }
                        return v;
                    });
                    assertNoSecretsInText(dump, `PostgreSQL table ${tableName}`, [
                        'FAKE_SID_TOKEN_BETA_',
                        ...issuedRawTokens
                    ]);
                }

                const blobFiles = collectFilesRecursive(blobDir);
                assert.ok(blobFiles.length > 0, 'Expected encrypted blob files on disk');
                for (const bf of blobFiles) {
                    const rawBuf = fs.readFileSync(bf);
                    assertNoSecretsInText(rawBuf.toString('utf8'), `blob utf8 ${path.basename(bf)}`, [
                        'FAKE_SID_TOKEN_BETA_'
                    ]);
                    assertNoSecretsInText(rawBuf.toString('latin1'), `blob latin1 ${path.basename(bf)}`, [
                        'FAKE_SID_TOKEN_BETA_'
                    ]);
                }

                // ------------------------------------------------------------------
                // 2. Logs & audit zero secrets (PG vault.audit_logs, SQLite audit, console)
                // ------------------------------------------------------------------
                const { rows: pgAuditRows } = await db.query('SELECT * FROM vault.audit_logs');
                assert.ok(pgAuditRows.length > 0, 'Expected PG vault.audit_logs entries');
                assertNoSecretsInText(JSON.stringify(pgAuditRows), 'PostgreSQL vault.audit_logs', [
                    'FAKE_SID_TOKEN_BETA_',
                    ...issuedRawTokens
                ]);

                const sqliteAuditRows = gateway.cloudDb.listAudit({ limit: 500 });
                assert.ok(sqliteAuditRows.length > 0, 'Expected SQLite audit entries');
                assertNoSecretsInText(JSON.stringify(sqliteAuditRows), 'Gateway SQLite audit_logs', [
                    'FAKE_SID_TOKEN_BETA_',
                    ...issuedRawTokens
                ]);

                assertNoSecretsInText(capturedLogs.join('\n'), 'Captured console logs', [
                    'FAKE_SID_TOKEN_BETA_',
                    ...issuedRawTokens
                ]);
            } finally {
                console.log = origLog;
                console.warn = origWarn;
                console.error = origError;

                for (const pid of spawnedTempChildren) {
                    try { process.kill(pid, 'SIGTERM'); } catch { /* ignore */ }
                }
                if (desktopClientSrv) {
                    await desktopClientSrv.stop().catch(() => {});
                }
                if (gateway) {
                    await gateway.close().catch(() => {});
                }
                await db.close().catch(() => {});
                try {
                    fs.rmSync(tmpRoot, { recursive: true, force: true });
                } catch { /* ignore */ }
            }
        }
);
