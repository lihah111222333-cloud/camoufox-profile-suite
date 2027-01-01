// SPDX-License-Identifier: AGPL-3.0-or-later
// Isolated tests for manual account proxy binding (accounts_set_proxy, accounts_profile_proxy)
// and zero-fallback manual proxy isolation in open-account.mjs.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
    createBridgeRuntimeContext,
    createRpcRegistry
} from '../fingerprint/desktop/core/rpc-registry.mjs';
import {
    classifyAccountExitKind,
    createAccountManagerStore,
    profileIdForAccount
} from '../fingerprint/desktop/account-manager-store.mjs';
import {
    EDGE_LOOPBACK_CANDIDATES,
    EdgeApiError,
    createEdgeClient
} from '../fingerprint/src/transport/edge-client.mjs';
import {
    createAccountVaultBridgePlugin
} from '../extensions/account-vault/bridge-plugin.mjs';
import {
    materializeDeviceBundle,
    packLocalDeviceForUpload
} from '../fingerprint/src/transport/account-vault-client.mjs';
import {
    computeProfileIdentitySha256
} from '../fingerprint/shared/contracts/account-vault-contract.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const CRED_MOD_PATH = path.join(REPO_ROOT, 'farm', 'core', 'credentials.mjs');
const OPEN_ACCOUNT_SCRIPT = path.join(REPO_ROOT, 'ops', 'scripts', 'open-account.mjs');

function makeTempDir(prefix = 'acct-manual-proxy-') {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeJsonl(filePath, rows) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(
        filePath,
        rows.map((r) => JSON.stringify(r)).join('\n') + '\n',
        { mode: 0o600 }
    );
}

function readJsonl(filePath) {
    if (!fs.existsSync(filePath)) return [];
    return fs.readFileSync(filePath, 'utf8')
        .split(/\r?\n/)
        .filter((l) => l.trim())
        .map((l) => JSON.parse(l));
}

function buildFrozenProfileSpec({ acctId, proxy }) {
    return {
        schemaVersion: 2,
        id: acctId,
        title: acctId,
        name: acctId,
        createdAt: '2026-12-10T01:00:00.000Z',
        os: 'windows',
        deviceModel: 'Desktop-Win11-x64',
        seeds: { master: 123456789, canvas: 987654321 },
        resolvedTimezoneId: 'America/Los_Angeles',
        resolvedLocale: 'en-US',
        immutable: {
            targetOs: 'windows',
            firefoxMajor: 135,
            screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 },
            window: { outerWidth: 1360, outerHeight: 900, innerWidth: 1344, innerHeight: 820 },
            navigator: { platform: 'Win32', hardwareConcurrency: 8, maxTouchPoints: 0, oscpu: 'Windows NT 10.0; Win64; x64' },
            webgl: { vendor: 'Google Inc. (NVIDIA)', renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)' },
            fonts: ['Arial', 'Segoe UI', 'Times New Roman']
        },
        proxy
    };
}

function createLocalFixture(baseDir) {
    const farmRoot = path.join(baseDir, 'farm');
    const stateDir = path.join(farmRoot, 'state');
    const coreDir = path.join(farmRoot, 'core');
    const profilesDir = path.join(baseDir, 'profiles');
    const appStateDir = path.join(baseDir, 'app-state');

    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(coreDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(appStateDir, { recursive: true, mode: 0o700 });
    fs.symlinkSync(CRED_MOD_PATH, path.join(coreDir, 'credentials.mjs'));

    const email = 'manual.target@example.test';
    const otherEmail = 'other.lost@example.test';
    const acctId = profileIdForAccount(email);
    const claimedNativeId = 'native-claimed-001';

    writeJsonl(path.join(stateDir, 'accounts-2fa.jsonl'), [
        {
            email,
            password: 'SyntheticPassword!123',
            totpSecret: 'JBSWY3DPEHPK3PXP',
            exit: 'F2OLD0001',
            createdAt: '2026-12-10T01:00:00.000Z'
        },
        {
            email: otherEmail,
            password: 'OtherPassword!456',
            totpSecret: 'JBSWY3DPEHPK3PXP',
            exit: 'F2OTHER99',
            createdAt: '2026-12-10T02:00:00.000Z'
        }
    ]);

    writeJsonl(path.join(stateDir, 'accounts-qr.jsonl'), [
        {
            ts: '2026-12-11T03:00:00.000Z',
            email,
            stage: 'final',
            gmailOk: true,
            exit: 'F2OLD0001',
            exitIp: '113.161.72.19',
            exitOrg: 'AS7552 Viettel Group',
            exitCity: 'Biên Hòa',
            exitCountry: 'VN'
        },
        {
            ts: '2026-12-11T04:00:00.000Z',
            email: otherEmail,
            stage: 'final',
            gmailOk: true,
            exit: 'F2OTHER99',
            exitIp: '113.161.72.99',
            exitOrg: 'AS7552 Viettel Group',
            exitCity: 'Hanoi',
            exitCountry: 'VN'
        }
    ]);

    writeJsonl(path.join(stateDir, 'antigravity-tokens.jsonl'), [
        {
            ts: '2026-12-11T05:00:00.000Z',
            email,
            refresh_token: '1//0gSyntheticRtOldRow000001',
            eligibility: 'ready',
            exit: 'F2OLD0000'
        },
        {
            ts: '2026-12-11T06:00:00.000Z',
            email,
            refresh_token: '1//0gSyntheticRtLatestRow0002',
            eligibility: 'ready',
            exit: 'F2OLD0001'
        },
        {
            ts: '2026-12-11T06:30:00.000Z',
            email: otherEmail,
            refresh_token: '1//0gSyntheticRtOtherRow0003',
            eligibility: 'ready',
            exit: 'F2OTHER99'
        }
    ]);

    fs.writeFileSync(
        path.join(stateDir, 'tunnel-lost.json'),
        JSON.stringify({
            [email]: { at: '2026-12-12T00:00:00.000Z', sn: 'F2OLD0001' },
            [otherEmail]: { at: '2026-12-12T01:00:00.000Z', sn: 'F2OTHER99' }
        }, null, 2) + '\n',
        { mode: 0o600 }
    );

    const oldTunnelProxy = {
        server: 'socks5://10.10.0.1:11001',
        username: 'scanner+F2OLD0001',
        password: 'tunnel-secret-pw'
    };

    for (const dirId of [acctId, claimedNativeId]) {
        const dir = path.join(profilesDir, dirId);
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        const spec = buildFrozenProfileSpec({ acctId, proxy: oldTunnelProxy });
        if (dirId === claimedNativeId) {
            spec.id = claimedNativeId;
            spec.createdAt = '2026-12-09T23:00:00.000Z';
        }
        fs.writeFileSync(path.join(dir, 'profile.json'), JSON.stringify(spec, null, 2) + '\n', { mode: 0o600 });
        fs.writeFileSync(
            path.join(dir, 'storage-state.json'),
            JSON.stringify({
                cookies: [
                    { name: 'SID', value: 'sid-val', domain: '.google.com' },
                    { name: 'HSID', value: 'hsid-val', domain: '.google.com' },
                    { name: 'SSID', value: 'ssid-val', domain: '.google.com' },
                    { name: 'APISID', value: 'apisid-val', domain: '.google.com' },
                    { name: 'SAPISID', value: 'sapisid-val', domain: '.google.com' },
                    { name: '__Secure-1PSID', value: '1psid-val', domain: '.google.com' }
                ],
                origins: []
            }),
            { mode: 0o600 }
        );
    }

    return {
        email,
        otherEmail,
        acctId,
        claimedNativeId,
        farmRoot,
        stateDir,
        profilesDir,
        appStateDir
    };
}

function createPluginHarness({
    store,
    profilesDir,
    stateDir,
    mode = 'local',
    vaultClient = null,
    activeJobs = new Map(),
    probeExitThroughProxy = async () => null,
    isClientEdition = false
}) {
    const runner = {
        getActiveJobsMap: () => activeJobs
    };
    const ctx = createBridgeRuntimeContext({
        productId: 'platform-studio',
        edition: isClientEdition ? 'client' : 'admin',
        features: { accountVaultAdmin: true },
        getAccountManagerStore: () => store,
        getAccountOpsRunner: () => runner,
        getAccountVaultClient: () => vaultClient,
        getAccountStoreMode: () => mode,
        getProfilesDir: () => profilesDir,
        getStateDir: () => stateDir,
        materializeDeviceBundle,
        packLocalDeviceForUpload,
        probeExitThroughProxy,
        assertAdminEdition: (method) => {
            if (isClientEdition) {
                const err = new Error(`Forbidden in client edition: ${method}`);
                err.status = 403;
                err.code = 'client_edition_rpc_forbidden';
                throw err;
            }
        }
    });
    const registry = createRpcRegistry({
        productId: 'platform-studio',
        features: { accountVaultAdmin: true },
        ctx
    });
    const regRes = registry.registerPlugin(createAccountVaultBridgePlugin(), ctx);
    assert.equal(regRes.ok, true);
    return { ctx, registry };
}

test('local mode: accounts_set_proxy replaces old scanner+<SN> tunnel across all matching profiles, preserves identitySha256, clears stale phone ISP/city & tunnel-lost, syncs antigravity-tokens exit, and round-trips via accounts_profile_proxy', async () => {
    const tmp = makeTempDir();
    try {
        const fx = createLocalFixture(tmp);
        const store = createAccountManagerStore({
            getProfilesDir: () => fx.profilesDir,
            getStateDir: () => fx.appStateDir,
            env: { CAMOUFOX_FARM_STATE_DIR: fx.stateDir },
            disableDevFallback: true
        });

        const beforePrimarySpec = JSON.parse(
            fs.readFileSync(path.join(fx.profilesDir, fx.claimedNativeId, 'profile.json'), 'utf8')
        );
        const beforeIdentitySha = computeProfileIdentitySha256(beforePrimarySpec);

        let probeCalls = [];
        const { registry } = createPluginHarness({
            store,
            profilesDir: fx.profilesDir,
            stateDir: fx.appStateDir,
            mode: 'local',
            probeExitThroughProxy: async (px) => {
                probeCalls.push(px);
                return {
                    ip: '198.51.100.55',
                    country: 'us',
                    city: 'Los Angeles',
                    region: 'California',
                    org: 'AS64512 Residential ISP',
                    timezone: 'America/Los_Angeles'
                };
            }
        });

        // 1. Initial accounts_profile_proxy reads legacy scanner+<SN> profile proxy
        const beforeListed = await registry.dispatch('accounts_list', { forceRefresh: true });
        const beforeItem = beforeListed.items.find((x) => x.email === fx.email);
        assert.ok(beforeItem);
        assert.equal(beforeItem.exit.kind, 'phone_tunnel');
        assert.equal(beforeItem.exit.isPhoneTunnel, true);
        assert.equal(beforeItem.exit.isCustomProxy, false);

        const beforePx = await registry.dispatch('accounts_profile_proxy', { email: fx.email });
        assert.equal(beforePx.ok, true);
        assert.equal(beforePx.source, 'local_profile');
        assert.equal(beforePx.proxy.username, 'scanner+F2OLD0001');
        assert.equal(beforePx.proxy.isPhoneTunnel, true);

        // 2. Bind manual custom proxy with rotateUrl, checkerUrl, label, allowDynamicIp
        const setRes = await registry.dispatch('accounts_set_proxy', {
            email: fx.email,
            proxy: {
                kind: 'socks5',
                host: '198.51.100.10',
                port: 10800,
                username: 'res_user_01',
                password: 'res_pass!@#456',
                rotateUrl: 'https://proxy.example.test/api/rotate?token=abc',
                checkerUrl: 'https://api.ipify.org'
            },
            label: 'US-Static-LA-01',
            allowDynamicIp: true,
            requireReachable: true
        });

        assert.equal(setRes.ok, true);
        assert.equal(setRes.mode, 'local');
        assert.equal(setRes.localProfileUpdated, true);
        assert.equal(setRes.proxy.manual, true);
        assert.equal(setRes.proxy.allowDynamicIp, true);
        assert.equal(setRes.proxy.label, 'US-Static-LA-01');
        assert.equal(setRes.proxy.hasPassword, true);
        assert.equal(setRes.exit.sn, 'US-Static-LA-01');
        assert.equal(setRes.exit.ip, '198.51.100.55');
        assert.equal(setRes.exit.org, 'AS64512 Residential ISP');
        assert.equal(setRes.exit.city, 'Los Angeles');
        assert.equal(setRes.exit.country, 'US');
        assert.equal(setRes.exit.tunnelLost, false);
        assert.equal(setRes.exit.kind, 'custom_proxy');
        assert.equal(setRes.exit.isPhoneTunnel, false);
        assert.equal(setRes.exit.isCustomProxy, true);
        assert.equal(probeCalls.length, 1);

        // 3. Both claimedNativeId AND acctId profile.json + .manual-proxy.json are updated; no scanner+ remains
        for (const dirId of [fx.claimedNativeId, fx.acctId]) {
            const pPath = path.join(fx.profilesDir, dirId, 'profile.json');
            const mPath = path.join(fx.profilesDir, dirId, '.manual-proxy.json');
            const updatedSpec = JSON.parse(fs.readFileSync(pPath, 'utf8'));
            assert.equal(updatedSpec.proxy.server, 'socks5://198.51.100.10:10800');
            assert.equal(updatedSpec.proxy.username, 'res_user_01');
            assert.equal(updatedSpec.proxy.password, 'res_pass!@#456');
            assert.equal(updatedSpec.proxy.manual, true);
            assert.equal(updatedSpec.proxy.allowDynamicIp, true);
            assert.equal(updatedSpec.proxy.label, 'US-Static-LA-01');
            assert.equal(updatedSpec.proxy.rotateUrl, 'https://proxy.example.test/api/rotate?token=abc');
            assert.equal(updatedSpec.proxy.checkerUrl, 'https://api.ipify.org');
            assert.doesNotMatch(JSON.stringify(updatedSpec.proxy), /scanner\+/i);

            assert.equal(fs.existsSync(mPath), true);
            const manualDoc = JSON.parse(fs.readFileSync(mPath, 'utf8'));
            assert.equal(manualDoc.proxy.manual, true);
            assert.equal(manualDoc.proxy.rotateUrl, 'https://proxy.example.test/api/rotate?token=abc');
            assert.equal(manualDoc.proxy.checkerUrl, 'https://api.ipify.org');
            assert.equal(manualDoc.exit.ip, '198.51.100.55');
        }

        // Fingerprint identitySha256 MUST remain byte-for-byte identical
        const afterPrimarySpec = JSON.parse(
            fs.readFileSync(path.join(fx.profilesDir, fx.claimedNativeId, 'profile.json'), 'utf8')
        );
        assert.equal(computeProfileIdentitySha256(afterPrimarySpec), beforeIdentitySha);

        // 4. accounts_profile_proxy reads back full manual proxy fields including rotateUrl & checkerUrl
        const readBack = await registry.dispatch('accounts_profile_proxy', { email: fx.email });
        assert.equal(readBack.ok, true);
        assert.equal(readBack.source, 'local_profile');
        assert.deepEqual(readBack.proxy, {
            kind: 'socks5',
            host: '198.51.100.10',
            port: 10800,
            username: 'res_user_01',
            password: 'res_pass!@#456',
            isPhoneTunnel: false,
            manual: true,
            allowDynamicIp: true,
            label: 'US-Static-LA-01',
            rotateUrl: 'https://proxy.example.test/api/rotate?token=abc',
            checkerUrl: 'https://api.ipify.org'
        });

        // Fallback to .manual-proxy.json when profile.json is temporarily absent
        const backupProfilePath = path.join(fx.profilesDir, fx.claimedNativeId, 'profile.json.bak');
        fs.renameSync(path.join(fx.profilesDir, fx.claimedNativeId, 'profile.json'), backupProfilePath);
        const backupAcctProfilePath = path.join(fx.profilesDir, fx.acctId, 'profile.json.bak');
        fs.renameSync(path.join(fx.profilesDir, fx.acctId, 'profile.json'), backupAcctProfilePath);
        try {
            store.invalidateCache();
            const readFromManual = await registry.dispatch('accounts_profile_proxy', { email: fx.email });
            assert.equal(readFromManual.ok, true);
            assert.equal(readFromManual.source, 'local_manual');
            assert.equal(readFromManual.proxy.host, '198.51.100.10');
            assert.equal(readFromManual.proxy.manual, true);
            assert.equal(readFromManual.proxy.rotateUrl, 'https://proxy.example.test/api/rotate?token=abc');
            assert.equal(readFromManual.proxy.checkerUrl, 'https://api.ipify.org');
        } finally {
            fs.renameSync(backupProfilePath, path.join(fx.profilesDir, fx.claimedNativeId, 'profile.json'));
            fs.renameSync(backupAcctProfilePath, path.join(fx.profilesDir, fx.acctId, 'profile.json'));
            store.invalidateCache();
        }

        // 5. tunnel-lost.json cleared ONLY for target email; antigravity-tokens.jsonl latest row exit synced
        const lostAfter = JSON.parse(fs.readFileSync(path.join(fx.stateDir, 'tunnel-lost.json'), 'utf8'));
        assert.equal(fx.email in lostAfter, false);
        assert.equal(fx.otherEmail in lostAfter, true);

        const tokenRows = readJsonl(path.join(fx.stateDir, 'antigravity-tokens.jsonl'));
        assert.equal(tokenRows[0].exit, 'F2OLD0000', 'historical row untouched');
        assert.equal(tokenRows[1].exit, 'US-Static-LA-01', 'latest row for target email synced to new exitSn');
        assert.equal(tokenRows[2].exit, 'F2OTHER99', 'other account row untouched');

        // 6. Ledger has exit-rebind with prevExit/prevIp/prevOrg/prevCity preserved, and accounts_list shows zero old Viettel/Biên Hòa
        const ledgerRows = readJsonl(path.join(fx.stateDir, 'accounts-qr.jsonl'));
        const lastRebind = ledgerRows[ledgerRows.length - 1];
        assert.equal(lastRebind.event, 'exit-rebind');
        assert.equal(lastRebind.prevExit, 'F2OLD0001');
        assert.equal(lastRebind.prevIp, '113.161.72.19');
        assert.equal(lastRebind.prevOrg, 'AS7552 Viettel Group');
        assert.equal(lastRebind.prevCity, 'Biên Hòa');
        assert.equal(lastRebind.manual, true);

        const listed = await registry.dispatch('accounts_list', { forceRefresh: true });
        const item = listed.items.find((x) => x.email === fx.email);
        assert.ok(item);
        assert.equal(item.exit.sn, 'US-Static-LA-01');
        assert.equal(item.exit.ip, '198.51.100.55');
        assert.equal(item.exit.org, 'AS64512 Residential ISP');
        assert.equal(item.exit.city, 'Los Angeles');
        assert.equal(item.exit.tunnelLost, false);
        assert.equal(item.exit.kind, 'custom_proxy');
        assert.equal(item.exit.isPhoneTunnel, false);
        assert.equal(item.exit.isCustomProxy, true);

        const customQueryListed = await registry.dispatch('accounts_list', { query: '自定义代理' });
        assert.deepEqual(customQueryListed.items.map((x) => x.email), [fx.email]);
        const phoneQueryListed = await registry.dispatch('accounts_list', { query: '手机代理' });
        assert.deepEqual(phoneQueryListed.items.map((x) => x.email), [fx.otherEmail]);

        // 7. Offline save without org/city MUST clear previous ISP/city in local accounts_list (never keep old ISP/city)
        await registry.dispatch('accounts_set_proxy', {
            email: fx.email,
            proxyLine: 'http://203.0.113.77:8080',
            label: 'Offline-HTTP-01',
            requireReachable: false,
            skipProbe: true
        });
        const listedOffline = await registry.dispatch('accounts_list', { forceRefresh: true });
        const itemOffline = listedOffline.items.find((x) => x.email === fx.email);
        assert.equal(itemOffline.exit.sn, 'Offline-HTTP-01');
        assert.equal(itemOffline.exit.ip, null);
        assert.equal(itemOffline.exit.org, null);
        assert.equal(itemOffline.exit.city, null);

        // 8. Explicit switch back to phone-edge tunnel (source: 'tunnel') removes .manual-proxy.json and proxy.manual
        const tunnelResetRes = await registry.dispatch('accounts_set_proxy', {
            email: fx.email,
            source: 'tunnel',
            tunnelSn: 'F2NEW8888',
            proxy: {
                kind: 'socks5',
                host: '10.10.0.2',
                port: 11001,
                username: 'scanner+F2NEW8888',
                password: 'new-tunnel-pw'
            },
            probed: {
                ip: '14.161.20.30',
                country: 'VN',
                city: 'Da Nang',
                org: 'AS45899 VNPT'
            }
        });
        assert.equal(tunnelResetRes.exit.kind, 'phone_tunnel');
        assert.equal(tunnelResetRes.exit.isPhoneTunnel, true);
        assert.equal(tunnelResetRes.exit.isCustomProxy, false);
        for (const dirId of [fx.claimedNativeId, fx.acctId]) {
            assert.equal(fs.existsSync(path.join(fx.profilesDir, dirId, '.manual-proxy.json')), false);
            const spec = JSON.parse(fs.readFileSync(path.join(fx.profilesDir, dirId, 'profile.json'), 'utf8'));
            assert.equal(Boolean(spec.proxy.manual), false);
            assert.equal(spec.proxy.username, 'scanner+F2NEW8888');
        }
        const listedAfterTunnelReset = await registry.dispatch('accounts_list', { forceRefresh: true });
        const itemAfterTunnelReset = listedAfterTunnelReset.items.find((x) => x.email === fx.email);
        assert.ok(itemAfterTunnelReset);
        assert.equal(itemAfterTunnelReset.exit.kind, 'phone_tunnel');
        assert.equal(itemAfterTunnelReset.exit.isPhoneTunnel, true);
        assert.equal(itemAfterTunnelReset.exit.isCustomProxy, false);
        const pxAfterTunnelReset = await registry.dispatch('accounts_profile_proxy', { email: fx.email });
        assert.equal(pxAfterTunnelReset.ok, true);
        assert.equal(pxAfterTunnelReset.proxy.isPhoneTunnel, true);
        assert.equal(Boolean(pxAfterTunnelReset.proxy.manual), false);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('server Vault mode: accounts_set_proxy updates profileSpec.proxy without changing identitySha256, clears stale phone ISP/city in ingestAccount, and accounts_profile_proxy falls back to Vault device bundle', async () => {
    const tmp = makeTempDir('acct-manual-proxy-vault-');
    try {
        const profilesDir = path.join(tmp, 'profiles');
        const appStateDir = path.join(tmp, 'app-state');
        fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });
        fs.mkdirSync(appStateDir, { recursive: true, mode: 0o700 });

        const email = 'vault.user@example.test';
        const acctId = profileIdForAccount(email);
        const deviceId = 'acct-vault-dev-01';

        const initialSpec = buildFrozenProfileSpec({
            acctId,
            proxy: {
                server: 'socks5://10.20.0.1:11001',
                username: 'scanner+F2VAULT01',
                password: 'old-pw'
            }
        });
        delete initialSpec.profileDir;
        delete initialSpec.storageStatePath;
        const initialIdentitySha = computeProfileIdentitySha256(initialSpec);

        // Simulate real cloud-server account-vault-store.mjs pickNonEmptyString projection semantics
        const pickNonEmptyString = (next, prev) => {
            if (next === null || next === undefined) return prev;
            const s = String(next).trim();
            return s ? s : prev;
        };

        let serverAccountRow = {
            id: 'uuid-vault-acct-1',
            email,
            acctId,
            hasPassword: true,
            has2fa: true,
            hasRt: true,
            eligibility: 'ready',
            device: {
                primaryNativeProfileId: deviceId,
                hasProfileJson: true,
                hasStorageState: true,
                hasGoodState: true,
                loginCookieCount: 7,
                goodCookieCount: 7,
                revision: 4
            },
            exit: {
                sn: 'F2VAULT01',
                ip: '113.161.88.10',
                org: 'AS7552 Viettel Group',
                city: 'Biên Hòa',
                country: 'VN',
                tunnelLost: true
            },
            remoteLease: null
        };

        let serverBundle = {
            deviceId,
            revision: 4,
            identitySha256: initialIdentitySha,
            profileSpec: JSON.parse(JSON.stringify(initialSpec)),
            storageState: { cookies: [{ name: 'SID', value: '1', domain: '.google.com' }] },
            goodStorageState: { cookies: [{ name: 'SID', value: '1', domain: '.google.com' }] }
        };

        const calls = {
            acquireLease: [],
            pullDeviceBundle: [],
            pushDeviceBundle: [],
            ingestAccount: [],
            releaseLease: []
        };

        const mockVaultClient = {
            machineId: 'mac-admin-test-01',
            isConfigured: () => true,
            listPendingUploads: () => [],
            listAccounts: async () => ({
                configured: true,
                generatedAt: new Date().toISOString(),
                summary: { total: 1 },
                items: [JSON.parse(JSON.stringify(serverAccountRow))]
            }),
            acquireLease: async (req) => {
                calls.acquireLease.push(req);
                return {
                    accountId: serverAccountRow.id,
                    deviceId,
                    leaseToken: req.leaseToken,
                    fencingToken: 99
                };
            },
            pullDeviceBundle: async (devId, opts) => {
                calls.pullDeviceBundle.push({ devId, opts });
                return JSON.parse(JSON.stringify(serverBundle));
            },
            pushDeviceBundle: async (devId, payload) => {
                calls.pushDeviceBundle.push({ devId, payload });
                const newIdentitySha = computeProfileIdentitySha256(payload.profileSpec);
                assert.equal(newIdentitySha, initialIdentitySha, 'identitySha256 MUST NOT change on proxy update');
                serverBundle = {
                    ...serverBundle,
                    revision: serverBundle.revision + 1,
                    profileSpec: JSON.parse(JSON.stringify(payload.profileSpec)),
                    storageState: payload.storageState,
                    goodStorageState: payload.goodStorageState,
                    identitySha256: newIdentitySha
                };
                return {
                    revision: serverBundle.revision,
                    identitySha256: newIdentitySha
                };
            },
            ingestAccount: async (payload) => {
                calls.ingestAccount.push(payload);
                const patch = payload.accountPatch || {};
                serverAccountRow.exit = {
                    sn: pickNonEmptyString(patch.exitSn, serverAccountRow.exit.sn),
                    ip: pickNonEmptyString(patch.exitIp, serverAccountRow.exit.ip),
                    org: pickNonEmptyString(patch.exitOrg, serverAccountRow.exit.org),
                    city: pickNonEmptyString(patch.exitCity, serverAccountRow.exit.city),
                    country: pickNonEmptyString(patch.exitCountry, serverAccountRow.exit.country),
                    tunnelLost: typeof patch.tunnelLost === 'boolean' ? patch.tunnelLost : serverAccountRow.exit.tunnelLost
                };
                return { ok: true };
            },
            releaseLease: async (accountId, payload) => {
                calls.releaseLease.push({ accountId, payload });
                return { ok: true };
            }
        };

        const store = createAccountManagerStore({
            getProfilesDir: () => profilesDir,
            getStateDir: () => appStateDir,
            getVaultClient: () => mockVaultClient,
            mode: 'server',
            env: {},
            disableDevFallback: true
        });

        const { registry } = createPluginHarness({
            store,
            profilesDir,
            stateDir: appStateDir,
            mode: 'server',
            vaultClient: mockVaultClient,
            // Simulate a proxy probe that returns IP only (no org / city) to verify stale Viettel / Biên Hòa is cleared!
            probeExitThroughProxy: async () => ({
                ip: '198.51.100.200',
                country: 'SG',
                city: '',
                org: ''
            })
        });

        // 1. Before any local files exist, accounts_profile_proxy falls back to Vault pullDeviceBundle
        const serverListedBefore = await registry.dispatch('accounts_list', { forceRefresh: true });
        const serverItemBefore = serverListedBefore.items.find((x) => x.email === email);
        assert.ok(serverItemBefore);
        assert.equal(serverItemBefore.exit.kind, 'phone_tunnel');
        assert.equal(serverItemBefore.exit.isPhoneTunnel, true);
        assert.equal(serverItemBefore.exit.isCustomProxy, false);

        const vaultFallbackBefore = await registry.dispatch('accounts_profile_proxy', { email });
        assert.equal(vaultFallbackBefore.ok, true);
        assert.equal(vaultFallbackBefore.source, 'vault_device');
        assert.equal(vaultFallbackBefore.proxy.username, 'scanner+F2VAULT01');
        assert.equal(vaultFallbackBefore.proxy.isPhoneTunnel, true);

        // 2. Save manual proxy in server Vault mode
        const res = await registry.dispatch('accounts_set_proxy', {
            email,
            proxy: {
                kind: 'http',
                host: 'sg-proxy.example.test',
                port: 8888,
                username: 'sguser',
                password: 'sgpass:with:colons',
                rotateUrl: 'https://sg-proxy.example.test/rotate',
                checkerUrl: 'https://ipinfo.io/ip'
            },
            label: 'SG-Manual-01',
            allowDynamicIp: false
        });

        assert.equal(res.ok, true);
        assert.equal(res.mode, 'server');
        assert.equal(res.vaultDeviceUpdated, true);
        assert.equal(res.exit.kind, 'custom_proxy');
        assert.equal(res.exit.isPhoneTunnel, false);
        assert.equal(res.exit.isCustomProxy, true);
        assert.equal(calls.acquireLease.length, 1);
        assert.equal(calls.pushDeviceBundle.length, 1);
        assert.equal(calls.ingestAccount.length, 1);
        assert.equal(calls.releaseLease.length, 1);

        // Verify pushed Vault profileSpec.proxy has zero scanner+ residue and preserves rotateUrl/checkerUrl
        assert.equal(serverBundle.profileSpec.proxy.server, 'http://sg-proxy.example.test:8888');
        assert.equal(serverBundle.profileSpec.proxy.username, 'sguser');
        assert.equal(serverBundle.profileSpec.proxy.password, 'sgpass:with:colons');
        assert.equal(serverBundle.profileSpec.proxy.manual, true);
        assert.equal(serverBundle.profileSpec.proxy.label, 'SG-Manual-01');
        assert.equal(serverBundle.profileSpec.proxy.rotateUrl, 'https://sg-proxy.example.test/rotate');
        assert.equal(serverBundle.profileSpec.proxy.checkerUrl, 'https://ipinfo.io/ip');

        // Verify old phone tunnel ISP ('AS7552 Viettel Group') and city ('Biên Hòa') were NOT left stuck on serverAccountRow!
        assert.equal(serverAccountRow.exit.org, '-', 'ingestAccount must pass "-" sentinel to overwrite stale org');
        assert.equal(serverAccountRow.exit.city, '-', 'ingestAccount must pass "-" sentinel to overwrite stale city');
        assert.equal(serverAccountRow.exit.sn, 'SG-Manual-01');
        assert.equal(serverAccountRow.exit.ip, '198.51.100.200');
        assert.equal(serverAccountRow.exit.tunnelLost, false);

        // And accounts_list normalizes "-" sentinels back to null for clean UI display
        const serverListed = await registry.dispatch('accounts_list', { forceRefresh: true });
        const serverItem = serverListed.items.find((x) => x.email === email);
        assert.ok(serverItem);
        assert.equal(serverItem.exit.sn, 'SG-Manual-01');
        assert.equal(serverItem.exit.ip, '198.51.100.200');
        assert.equal(serverItem.exit.org, null);
        assert.equal(serverItem.exit.city, null);
        assert.equal(serverItem.exit.kind, 'custom_proxy');
        assert.equal(serverItem.exit.isPhoneTunnel, false);
        assert.equal(serverItem.exit.isCustomProxy, true);

        // 3. Remove materialized local files to test accounts_profile_proxy Vault fallback with full manual fields
        fs.rmSync(path.join(profilesDir, deviceId), { recursive: true, force: true });
        fs.rmSync(path.join(profilesDir, acctId), { recursive: true, force: true });
        const vaultFallbackAfter = await registry.dispatch('accounts_profile_proxy', { email });
        assert.equal(vaultFallbackAfter.ok, true);
        assert.equal(vaultFallbackAfter.source, 'vault_device');
        assert.deepEqual(vaultFallbackAfter.proxy, {
            kind: 'http',
            host: 'sg-proxy.example.test',
            port: 8888,
            username: 'sguser',
            password: 'sgpass:with:colons',
            isPhoneTunnel: false,
            manual: true,
            label: 'SG-Manual-01',
            rotateUrl: 'https://sg-proxy.example.test/rotate',
            checkerUrl: 'https://ipinfo.io/ip'
        });
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('accounts_set_proxy enforces 409 ACCOUNT_BROWSER_ALREADY_RUNNING on active job, live local .camoufox-leases~ PID, or active remote Vault lease, and 422 PROXY_UNREACHABLE when probe fails', async () => {
    const tmp = makeTempDir('acct-manual-proxy-guards-');
    try {
        const fx = createLocalFixture(tmp);
        const store = createAccountManagerStore({
            getProfilesDir: () => fx.profilesDir,
            getStateDir: () => fx.appStateDir,
            env: { CAMOUFOX_FARM_STATE_DIR: fx.stateDir },
            disableDevFallback: true
        });

        const activeJobs = new Map();
        let shouldProbeSucceed = false;
        const { registry } = createPluginHarness({
            store,
            profilesDir: fx.profilesDir,
            stateDir: fx.appStateDir,
            mode: 'local',
            activeJobs,
            probeExitThroughProxy: async () => (shouldProbeSucceed ? { ip: '198.51.100.99', country: 'US' } : null)
        });

        const pPath = path.join(fx.profilesDir, fx.claimedNativeId, 'profile.json');
        const originalProfileRaw = fs.readFileSync(pPath, 'utf8');

        // 1. Active local runner job -> 409 ACCOUNT_BROWSER_ALREADY_RUNNING
        activeJobs.set(fx.email, { jobId: 'job-running-1', action: 'open_browser' });
        await assert.rejects(
            () => registry.dispatch('accounts_set_proxy', {
                email: fx.email,
                proxy: { kind: 'socks5', host: '198.51.100.1', port: 1080 },
                requireReachable: false
            }),
            (err) => err?.status === 409 && err?.code === 'ACCOUNT_BROWSER_ALREADY_RUNNING'
        );
        activeJobs.clear();
        assert.equal(fs.readFileSync(pPath, 'utf8'), originalProfileRaw);

        // 2. Live local .camoufox-leases~ PID -> 409 ACCOUNT_BROWSER_ALREADY_RUNNING
        const leaseDir = path.join(fx.profilesDir, '.camoufox-leases~', fx.claimedNativeId);
        fs.mkdirSync(leaseDir, { recursive: true, mode: 0o700 });
        const markerFile = path.join(leaseDir, `${process.pid}-session.lock`);
        fs.writeFileSync(markerFile, 'active\n', { mode: 0o600 });
        store.invalidateCache();
        try {
            await assert.rejects(
                () => registry.dispatch('accounts_set_proxy', {
                    email: fx.email,
                    proxy: { kind: 'socks5', host: '198.51.100.1', port: 1080 },
                    requireReachable: false
                }),
                (err) => err?.status === 409 && err?.code === 'ACCOUNT_BROWSER_ALREADY_RUNNING'
            );
        } finally {
            fs.rmSync(leaseDir, { recursive: true, force: true });
            store.invalidateCache();
        }
        assert.equal(fs.readFileSync(pPath, 'utf8'), originalProfileRaw);

        // 3. Remote Vault active lease -> 409 ACCOUNT_BROWSER_ALREADY_RUNNING
        const remoteActiveVaultClient = {
            machineId: 'mac-1',
            isConfigured: () => true,
            listPendingUploads: () => [],
            listAccounts: async () => ({
                configured: true,
                summary: { total: 1 },
                items: [{
                    id: 'uuid-1',
                    email: fx.email,
                    acctId: fx.acctId,
                    device: { primaryNativeProfileId: fx.claimedNativeId },
                    exit: { sn: 'F2OLD0001' },
                    remoteLease: {
                        status: 'active',
                        holderHostname: 'worker-tp5',
                        holderMachineId: 'tp5-machine'
                    }
                }]
            })
        };
        const serverStore = createAccountManagerStore({
            getProfilesDir: () => fx.profilesDir,
            getStateDir: () => fx.appStateDir,
            getVaultClient: () => remoteActiveVaultClient,
            mode: 'server',
            env: {},
            disableDevFallback: true
        });
        const { registry: serverReg } = createPluginHarness({
            store: serverStore,
            profilesDir: fx.profilesDir,
            stateDir: fx.appStateDir,
            mode: 'server',
            vaultClient: remoteActiveVaultClient
        });
        await assert.rejects(
            () => serverReg.dispatch('accounts_set_proxy', {
                email: fx.email,
                proxy: { kind: 'socks5', host: '198.51.100.1', port: 1080 },
                requireReachable: false
            }),
            (err) => err?.status === 409 && err?.code === 'ACCOUNT_BROWSER_ALREADY_RUNNING' && /worker-tp5/.test(err.message)
        );

        // 4. Unreachable proxy when requireReachable !== false -> 422 PROXY_UNREACHABLE
        shouldProbeSucceed = false;
        await assert.rejects(
            () => registry.dispatch('accounts_set_proxy', {
                email: fx.email,
                proxy: { kind: 'socks5', host: '198.51.100.250', port: 1080 }
            }),
            (err) => err?.status === 422 && err?.code === 'PROXY_UNREACHABLE'
        );
        assert.equal(fs.readFileSync(pPath, 'utf8'), originalProfileRaw);

        // 5. Offline save when requireReachable: false -> succeeds cleanly
        const offlineRes = await registry.dispatch('accounts_set_proxy', {
            email: fx.email,
            proxy: { kind: 'socks5', host: '198.51.100.250', port: 1080 },
            label: 'Offline-SOCKS5',
            requireReachable: false
        });
        assert.equal(offlineRes.ok, true);
        assert.equal(offlineRes.proxy.manual, true);
        assert.equal(offlineRes.exit.sn, 'Offline-SOCKS5');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

async function runOpenAccountSubprocess({
    email,
    stateDir,
    profilesDir,
    creatorStateDir,
    edgeBaseUrl,
    curlBehavior,
    extraEnv = {}
}) {
    const binDir = fs.mkdtempSync(path.join(stateDir, 'stub-bin-'));
    const curlLogPath = path.join(binDir, 'curl-calls.jsonl');
    const curlBehaviorPath = path.join(binDir, 'curl-behavior.json');
    fs.writeFileSync(curlBehaviorPath, JSON.stringify(curlBehavior), { mode: 0o600 });

    const stubCurlScript = `#!/usr/bin/env node
import fs from 'node:fs';
const args = process.argv.slice(2);
const logFile = ${JSON.stringify(curlLogPath)};
const cfg = JSON.parse(fs.readFileSync(${JSON.stringify(curlBehaviorPath)}, 'utf8'));
fs.appendFileSync(logFile, JSON.stringify(args) + '\\n');
const url = args[args.length - 1] || '';
if (url.includes('/api/v1/frontend/tunnels')) {
    process.stdout.write(JSON.stringify({
        items: [{
            sn: 'F2OLD0001',
            status: 'running',
            device_online: true,
            scanner_entry: 'socks5://scanner+F2OLD0001:pw@127.0.0.1:11001'
        }]
    }));
    process.exit(0);
}
if (url.includes('ipinfo.io/') && url.endsWith('/json')) {
    if (cfg.geoByIp) {
        for (const [ip, geo] of Object.entries(cfg.geoByIp)) {
            if (url.includes(ip)) {
                process.stdout.write(JSON.stringify(geo));
                process.exit(0);
            }
        }
    }
    process.stdout.write('{}');
    process.exit(0);
}
if (cfg.unreachable) {
    process.exit(7);
}
if (cfg.exitIp) {
    process.stdout.write(cfg.exitIp);
    process.exit(0);
}
process.exit(7);
`;
    const curlBin = path.join(binDir, 'curl');
    fs.writeFileSync(curlBin, stubCurlScript, { mode: 0o755 });

    return await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [OPEN_ACCOUNT_SCRIPT], {
            env: {
                ...process.env,
                V_EMAIL: email,
                CAMOUFOX_FARM_STATE_DIR: stateDir,
                CAMOUFOX_PROFILES_DIR: profilesDir,
                GMAIL_CREATOR_STATE_DIR: creatorStateDir,
                PHONE_EDGE_BASE: edgeBaseUrl,
                PATH: `${binDir}:${process.env.PATH || ''}`,
                ...extraEnv
            },
            stdio: ['ignore', 'pipe', 'pipe']
        });
        let stdout = '';
        let stderr = '';
        const timer = setTimeout(() => {
            try { child.kill('SIGKILL'); } catch { /* ignore */ }
            reject(new Error(`open-account.mjs timed out:\nstdout=${stdout}\nstderr=${stderr}`));
        }, 15_000);
        child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
        child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
        child.on('error', (err) => {
            clearTimeout(timer);
            reject(err);
        });
        child.on('close', (code) => {
            clearTimeout(timer);
            const curlCalls = readJsonl(curlLogPath);
            resolve({ code, stdout, stderr, curlCalls });
        });
    });
}

test('open-account.mjs detects manual proxy, bypasses phone-edge completely, fails closed when manual proxy is unreachable or cross-city without allowDynamicIp, and never falls back to scanner+ tunnels', async () => {
    const tmp = makeTempDir('open-acct-manual-proxy-');
    const edgeRequests = [];
    const edgeServer = http.createServer((req, res) => {
        edgeRequests.push({ method: req.method, url: req.url });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
            items: [{
                sn: 'F2OLD0001',
                status: 'running',
                device_online: true,
                scanner_entry: 'socks5://scanner+F2OLD0001:pw@127.0.0.1:11001'
            }]
        }));
    });
    await new Promise((resolve) => edgeServer.listen(0, '127.0.0.1', resolve));
    const edgePort = edgeServer.address().port;
    const edgeBaseUrl = `http://127.0.0.1:${edgePort}`;

    try {
        const fx = createLocalFixture(tmp);
        const creatorStateDir = path.join(tmp, 'creator-state');
        fs.mkdirSync(creatorStateDir, { recursive: true, mode: 0o700 });

        const store = createAccountManagerStore({
            getProfilesDir: () => fx.profilesDir,
            getStateDir: () => fx.appStateDir,
            env: { CAMOUFOX_FARM_STATE_DIR: fx.stateDir },
            disableDevFallback: true
        });
        const { registry } = createPluginHarness({
            store,
            profilesDir: fx.profilesDir,
            stateDir: fx.appStateDir,
            mode: 'local'
        });

        // Save manual proxy (allowDynamicIp: false)
        await registry.dispatch('accounts_set_proxy', {
            email: fx.email,
            proxy: {
                kind: 'socks5',
                host: '198.51.100.10',
                port: 10800,
                username: 'manual_user',
                password: 'manual_pass!@#'
            },
            label: 'US-Manual-Strict',
            allowDynamicIp: false,
            probed: {
                ip: '198.51.100.55',
                country: 'US',
                city: 'Los Angeles',
                org: 'AS64512 LA Residential'
            }
        });

        // Case 1: Manual proxy is unreachable -> MUST exit 1 fail-closed and NEVER query phone-edge!
        const deadRun = await runOpenAccountSubprocess({
            email: fx.email,
            stateDir: fx.stateDir,
            profilesDir: fx.profilesDir,
            creatorStateDir,
            edgeBaseUrl,
            curlBehavior: { unreachable: true }
        });
        assert.equal(deadRun.code, 1, `Expected exit 1 when manual proxy is unreachable, got ${deadRun.code}:\n${deadRun.stdout}\n${deadRun.stderr}`);
        assert.match(deadRun.stdout, /手动配置的代理当前不可达|绝不回退手机隧道/);
        assert.equal(edgeRequests.length, 0, 'open-account.mjs MUST NOT query phone-edge HTTP server');
        assert.equal(
            deadRun.curlCalls.some((args) => args.some((a) => String(a).includes('/api/v1/frontend/tunnels'))),
            false,
            'open-account.mjs MUST NOT curl /api/v1/frontend/tunnels when manual proxy is configured'
        );
        assert.equal(
            deadRun.curlCalls.some((args) => args.some((a) => String(a).includes('socks5h://198.51.100.10:10800'))),
            true,
            'open-account.mjs MUST probe through socks5h://host:port for remote DNS resolution'
        );
        assert.equal(
            deadRun.curlCalls.some((args) => {
                const uIdx = args.indexOf('-U');
                return uIdx >= 0 && args[uIdx + 1] === 'manual_user:manual_pass!@#';
            }),
            true,
            'open-account.mjs MUST pass proxy credentials via -U user:pass safely without URL encoding corruption'
        );

        // Case 2: Manual proxy reachable, but exit IP moved to a different city/country while allowDynamicIp=false -> MUST exit 3 fail-closed!
        const crossCityRun = await runOpenAccountSubprocess({
            email: fx.email,
            stateDir: fx.stateDir,
            profilesDir: fx.profilesDir,
            creatorStateDir,
            edgeBaseUrl,
            curlBehavior: {
                exitIp: '203.0.113.199',
                geoByIp: {
                    '198.51.100.55': { org: 'AS64512 LA Residential', city: 'Los Angeles', region: 'California', country: 'US' },
                    '203.0.113.199': { org: 'AS64513 Tokyo Fiber', city: 'Tokyo', region: 'Tokyo', country: 'JP' }
                }
            }
        });
        assert.equal(crossCityRun.code, 3, `Expected exit 3 on cross-city change without allowDynamicIp, got ${crossCityRun.code}:\n${crossCityRun.stdout}\n${crossCityRun.stderr}`);
        assert.equal(edgeRequests.length, 0);
        assert.equal(
            crossCityRun.curlCalls.some((args) => args.some((a) => String(a).includes('/api/v1/frontend/tunnels'))),
            false
        );

        // Case 3: Enable allowDynamicIp: true, place active lease lock on target profile so no real browser opens,
        // and verify open-account.mjs accepts the dynamic IP override and writes exit-override to ledger without touching phone-edge!
        await registry.dispatch('accounts_set_proxy', {
            email: fx.email,
            proxy: {
                kind: 'socks5',
                host: '198.51.100.10',
                port: 10800,
                username: 'manual_user',
                password: 'manual_pass!@#'
            },
            label: 'US-Manual-Dynamic',
            allowDynamicIp: true,
            probed: {
                ip: '198.51.100.55',
                country: 'US',
                city: 'Los Angeles',
                org: 'AS64512 LA Residential'
            }
        });

        const leaseDir = path.join(fx.profilesDir, '.camoufox-leases~', fx.claimedNativeId);
        fs.mkdirSync(leaseDir, { recursive: true, mode: 0o700 });
        fs.writeFileSync(path.join(leaseDir, `${process.pid}-test-gate.lock`), 'gate\n', { mode: 0o600 });
        try {
            const dynRun = await runOpenAccountSubprocess({
                email: fx.email,
                stateDir: fx.stateDir,
                profilesDir: fx.profilesDir,
                creatorStateDir,
                edgeBaseUrl,
                curlBehavior: {
                    exitIp: '203.0.113.199',
                    geoByIp: {
                        '198.51.100.55': { org: 'AS64512 LA Residential', city: 'Los Angeles', region: 'California', country: 'US' },
                        '203.0.113.199': { org: 'AS64513 Tokyo Fiber', city: 'Tokyo', region: 'Tokyo', country: 'JP' }
                    }
                }
            });
            assert.equal(edgeRequests.length, 0);
            assert.equal(
                dynRun.curlCalls.some((args) => args.some((a) => String(a).includes('/api/v1/frontend/tunnels'))),
                false
            );
            const ledgerRows = readJsonl(path.join(fx.stateDir, 'accounts-qr.jsonl'));
            const overrideRow = ledgerRows.find((r) => r.event === 'exit-override' && r.exitIp === '203.0.113.199');
            assert.ok(overrideRow, `Expected exit-override ledger row when allowDynamicIp=true, stdout:\n${dynRun.stdout}`);
        } finally {
            fs.rmSync(leaseDir, { recursive: true, force: true });
        }
    } finally {
        await new Promise((resolve) => edgeServer.close(resolve));
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('createEdgeClient cascades 18083 -> 18081 -> 18080 on connection failure when baseUrl and PHONE_EDGE_BASE are unset, caches active port, and never cascades when explicit baseUrl or PHONE_EDGE_BASE is set', async () => {
    assert.deepEqual(EDGE_LOOPBACK_CANDIDATES, [
        'http://127.0.0.1:18083',
        'http://127.0.0.1:18081',
        'http://127.0.0.1:18080'
    ]);

    const prevEnvBase = process.env.PHONE_EDGE_BASE;
    const tmp = makeTempDir('edge-loopback-cascade-');
    try {
        delete process.env.PHONE_EDGE_BASE;
        const tokenFile = path.join(tmp, 'edge.token');

        function makeJsonResponse(status, payload, headers = {}) {
            const text = typeof payload === 'string' ? payload : JSON.stringify(payload);
            return {
                ok: status >= 200 && status < 300,
                status,
                statusText: status === 200 ? 'OK' : 'Error',
                headers: {
                    get(name) {
                        const lower = String(name || '').toLowerCase();
                        for (const [k, v] of Object.entries(headers)) {
                            if (k.toLowerCase() === lower) return v;
                        }
                        return null;
                    }
                },
                text: async () => text
            };
        }

        // 1. Default loopback cascade 18083 -> 18081 -> 18080 on rawRequest, then caches 18080 for subsequent calls
        const hitUrls = [];
        const client18080 = createEdgeClient({
            username: 'owner',
            password: 'secret',
            tokenFile,
            fetchImpl: async (url) => {
                hitUrls.push(url);
                if (url.startsWith('http://127.0.0.1:18083') || url.startsWith('http://127.0.0.1:18081')) {
                    throw new TypeError('fetch failed');
                }
                if (url === 'http://127.0.0.1:18080/api/v1/frontend/auth/login') {
                    return makeJsonResponse(200, { token: 'tok-18080', user: { username: 'owner' } });
                }
                if (url.startsWith('http://127.0.0.1:18080/api/v1/frontend/tunnels')) {
                    return makeJsonResponse(200, {
                        total_count: 1,
                        items: [{
                            sn: 'DX3ZK2QEHG07',
                            status: 'running',
                            relay_ok: true,
                            scanner_entry: 'socks5h://scanner+DX3ZK2QEHG07:pw@relay.cnetios.cc:11001'
                        }]
                    });
                }
                return makeJsonResponse(404, {});
            }
        });
        assert.equal(client18080.baseUrl, 'http://127.0.0.1:18083');
        const loginRes = await client18080.login();
        assert.equal(loginRes.token, 'tok-18080');
        assert.equal(client18080.baseUrl, 'http://127.0.0.1:18080');
        assert.deepEqual(hitUrls, [
            'http://127.0.0.1:18083/api/v1/frontend/auth/login',
            'http://127.0.0.1:18081/api/v1/frontend/auth/login',
            'http://127.0.0.1:18080/api/v1/frontend/auth/login'
        ]);

        // Subsequent call starts directly on cached 18080 without re-probing dead 18083/18081
        hitUrls.length = 0;
        const tunnelsRes = await client18080.tunnels({ limit: 5 });
        assert.equal(tunnelsRes.total, 1);
        assert.deepEqual(hitUrls, ['http://127.0.0.1:18080/api/v1/frontend/tunnels?limit=5']);

        // 2. health() also cascades 18083 -> 18081 and caches resolvedBaseUrl
        const healthHits = [];
        const client18081 = createEdgeClient({
            tokenFile,
            fetchImpl: async (url) => {
                healthHits.push(url);
                if (url.startsWith('http://127.0.0.1:18083')) {
                    throw new TypeError('connect ECONNREFUSED 127.0.0.1:18083');
                }
                return makeJsonResponse(200, 'ok');
            }
        });
        const healthOk = await client18081.health();
        assert.equal(healthOk.ok, true);
        assert.equal(client18081.baseUrl, 'http://127.0.0.1:18081');
        assert.deepEqual(healthHits, [
            'http://127.0.0.1:18083/healthz',
            'http://127.0.0.1:18081/healthz'
        ]);

        // 3. All 3 loopback candidates unreachable -> reports 127.0.0.1:18083 / 18081 / 18080
        const deadHits = [];
        const allDeadClient = createEdgeClient({
            username: 'u',
            password: 'p',
            tokenFile,
            fetchImpl: async (url) => {
                deadHits.push(url);
                throw new TypeError('fetch failed');
            }
        });
        const deadHealth = await allDeadClient.health();
        assert.equal(deadHealth.ok, false);
        assert.match(deadHealth.error || '', /127\.0\.0\.1:18083 \/ 18081 \/ 18080/);
        assert.deepEqual(deadHits, [
            'http://127.0.0.1:18083/healthz',
            'http://127.0.0.1:18081/healthz',
            'http://127.0.0.1:18080/healthz'
        ]);

        deadHits.length = 0;
        await assert.rejects(
            () => allDeadClient.login(),
            (err) => {
                assert.ok(err instanceof EdgeApiError);
                assert.equal(err.code, 'edge_unreachable');
                assert.match(err.message, /127\.0\.0\.1:18083 \/ 18081 \/ 18080/);
                return true;
            }
        );
        assert.deepEqual(deadHits, [
            'http://127.0.0.1:18083/api/v1/frontend/auth/login',
            'http://127.0.0.1:18081/api/v1/frontend/auth/login',
            'http://127.0.0.1:18080/api/v1/frontend/auth/login'
        ]);

        // 4. Explicit baseUrl MUST NOT cascade to 18083 / 18081 / 18080
        const explicitOptionHits = [];
        const explicitOptionClient = createEdgeClient({
            baseUrl: 'http://127.0.0.1:19999',
            username: 'u',
            password: 'p',
            tokenFile,
            fetchImpl: async (url) => {
                explicitOptionHits.push(url);
                throw new TypeError('connect ECONNREFUSED 127.0.0.1:19999');
            }
        });
        const explicitHealth = await explicitOptionClient.health();
        assert.equal(explicitHealth.ok, false);
        assert.deepEqual(explicitOptionHits, ['http://127.0.0.1:19999/healthz']);

        explicitOptionHits.length = 0;
        await assert.rejects(
            () => explicitOptionClient.login(),
            (err) => err instanceof EdgeApiError && err.code === 'edge_unreachable'
        );
        assert.deepEqual(explicitOptionHits, ['http://127.0.0.1:19999/api/v1/frontend/auth/login']);

        // 5. Explicit PHONE_EDGE_BASE env var MUST NOT cascade either
        process.env.PHONE_EDGE_BASE = 'http://127.0.0.1:19998';
        const explicitEnvHits = [];
        const explicitEnvClient = createEdgeClient({
            username: 'u',
            password: 'p',
            tokenFile,
            fetchImpl: async (url) => {
                explicitEnvHits.push(url);
                throw new TypeError('connect ECONNREFUSED 127.0.0.1:19998');
            }
        });
        await assert.rejects(
            () => explicitEnvClient.login(),
            (err) => err instanceof EdgeApiError && err.code === 'edge_unreachable'
        );
        assert.deepEqual(explicitEnvHits, ['http://127.0.0.1:19998/api/v1/frontend/auth/login']);
    } finally {
        if (prevEnvBase === undefined) delete process.env.PHONE_EDGE_BASE;
        else process.env.PHONE_EDGE_BASE = prevEnvBase;
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('exit.kind classification distinguishes phone_tunnel (scanner+DX3ZK2QEHG07 / DX3ZK2QEHG07 / relay.cnetios.cc) vs custom_proxy vs unbound across helper and RPC round-trips', async () => {
    // 1. Direct classifyAccountExitKind unit assertions
    assert.equal(classifyAccountExitKind({}), 'unbound');
    assert.equal(classifyAccountExitKind({ exitSn: '-', exitIp: '-' }), 'unbound');

    // Phone tunnel signatures
    assert.equal(
        classifyAccountExitKind({
            proxyUsername: 'scanner+DX3ZK2QEHG07',
            proxyServer: 'socks5://10.10.0.1:11001'
        }),
        'phone_tunnel'
    );
    assert.equal(
        classifyAccountExitKind({
            exitSn: 'DX3ZK2QEHG07',
            exitIp: '103.60.170.2'
        }),
        'phone_tunnel'
    );
    assert.equal(
        classifyAccountExitKind({
            exitSn: 'scanner+DX3ZK2QEHG07'
        }),
        'phone_tunnel'
    );
    assert.equal(
        classifyAccountExitKind({
            proxyServer: 'socks5://relay.cnetios.cc:11001'
        }),
        'phone_tunnel'
    );
    assert.equal(
        classifyAccountExitKind({
            exitSn: 'relay.cnetios.cc:11001'
        }),
        'phone_tunnel'
    );

    // Custom proxy signatures & manual overrides
    assert.equal(
        classifyAccountExitKind({
            exitSn: 'DX3ZK2QEHG07',
            proxyManual: true,
            proxyServer: 'socks5://198.51.100.10:10800'
        }),
        'custom_proxy'
    );
    assert.equal(
        classifyAccountExitKind({
            exitSn: 'DX3ZK2QEHG07',
            hasManualFile: true
        }),
        'custom_proxy'
    );
    assert.equal(
        classifyAccountExitKind({
            exitSn: 'US-Static-LA-01',
            ledgerManual: true
        }),
        'custom_proxy'
    );
    assert.equal(
        classifyAccountExitKind({
            exitSn: 'socks5-198.51.100.55',
            exitIp: '198.51.100.55'
        }),
        'custom_proxy'
    );
    assert.equal(
        classifyAccountExitKind({
            proxyServer: 'socks5://198.51.100.10:10800',
            proxyUsername: 'res_user_01'
        }),
        'custom_proxy'
    );

    // 2. End-to-end RPC classification: DX3ZK2QEHG07 + relay.cnetios.cc -> custom_proxy -> source:'tunnel' reset
    const tmp = makeTempDir('acct-exit-kind-');
    try {
        const fx = createLocalFixture(tmp);
        const phEmail = 'ph.tunnel@example.test';
        const phAcctId = profileIdForAccount(phEmail);
        const phDir = path.join(fx.profilesDir, phAcctId);
        fs.mkdirSync(phDir, { recursive: true, mode: 0o700 });

        fs.appendFileSync(
            path.join(fx.stateDir, 'accounts-2fa.jsonl'),
            JSON.stringify({
                email: phEmail,
                password: 'PhPassword!123',
                totpSecret: 'JBSWY3DPEHPK3PXP',
                exit: 'DX3ZK2QEHG07',
                createdAt: '2026-12-15T01:00:00.000Z'
            }) + '\n'
        );
        fs.appendFileSync(
            path.join(fx.stateDir, 'accounts-qr.jsonl'),
            JSON.stringify({
                ts: '2026-12-15T02:00:00.000Z',
                email: phEmail,
                stage: 'final',
                gmailOk: true,
                exit: 'DX3ZK2QEHG07',
                exitIp: '103.60.170.2',
                exitOrg: 'AS4775 Globe Telecoms',
                exitCity: 'Imus',
                exitCountry: 'PH'
            }) + '\n'
        );
        fs.writeFileSync(
            path.join(phDir, 'profile.json'),
            JSON.stringify(
                buildFrozenProfileSpec({
                    acctId: phAcctId,
                    proxy: {
                        server: 'socks5://relay.cnetios.cc:11001',
                        username: 'scanner+DX3ZK2QEHG07',
                        password: 'ph-tunnel-secret'
                    }
                }),
                null,
                2
            ) + '\n',
            { mode: 0o600 }
        );

        const store = createAccountManagerStore({
            getProfilesDir: () => fx.profilesDir,
            getStateDir: () => fx.appStateDir,
            env: { CAMOUFOX_FARM_STATE_DIR: fx.stateDir },
            disableDevFallback: true
        });
        const { registry } = createPluginHarness({
            store,
            profilesDir: fx.profilesDir,
            stateDir: fx.appStateDir,
            mode: 'local'
        });

        // Initial: phone_tunnel
        const initialList = await registry.dispatch('accounts_list', { forceRefresh: true });
        const initialItem = initialList.items.find((x) => x.email === phEmail);
        assert.ok(initialItem);
        assert.equal(initialItem.exit.sn, 'DX3ZK2QEHG07');
        assert.equal(initialItem.exit.kind, 'phone_tunnel');
        assert.equal(initialItem.exit.isPhoneTunnel, true);
        assert.equal(initialItem.exit.isCustomProxy, false);

        const initialPx = await registry.dispatch('accounts_profile_proxy', { email: phEmail });
        assert.equal(initialPx.ok, true);
        assert.equal(initialPx.proxy.host, 'relay.cnetios.cc');
        assert.equal(initialPx.proxy.username, 'scanner+DX3ZK2QEHG07');
        assert.equal(initialPx.proxy.isPhoneTunnel, true);

        // Switch to manual custom proxy -> custom_proxy
        const manualRes = await registry.dispatch('accounts_set_proxy', {
            email: phEmail,
            source: 'manual',
            proxy: {
                kind: 'socks5',
                host: '203.0.113.50',
                port: 1080,
                username: 'ph_static_user',
                password: 'ph_static_pass'
            },
            label: 'PH-Static-Manila',
            probed: {
                ip: '203.0.113.55',
                country: 'PH',
                city: 'Manila',
                org: 'AS9299 PLDT'
            }
        });
        assert.equal(manualRes.exit.kind, 'custom_proxy');
        assert.equal(manualRes.exit.isCustomProxy, true);
        assert.equal(manualRes.exit.isPhoneTunnel, false);

        const afterManualList = await registry.dispatch('accounts_list', { forceRefresh: true });
        const afterManualItem = afterManualList.items.find((x) => x.email === phEmail);
        assert.equal(afterManualItem.exit.kind, 'custom_proxy');
        assert.equal(afterManualItem.exit.isCustomProxy, true);
        assert.equal(afterManualItem.exit.isPhoneTunnel, false);

        const afterManualPx = await registry.dispatch('accounts_profile_proxy', { email: phEmail });
        assert.equal(afterManualPx.proxy.manual, true);
        assert.equal(afterManualPx.proxy.isPhoneTunnel, false);

        // Reset back to phone tunnel via source: 'tunnel' -> phone_tunnel
        const resetRes = await registry.dispatch('accounts_set_proxy', {
            email: phEmail,
            source: 'tunnel',
            mode: 'clear_manual',
            tunnelSn: 'DX3ZK2QEHG07',
            proxy: {
                kind: 'socks5',
                host: 'relay.cnetios.cc',
                port: 11001,
                username: 'scanner+DX3ZK2QEHG07',
                password: 'ph-tunnel-secret'
            },
            probed: {
                ip: '103.60.170.2',
                country: 'PH',
                city: 'Imus',
                org: 'AS4775 Globe Telecoms'
            }
        });
        assert.equal(resetRes.exit.kind, 'phone_tunnel');
        assert.equal(resetRes.exit.isPhoneTunnel, true);
        assert.equal(resetRes.exit.isCustomProxy, false);

        const afterResetList = await registry.dispatch('accounts_list', { forceRefresh: true });
        const afterResetItem = afterResetList.items.find((x) => x.email === phEmail);
        assert.equal(afterResetItem.exit.sn, 'DX3ZK2QEHG07');
        assert.equal(afterResetItem.exit.kind, 'phone_tunnel');
        assert.equal(afterResetItem.exit.isPhoneTunnel, true);
        assert.equal(afterResetItem.exit.isCustomProxy, false);

        const afterResetPx = await registry.dispatch('accounts_profile_proxy', { email: phEmail });
        assert.equal(afterResetPx.proxy.isPhoneTunnel, true);
        assert.equal(Boolean(afterResetPx.proxy.manual), false);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
