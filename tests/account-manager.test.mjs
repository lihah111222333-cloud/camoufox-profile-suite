// SPDX-License-Identifier: AGPL-3.0-or-later
// Isolated tests for Account Manager Phase 1 & Phase 2 (synthetic fixtures only).

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
    createAccountManagerStore,
    profileIdForAccount,
    resolveFarmPaths,
    scanProfilesDirectory,
    selectPrimaryDevice,
    stripLedgerSecrets
} from '../fingerprint/desktop/account-manager-store.mjs';
import {
    buildAccountBrowserEnv,
    createAccountOpsRunner,
    DEFAULT_STOP_WAIT_MS,
    ENV_WHITELIST,
    PRE_RESTART_STATUS_LABEL,
    prepareDeviceLogFile,
    redactLogLine,
    resolveHoldQuitPath
} from '../fingerprint/desktop/account-ops-runner.mjs';
import { listNativeProfiles } from '../farm/core/account-profile.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const CRED_MOD_PATH = path.join(REPO_ROOT, 'farm', 'core', 'credentials.mjs');
const SERVER_PATH = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs');

function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeJsonl(filePath, rows) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(
        filePath,
        rows.map((r) => JSON.stringify(r)).join('\n') + '\n',
        { mode: 0o600 }
    );
}

function createSyntheticFarm(baseDir) {
    const farmRoot = path.join(baseDir, 'farm');
    const stateDir = path.join(farmRoot, 'state');
    const coreDir = path.join(farmRoot, 'core');
    const profilesDir = path.join(baseDir, 'profiles');
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(coreDir, { recursive: true });
    fs.mkdirSync(profilesDir, { recursive: true });
    // Symlink real credentials.mjs so store always loads through farm/core/credentials.mjs
    fs.symlinkSync(CRED_MOD_PATH, path.join(coreDir, 'credentials.mjs'));

    const sentinels = {
        alphaPass: 'SynAlphaPass!901',
        alphaTotp: 'JBSWY3DPEHPK3PXP',
        alphaOtpUri: 'otpauth://totp/Google:alpha@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Google',
        alphaRt: '1//0gSyntheticRefreshTokenAlpha99999999',
        alphaAt: 'ya29.SyntheticAccessTokenAlpha99999999',
        alphaId: 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SyntheticSigAlpha99',
        betaLegacyPass: 'LegacyLedgerPass!888',
        betaLegacyTotp: 'MZXW6YTBOI======',
        betaLegacyOtp: 'otpauth://totp/Google:beta@example.test?secret=MZXW6YTBOI======',
        betaLegacyTok: 'tok_legacy_should_be_stripped_777',
        gammaPass: 'SynGammaPass!303'
    };

    // Multi-row accounts-2fa.jsonl: row 1 has password + totpSecret, row 2 has empty password/totpSecret
    writeJsonl(path.join(stateDir, 'accounts-2fa.jsonl'), [
        {
            email: 'Alpha@Example.Test',
            password: sentinels.alphaPass,
            totpSecret: sentinels.alphaTotp,
            otpauthUri: sentinels.alphaOtpUri,
            exit: 'SNALPHA01',
            createdAt: '2026-12-10T01:00:00.000Z',
            at: '2026-12-10T01:00:00.000Z'
        },
        {
            email: 'alpha@example.test',
            password: '',
            totpSecret: '',
            exit: 'SNALPHA02',
            at: '2026-12-11T02:00:00.000Z'
        },
        {
            email: 'gamma@example.test',
            password: sentinels.gammaPass,
            totpSecret: '',
            createdAt: '2026-12-11T05:00:00.000Z'
        }
    ]);

    // accounts-qr.jsonl with legacy plaintext secrets that MUST be stripped
    writeJsonl(path.join(stateDir, 'accounts-qr.jsonl'), [
        {
            email: 'alpha@example.test',
            stage: 'ready',
            gmailOk: true,
            exit: 'SNALPHA02',
            exitIp: '203.0.113.10',
            exitOrg: 'AS64500 TestCarrier',
            exitCity: 'Hanoi',
            recoveryPhone: '+84900000001',
            cooldownUntil: new Date(Date.now() + 3600_000).toISOString(),
            risk: 'recaptcha-seen',
            ts: '2026-12-12T10:00:00.000Z'
        },
        {
            email: 'beta@example.test',
            stage: 'legacy-only',
            password: sentinels.betaLegacyPass,
            totpSecret: sentinels.betaLegacyTotp,
            otpauthUri: sentinels.betaLegacyOtp,
            token: sentinels.betaLegacyTok,
            exit: 'SNBETA01',
            ts: '2026-12-12T09:00:00.000Z'
        }
    ]);

    writeJsonl(path.join(stateDir, 'antigravity-tokens.jsonl'), [
        {
            email: 'alpha@example.test',
            refresh_token: sentinels.alphaRt,
            access_token: sentinels.alphaAt,
            id_token: sentinels.alphaId,
            eligibility: 'ready',
            project_id: 'proj-alpha-1',
            validation_required: false,
            models_count: 5,
            exit: 'SNALPHA02',
            ts: '2026-12-12T11:00:00.000Z'
        }
    ]);

    writeJsonl(path.join(stateDir, 'phone-usage.jsonl'), [
        { account: 'beta@example.test', phone: '+84900000002' }
    ]);

    fs.writeFileSync(
        path.join(stateDir, 'tunnel-lost.json'),
        JSON.stringify({ 'beta@example.test': { at: '2026-12-12T12:00:00.000Z' } }),
        { mode: 0o600 }
    );

    return { farmRoot, stateDir, profilesDir, sentinels };
}

test('store merges multi-row credentials without clobbering, strips ledger secrets, and emits zero secrets in list', async () => {
    const tmp = makeTempDir('acct-mgr-store-');
    try {
        const { stateDir, profilesDir, sentinels } = createSyntheticFarm(tmp);
        const appStateDir = path.join(tmp, 'app-state');
        fs.mkdirSync(appStateDir, { recursive: true });

        const stripped = stripLedgerSecrets({
            email: 'beta@example.test',
            stage: 'x',
            password: sentinels.betaLegacyPass,
            totpSecret: sentinels.betaLegacyTotp,
            otpauthUri: sentinels.betaLegacyOtp,
            token: sentinels.betaLegacyTok
        });
        assert.equal(stripped.email, 'beta@example.test');
        assert.equal('password' in stripped, false);
        assert.equal('totpSecret' in stripped, false);
        assert.equal('otpauthUri' in stripped, false);
        assert.equal('token' in stripped, false);

        const store = createAccountManagerStore({
            getProfilesDir: () => profilesDir,
            getStateDir: () => appStateDir,
            env: { CAMOUFOX_FARM_STATE_DIR: stateDir },
            disableDevFallback: true
        });

        const list = await store.listAccounts({ forceRefresh: true });
        assert.equal(list.configured, true);
        assert.equal(list.summary.total, 3);
        assert.equal(list.summary.withPassword, 2);
        assert.equal(list.summary.with2fa, 1);
        assert.equal(list.summary.withRt, 1);
        assert.equal(list.summary.tunnelLost, 1);

        // Zero secrets anywhere in serialized list output
        const serialized = JSON.stringify(list);
        for (const [label, secretVal] of Object.entries(sentinels)) {
            assert.equal(
                serialized.includes(secretVal),
                false,
                `accounts_list leaked sentinel ${label}`
            );
        }

        const alpha = list.items.find((x) => x.email === 'alpha@example.test');
        assert.ok(alpha);
        assert.equal(alpha.hasPassword, true);
        assert.equal(alpha.has2fa, true);
        assert.equal(alpha.hasRt, true);
        assert.equal(alpha.eligibility, 'ready');
        assert.equal(alpha.modelsCount, 5);
        assert.equal(alpha.exit.sn, 'SNALPHA02');
        assert.equal(alpha.inCooldown, true);
        assert.equal(alpha.requiresLaunchConfirm, true);
        assert.equal(alpha.canLaunch, true);
        assert.equal(alpha.createdAt, '2026-12-10T01:00:00.000Z');
        assert.equal(alpha.used, false);

        // Beta only had legacy ledger secrets: MUST NOT be treated as having credentials
        const beta = list.items.find((x) => x.email === 'beta@example.test');
        assert.ok(beta);
        assert.equal(beta.hasPassword, false);
        assert.equal(beta.has2fa, false);
        assert.equal(beta.exit.tunnelLost, true);
        assert.equal(beta.recoveryPhone, '+84900000002');
        assert.equal(beta.canLaunch, false);
        assert.ok(beta.launchDisabledReason);
        assert.equal(beta.createdAt, '2026-12-12T09:00:00.000Z');

        // Gamma has password only, no 2FA, no device -> launch disabled
        const gamma = list.items.find((x) => x.email === 'gamma@example.test');
        assert.ok(gamma);
        assert.equal(gamma.hasPassword, true);
        assert.equal(gamma.has2fa, false);
        assert.equal(gamma.canLaunch, false);

        // Reveal uses credentials.mjs (later empty row does NOT overwrite earlier password)
        const pw = await store.revealSecret({ email: 'alpha@example.test', field: 'password', confirm: true });
        assert.equal(pw.value, sentinels.alphaPass);
        const totp = await store.revealSecret({ email: 'alpha@example.test', field: 'totp_code', confirm: true });
        assert.match(totp.value, /^\d{6}$/);
        assert.ok(totp.secondsRemaining >= 1 && totp.secondsRemaining <= 30);
        const rt = await store.revealSecret({ email: 'alpha@example.test', field: 'refresh_token', confirm: true });
        assert.equal(rt.value, sentinels.alphaRt);

        // Beta cannot reveal legacy ledger secrets
        await assert.rejects(
            () => store.revealSecret({ email: 'beta@example.test', field: 'password', confirm: true }),
            (err) => err?.code === 'CRED_NOT_FOUND'
        );

        // Marked-as-used is persisted outside the account ledger and survives list refresh.
        const marked = await store.setUsed({ email: 'alpha@example.test', used: true });
        assert.equal(marked.used, true);
        assert.ok(marked.usedAt);
        const marksFile = path.join(appStateDir, 'account-manager-marks.json');
        assert.equal(fs.existsSync(marksFile), true);
        assert.equal(fs.statSync(marksFile).mode & 0o777, 0o600);
        const markedList = await store.listAccounts({ forceRefresh: true });
        assert.equal(markedList.items.find((x) => x.email === 'alpha@example.test').used, true);
        const unmarked = await store.setUsed({ email: 'alpha@example.test', used: false });
        assert.equal(unmarked.used, false);
        const unmarkedList = await store.listAccounts({ forceRefresh: true });
        assert.equal(unmarkedList.items.find((x) => x.email === 'alpha@example.test').used, false);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('farm path resolution priority and unconfigured guide', () => {
    const tmp = makeTempDir('acct-mgr-paths-');
    try {
        const dirA = path.join(tmp, 'a', 'state');
        const dirBRoot = path.join(tmp, 'b');
        const dirBState = path.join(dirBRoot, 'state');
        const dirCRoot = path.join(tmp, 'c');
        const dirCState = path.join(dirCRoot, 'state');
        fs.mkdirSync(dirA, { recursive: true });
        fs.mkdirSync(dirBState, { recursive: true });
        fs.mkdirSync(dirCState, { recursive: true });

        // 1) CAMOUFOX_FARM_STATE_DIR wins over everything
        const r1 = resolveFarmPaths({
            env: { CAMOUFOX_FARM_STATE_DIR: dirA, CAMOUFOX_FARM_ROOT: dirBRoot },
            uiPrefs: { farmRootPath: dirCRoot },
            disableDevFallback: true
        });
        assert.equal(r1.configured, true);
        assert.equal(r1.farmStateDir, dirA);
        assert.equal(r1.source, 'env:CAMOUFOX_FARM_STATE_DIR');

        // 2) CAMOUFOX_FARM_ROOT/state wins over uiPrefs.farmRootPath
        const r2 = resolveFarmPaths({
            env: { CAMOUFOX_FARM_ROOT: dirBRoot },
            uiPrefs: { farmRootPath: dirCRoot },
            disableDevFallback: true
        });
        assert.equal(r2.configured, true);
        assert.equal(r2.farmStateDir, dirBState);
        assert.equal(r2.source, 'env:CAMOUFOX_FARM_ROOT');

        // 3) uiPrefs.farmRootPath
        const r3 = resolveFarmPaths({
            env: {},
            uiPrefs: { farmRootPath: dirCRoot },
            disableDevFallback: true
        });
        assert.equal(r3.configured, true);
        assert.equal(r3.farmStateDir, dirCState);
        assert.equal(r3.source, 'uiPrefs.farmRootPath');

        // 4) Unconfigured returns configured: false with guide and does not throw
        const r4 = resolveFarmPaths({
            env: {},
            uiPrefs: {},
            disableDevFallback: true
        });
        assert.equal(r4.configured, false);
        assert.ok(r4.guide && r4.guide.length > 0);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('device selection order matches farm/core/account-profile.mjs openAccountBrowser', () => {
    const tmp = makeTempDir('acct-mgr-dev-');
    try {
        const profilesDir = path.join(tmp, 'profiles');
        fs.mkdirSync(profilesDir, { recursive: true });

        const email = 'device-order@example.test';
        const acctId = profileIdForAccount(email);

        // Dir 1: earliest createdAt, but empty storage-state (<= 100 bytes)
        const d1 = path.join(profilesDir, 'profile-earliest-empty');
        fs.mkdirSync(d1, { recursive: true });
        fs.writeFileSync(path.join(d1, 'profile.json'), JSON.stringify({ title: acctId, createdAt: '2026-12-01T00:00:00.000Z' }));
        fs.writeFileSync(path.join(d1, 'storage-state.json'), '{"cookies":[]}');

        // Dir 2: second earliest createdAt, WITH > 100 bytes storage-state -> MUST WIN!
        const d2 = path.join(profilesDir, 'profile-second-with-state');
        fs.mkdirSync(d2, { recursive: true });
        fs.writeFileSync(path.join(d2, 'profile.json'), JSON.stringify({ title: acctId, createdAt: '2026-12-02T00:00:00.000Z' }));
        fs.writeFileSync(
            path.join(d2, 'storage-state.json'),
            JSON.stringify({
                cookies: [
                    { name: 'SID', value: 'x' },
                    { name: 'HSID', value: 'x' },
                    { name: 'SSID', value: 'x' },
                    { name: 'APISID', value: 'x' },
                    { name: 'SAPISID', value: 'x' },
                    { name: '__Secure-1PSID', value: 'x' },
                    { name: 'OTHER', value: 'padding-to-exceed-100-bytes-easily' }
                ]
            })
        );

        // Dir 3: direct acct-* dir created LATER, also > 100 bytes -> loses to earlier profile-* with state
        const d3 = path.join(profilesDir, acctId);
        fs.mkdirSync(d3, { recursive: true });
        fs.writeFileSync(path.join(d3, 'profile.json'), JSON.stringify({ title: acctId, createdAt: '2026-12-05T00:00:00.000Z' }));
        fs.writeFileSync(
            path.join(d3, 'storage-state.json'),
            JSON.stringify({ cookies: [{ name: 'SID', value: 'newer-padding-string-exceeds-100-bytes-xx' }] })
        );

        // Reference openAccountBrowser priority using actual listNativeProfiles
        const refExisting = listNativeProfiles(acctId, { profilesDir });
        const refWithState = refExisting.filter((x) => x.stateBytes > 100);
        const expectedPick = (refWithState[0] || refExisting[0] || { id: acctId }).id;
        assert.equal(expectedPick, 'profile-second-with-state');

        const scan = scanProfilesDirectory(profilesDir);
        const device = selectPrimaryDevice({ acctId, scan, profilesDir });
        assert.equal(device.primaryNativeProfileId, expectedPick);
        assert.equal(device.matchedCount, 3);
        assert.equal(device.hasProfileJson, true);
        assert.equal(device.loginCookieCount, 6);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('runner enforces live lease 409, hold_quit cleanup/refusal, env hygiene, log redaction, and stop order without SIGKILL', async () => {
    const tmp = makeTempDir('acct-mgr-runner-');
    try {
        const profilesDir = path.join(tmp, 'profiles');
        const stateDir = path.join(tmp, 'app-state');
        const quitDir = path.join(tmp, 'quit');
        fs.mkdirSync(profilesDir, { recursive: true });
        fs.mkdirSync(stateDir, { recursive: true });
        fs.mkdirSync(quitDir, { recursive: true });

        // Verify default stop wait is >= 15s and source never sends SIGKILL
        assert.ok(DEFAULT_STOP_WAIT_MS >= 15_000);
        const runnerSrc = fs.readFileSync(
            path.join(REPO_ROOT, 'fingerprint', 'desktop', 'account-ops-runner.mjs'),
            'utf8'
        );
        assert.equal(/\.kill\(\s*['"]SIGKILL['"]\s*\)/.test(runnerSrc), false);
        assert.equal(/process\.kill\([^,]+,\s*['"]SIGKILL['"]\s*\)/.test(runnerSrc), false);

        // Verify env hygiene
        const env = buildAccountBrowserEnv({
            baseEnv: {
                PATH: '/custom/bin',
                FARM_HEADLESS: '1',
                CAMOUFOX_HEADLESS: 'true',
                V_ALLOW_IP_CHANGE: '1',
                V_PASSWORD: 'should-not-pass'
            },
            email: 'Runner@Example.Test',
            nativeProfileId: 'acct-1234567890ab'
        });
        assert.equal(env.V_EMAIL, 'runner@example.test');
        assert.equal(env.NATIVE_PROFILE_ID, 'acct-1234567890ab');
        assert.equal('FARM_HEADLESS' in env, false);
        assert.equal('CAMOUFOX_HEADLESS' in env, false);
        assert.equal('V_ALLOW_IP_CHANGE' in env, false);
        assert.equal('V_PASSWORD' in env, false);
        assert.ok(env.PATH.split(':').includes('/usr/bin'));
        assert.ok(env.PATH.split(':').includes('/bin'));

        // Verify log redaction
        const redacted = redactLogLine(
            'token=1//0gAbCdEfGhIjKlMnOpQrStUv otpauth://totp/x?secret=ABC password=SecretValue99 ok'
        );
        assert.equal(redacted.includes('0gAbCdEfGhIjKlMnOpQrStUv'), false);
        assert.equal(redacted.includes('otpauth://'), false);
        assert.equal(redacted.includes('SecretValue99'), false);
        assert.ok(redacted.includes('[REDACTED]'));

        // Helper mock script A: watches quit file & prints secret-like lines
        const scriptQuitFile = path.join(tmp, 'mock-open-quitfile.mjs');
        fs.writeFileSync(
            scriptQuitFile,
            `import fs from 'node:fs';
const q = ${JSON.stringify(quitDir)} + '/hold_quit_' + process.env.NATIVE_PROFILE_ID;
if (fs.existsSync(q)) {
  console.error('STALE_QUIT_FILE_PRESENT');
  process.exit(99);
}
console.log('started email=' + process.env.V_EMAIL + ' allow=' + String(process.env.V_ALLOW_IP_CHANGE || 'NONE'));
console.log('leak_test password=DummySecret42 rt=1//0gFakeRefreshTokenForRedactionTest');
setInterval(() => {
  if (fs.existsSync(q)) {
    console.log('graceful exit via quit file');
    process.exit(0);
  }
}, 40);
`
        );

        // Helper mock script B: ignores quit file, exits only on SIGTERM
        const scriptSigterm = path.join(tmp, 'mock-open-sigterm.mjs');
        fs.writeFileSync(
            scriptSigterm,
            `process.on('SIGTERM', () => {
  console.log('graceful exit via SIGTERM');
  process.exit(0);
});
console.log('ignoring quit file');
setInterval(() => {}, 1000);
`
        );

        const deviceA = 'profile-runner-a';
        const runner = createAccountOpsRunner({
            quitDir,
            stopWaitMs: 250,
            sigtermWaitMs: 2000,
            getStateDir: () => stateDir,
            getProfilesDir: () => profilesDir
        });

        // 1) Active lease blocks launch with 409
        const activeLeaseDir = path.join(profilesDir, '.camoufox-leases~', deviceA);
        fs.mkdirSync(activeLeaseDir, { recursive: true });
        fs.writeFileSync(path.join(activeLeaseDir, `${process.pid}-owner`), 'alive');

        await assert.rejects(
            () => runner.runAction({
                email: 'a@example.test',
                action: 'open_browser',
                nativeProfileId: deviceA,
                profilesDir,
                scriptPath: scriptQuitFile
            }),
            (err) => err?.status === 409 && err?.code === 'ACCOUNT_BROWSER_ALREADY_RUNNING'
        );
        fs.rmSync(activeLeaseDir, { recursive: true, force: true });

        // 2) Unremovable quit file (non-empty directory at quit path) refuses launch
        const quitPathA = resolveHoldQuitPath(deviceA, quitDir);
        fs.mkdirSync(quitPathA, { recursive: true });
        fs.writeFileSync(path.join(quitPathA, 'blocker'), 'x');
        await assert.rejects(
            () => runner.runAction({
                email: 'a@example.test',
                action: 'open_browser',
                nativeProfileId: deviceA,
                profilesDir,
                scriptPath: scriptQuitFile
            }),
            (err) => err?.code === 'HOLD_QUIT_FILE_LOCKED'
        );
        fs.rmSync(quitPathA, { recursive: true, force: true });

        // 3) Stale regular quit file is removed before spawn; mutex prevents double start; stop uses hold_quit_file
        fs.writeFileSync(quitPathA, 'stale-quit');
        const startedA = await runner.runAction({
            email: 'a@example.test',
            action: 'open_browser',
            nativeProfileId: deviceA,
            profilesDir,
            scriptPath: scriptQuitFile
        });
        assert.equal(startedA.status, 'running');
        assert.equal(fs.existsSync(quitPathA), false);

        // Mutex rejects duplicate run for same email
        await assert.rejects(
            () => runner.runAction({
                email: 'a@example.test',
                action: 'open_browser',
                nativeProfileId: deviceA,
                profilesDir,
                scriptPath: scriptQuitFile
            }),
            (err) => err?.status === 409 && err?.code === 'ACCOUNT_ACTION_ALREADY_RUNNING'
        );

        await new Promise((r) => setTimeout(r, 150));
        const statusBeforeStop = await runner.getStatus({ jobId: startedA.jobId });
        assert.ok(startedA.logFile.startsWith(path.join(stateDir, 'account-jobs')));
        assert.equal(fs.statSync(startedA.logFile).mode & 0o777, 0o600);
        const joinedLogs = statusBeforeStop.jobs[0].logTail.join('\n');
        assert.equal(joinedLogs.includes('DummySecret42'), false);
        assert.equal(joinedLogs.includes('FakeRefreshTokenForRedactionTest'), false);
        assert.ok(joinedLogs.includes('[REDACTED]'));
        assert.ok(joinedLogs.includes('allow=NONE'));

        const stopA = await runner.stopAction({ jobId: startedA.jobId });
        assert.equal(stopA.ok, true);
        assert.equal(stopA.method, 'hold_quit_file');
        assert.deepEqual(stopA.steps, ['hold_quit_file']);
        assert.equal(fs.existsSync(quitPathA), false);

        // 4) Stop order falls back to SIGTERM after wait when quit file ignored
        const deviceB = 'profile-runner-b';
        const startedB = await runner.runAction({
            email: 'b@example.test',
            action: 'open_browser',
            nativeProfileId: deviceB,
            profilesDir,
            scriptPath: scriptSigterm
        });
        await new Promise((r) => setTimeout(r, 100));
        const stopB = await runner.stopAction({ jobId: startedB.jobId });
        assert.equal(stopB.ok, true);
        assert.equal(stopB.method, 'sigterm');
        assert.deepEqual(stopB.steps, ['hold_quit_file', 'sigterm']);
        assert.ok(stopB.waitedMs >= 200);
        assert.equal(stopB.stillRunning, false);

        // 5) Log file rotation cap (max 3 files per device) & 7-day age pruning
        const jobsDir = path.join(stateDir, 'account-jobs');
        const oldLog = path.join(jobsDir, 'ancient-device.log');
        fs.writeFileSync(oldLog, 'old\n', { mode: 0o600 });
        const eightDaysAgo = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000);
        fs.utimesSync(oldLog, eightDaysAgo, eightDaysAgo);
        for (let runIdx = 1; runIdx <= 5; runIdx += 1) {
            const { logFile, fd } = prepareDeviceLogFile('rot-dev', jobsDir, { maxFilesPerDevice: 3 });
            fs.writeSync(fd, `run-${runIdx}\n`);
            fs.closeSync(fd);
            assert.equal(path.basename(logFile), 'rot-dev.log');
        }
        assert.equal(fs.existsSync(oldLog), false);
        const rotFiles = fs.readdirSync(jobsDir).filter((f) => f.startsWith('rot-dev'));
        assert.equal(rotFiles.length, 3);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('regression 1 & 2: detached child survives parent exit without EPIPE, keeps writing 0600 log, and fresh post-restart runner can inspect logs and stop by email', async () => {
    const tmp = makeTempDir('acct-mgr-epipe-restart-');
    let grandchildPid = null;
    try {
        const stateDir = path.join(tmp, 'app-state');
        const profilesDir = path.join(stateDir, 'profiles');
        const quitDir = path.join(tmp, 'quit');
        fs.mkdirSync(profilesDir, { recursive: true });
        fs.mkdirSync(quitDir, { recursive: true });

        const email = 'survive@example.test';
        const deviceId = 'profile-survive-001';
        const leaseDir = path.join(profilesDir, '.camoufox-leases~', deviceId);

        // Grandchild script simulates open-account.mjs: acquires lease marker, writes stdout/stderr continuously, watches quit file
        const grandchildScript = path.join(tmp, 'grandchild-browser.mjs');
        fs.writeFileSync(
            grandchildScript,
            `import fs from 'node:fs';
import path from 'node:path';
const leaseDir = ${JSON.stringify(leaseDir)};
fs.mkdirSync(leaseDir, { recursive: true });
const marker = path.join(leaseDir, process.pid + '-owner');
fs.writeFileSync(marker, 'alive');
const quitFile = ${JSON.stringify(quitDir)} + '/hold_quit_' + process.env.NATIVE_PROFILE_ID;
let tick = 0;
console.log('grandchild boot pid=' + process.pid + ' password=ShouldBeRedactedInLog');
const iv = setInterval(() => {
  tick += 1;
  console.log('heartbeat tick=' + tick);
  console.error('stderr tick=' + tick);
  if (fs.existsSync(quitFile)) {
    console.log('grandchild clean exit via hold_quit');
    try { fs.rmSync(leaseDir, { recursive: true, force: true }); } catch {}
    clearInterval(iv);
    process.exit(0);
  }
}, 50);
`
        );

        // Intermediate parent process uses createAccountOpsRunner, launches grandchild, prints metadata, then EXITS immediately!
        const parentLauncher = path.join(tmp, 'parent-launcher.mjs');
        const runnerUrl = new URL('../fingerprint/desktop/account-ops-runner.mjs', import.meta.url).href;
        fs.writeFileSync(
            parentLauncher,
            `import { createAccountOpsRunner } from ${JSON.stringify(runnerUrl)};
const runner = createAccountOpsRunner({
  quitDir: ${JSON.stringify(quitDir)},
  getStateDir: () => ${JSON.stringify(stateDir)},
  getProfilesDir: () => ${JSON.stringify(profilesDir)}
});
const res = await runner.runAction({
  email: ${JSON.stringify(email)},
  action: 'open_browser',
  nativeProfileId: ${JSON.stringify(deviceId)},
  profilesDir: ${JSON.stringify(profilesDir)},
  stateDir: ${JSON.stringify(stateDir)},
  scriptPath: ${JSON.stringify(grandchildScript)}
});
process.stdout.write(JSON.stringify(res) + '\\n');
process.exit(0);
`
        );

        const parentOut = await new Promise((resolve, reject) => {
            const p = spawn(process.execPath, [parentLauncher], { cwd: REPO_ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
            let out = '';
            let err = '';
            p.stdout.on('data', (d) => { out += d.toString('utf8'); });
            p.stderr.on('data', (d) => { err += d.toString('utf8'); });
            p.on('exit', (code) => {
                if (code !== 0) reject(new Error(`parent failed (${code}): ${err}`));
                else resolve(out.trim());
            });
        });

        const launched = JSON.parse(parentOut);
        grandchildPid = launched.pid;
        assert.ok(Number.isInteger(grandchildPid) && grandchildPid > 0);
        assert.equal(launched.logFile, path.join(stateDir, 'account-jobs', `${deviceId}.log`));
        assert.equal(launched.logFile.startsWith('/tmp'), false);

        // Wait well after parent exited so grandchild performs many stdout/stderr writes (would crash with EPIPE if piped!)
        await new Promise((r) => setTimeout(r, 450));

        // Verify grandchild is STILL alive and wrote multiple heartbeats after parent exit
        assert.doesNotThrow(() => process.kill(grandchildPid, 0));
        const rawLog = fs.readFileSync(launched.logFile, 'utf8');
        const tickCount = (rawLog.match(/heartbeat tick=/g) || []).length;
        assert.ok(tickCount >= 4, `Expected >= 4 heartbeats after parent exit, got ${tickCount}`);
        assert.equal(fs.statSync(launched.logFile).mode & 0o777, 0o600);

        // Simulate App restart: brand-new runner instance with empty in-memory jobsById
        const restartedRunner = createAccountOpsRunner({
            quitDir,
            stopWaitMs: 2000,
            sigtermWaitMs: 2000,
            getStateDir: () => stateDir,
            getProfilesDir: () => profilesDir,
            resolveAccountDevice: async (e) => (e === email ? { primaryNativeProfileId: deviceId } : null),
            listActiveLeasedAccounts: async () => [{ email, nativeProfileId: deviceId, leasePid: grandchildPid }]
        });

        // Status & logs after restart show pre-restart label and sanitized log tail from file
        const statusRes = await restartedRunner.getStatus({ email });
        assert.equal(statusRes.jobs.length, 1);
        assert.equal(statusRes.jobs[0].status, 'running');
        assert.equal(statusRes.jobs[0].adoptedExternal, true);
        assert.equal(statusRes.jobs[0].statusLabel, PRE_RESTART_STATUS_LABEL);
        assert.equal(statusRes.jobs[0].pid, grandchildPid);
        const tailJoined = statusRes.jobs[0].logTail.join('\n');
        assert.ok(tailJoined.includes('heartbeat tick='));
        assert.equal(tailJoined.includes('ShouldBeRedactedInLog'), false);
        assert.ok(tailJoined.includes('[REDACTED]'));

        // Stop by email fallback writes hold_quit_<deviceId> and stops grandchild gracefully without 404
        const stopRes = await restartedRunner.stopAction({ email });
        assert.equal(stopRes.ok, true);
        assert.equal(stopRes.adoptedExternal, true);
        assert.equal(stopRes.method, 'hold_quit_file');
        assert.deepEqual(stopRes.steps, ['hold_quit_file']);
        assert.equal(fs.existsSync(resolveHoldQuitPath(deviceId, quitDir)), false);
        assert.throws(() => process.kill(grandchildPid, 0));
        grandchildPid = null;
    } finally {
        if (grandchildPid) {
            try { process.kill(grandchildPid, 'SIGTERM'); } catch {}
        }
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('regression 3: child process receives ONLY whitelisted environment variables plus explicit account vars', async () => {
    const tmp = makeTempDir('acct-mgr-env-');
    try {
        const stateDir = path.join(tmp, 'app-state');
        const profilesDir = path.join(stateDir, 'profiles');
        const quitDir = path.join(tmp, 'quit');
        fs.mkdirSync(profilesDir, { recursive: true });
        fs.mkdirSync(quitDir, { recursive: true });

        const pollutedBaseEnv = {
            HOME: '/home/tester',
            TMPDIR: '/tmp',
            USER: 'tester',
            LOGNAME: 'tester',
            LANG: 'en_US.UTF-8',
            SHELL: '/bin/zsh',
            no_proxy: '127.0.0.1,localhost',
            NO_PROXY: '127.0.0.1',
            PATH: '/opt/custom/bin:/usr/local/bin',
            // Forbidden backend / shell / orchestration / secret variables
            CAMOUFOX_EDITION: 'admin',
            CAMOUFOX_UI_PORT: '17420',
            CAMOUFOX_UI_PARENT_PID: '99999',
            CAMOUFOX_SUPERVISED_RESTART: '1',
            DSH_SESSION: 'secret-dsh-session',
            DSH_API_KEY: 'secret-dsh-key',
            MISE_DATA_DIR: '/Users/rich/.local/share/mise',
            MISE_SHELL: 'zsh',
            FARM_HEADLESS: '1',
            CAMOUFOX_HEADLESS: '1',
            V_ALLOW_IP_CHANGE: '1',
            STUDIO_INTERNAL_TOKEN: 'secret-internal-token'
        };

        const built = buildAccountBrowserEnv({
            baseEnv: pollutedBaseEnv,
            email: 'EnvCheck@Example.Test',
            nativeProfileId: 'acct-envcheck01',
            profilesDir
        });

        const allowedKeys = new Set([
            ...ENV_WHITELIST,
            'PATH',
            'V_EMAIL',
            'NATIVE_PROFILE_ID',
            'CAMOUFOX_PROFILES_DIR'
        ]);
        for (const k of Object.keys(built)) {
            assert.ok(allowedKeys.has(k), `Unexpected env key leaked into child env: ${k}`);
        }
        assert.equal(built.HOME, '/home/tester');
        assert.equal(built.V_EMAIL, 'envcheck@example.test');
        assert.equal(built.NATIVE_PROFILE_ID, 'acct-envcheck01');
        assert.equal(built.CAMOUFOX_PROFILES_DIR, profilesDir);
        const pathParts = built.PATH.split(path.delimiter);
        assert.equal(pathParts[0], path.dirname(process.execPath));
        assert.ok(pathParts.includes('/opt/custom/bin'));
        assert.ok(pathParts.includes('/usr/bin'));
        assert.ok(pathParts.includes('/bin'));

        // Verify in an actual spawned child process too
        const envDumpFile = path.join(tmp, 'child-env.json');
        const childScript = path.join(tmp, 'dump-env.mjs');
        fs.writeFileSync(
            childScript,
            `import fs from 'node:fs';
fs.writeFileSync(${JSON.stringify(envDumpFile)}, JSON.stringify(process.env));
process.exit(0);
`
        );

        const runner = createAccountOpsRunner({
            quitDir,
            getStateDir: () => stateDir,
            getProfilesDir: () => profilesDir
        });
        await runner.runAction({
            email: 'EnvCheck@Example.Test',
            action: 'open_browser',
            nativeProfileId: 'acct-envcheck01',
            profilesDir,
            stateDir,
            scriptPath: childScript,
            baseEnv: pollutedBaseEnv
        });

        // Wait for child to dump env and exit
        for (let i = 0; i < 40 && !fs.existsSync(envDumpFile); i += 1) {
            await new Promise((r) => setTimeout(r, 50));
        }
        assert.equal(fs.existsSync(envDumpFile), true);
        const childEnv = JSON.parse(fs.readFileSync(envDumpFile, 'utf8'));
        for (const forbidden of [
            'CAMOUFOX_EDITION',
            'CAMOUFOX_UI_PORT',
            'CAMOUFOX_UI_PARENT_PID',
            'CAMOUFOX_SUPERVISED_RESTART',
            'DSH_SESSION',
            'DSH_API_KEY',
            'MISE_DATA_DIR',
            'MISE_SHELL',
            'FARM_HEADLESS',
            'CAMOUFOX_HEADLESS',
            'V_ALLOW_IP_CHANGE',
            'STUDIO_INTERNAL_TOKEN'
        ]) {
            assert.equal(forbidden in childEnv, false, `Forbidden env ${forbidden} leaked into spawned child`);
        }
        for (const k of Object.keys(childEnv)) {
            if (k === '__CF_USER_TEXT_ENCODING') continue; // macOS OS-injected only
            assert.ok(allowedKeys.has(k), `Spawned child received non-whitelisted env key: ${k}`);
        }
        assert.equal(childEnv.V_EMAIL, 'envcheck@example.test');
        assert.equal(childEnv.NATIVE_PROFILE_ID, 'acct-envcheck01');
        assert.equal(childEnv.CAMOUFOX_PROFILES_DIR, profilesDir);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

async function startIsolatedServerProcess({ edition = 'admin', farmStateDir, profilesDir, stateDir }) {
    const token = 'test-internal-token-123';
    const child = spawn(process.execPath, [SERVER_PATH], {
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
            STUDIO_INTERNAL_TOKEN: token,
            CAMOUFOX_DISABLE_AUTO_RESTART: '1',
            CAMOUFOX_TELEMETRY_DISABLED: '1',
            CAMOUFOX_DISABLE_TELEMETRY: '1'
        },
        stdio: ['ignore', 'pipe', 'pipe']
    });

    const port = await new Promise((resolve, reject) => {
        let out = '';
        let err = '';
        const timer = setTimeout(() => reject(new Error(`Server start timeout. stdout=${out} stderr=${err}`)), 15_000);
        child.stdout.on('data', (chunk) => {
            out += chunk.toString('utf8');
            const m = /URL\s*:\s*http:\/\/127\.0\.0\.1:(\d+)/.exec(out);
            if (m) {
                clearTimeout(timer);
                resolve(Number(m[1]));
            }
        });
        child.stderr.on('data', (chunk) => { err += chunk.toString('utf8'); });
        child.on('exit', (code) => {
            clearTimeout(timer);
            reject(new Error(`Server exited early (${code}). stderr=${err}`));
        });
    });

    const callRpc = async (method, params = {}) => {
        const res = await fetch(`http://127.0.0.1:${port}/rpc`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'x-camoufox-internal-token': token
            },
            body: JSON.stringify({ method, params })
        });
        const json = await res.json();
        return { status: res.status, headers: res.headers, json };
    };

    const stop = async () => {
        if (child.exitCode === null) {
            child.kill('SIGTERM');
            await new Promise((r) => {
                const t = setTimeout(r, 3000);
                child.once('exit', () => { clearTimeout(t); r(); });
            });
        }
    };

    return { port, callRpc, stop };
}

function assertPrivateAccountResponse({ headers }) {
    assert.match(headers.get('cache-control') || '', /\bno-store\b/i);
    assert.equal(headers.get('pragma'), 'no-cache');
    assert.equal(headers.get('x-content-type-options'), 'nosniff');
    assert.equal(headers.get('cross-origin-resource-policy'), 'same-origin');
}

test('HTTP /rpc enforces Cache-Control: no-store for accounts, redacts error telemetry, and blocks Client Edition with 403', async () => {
    const tmp = makeTempDir('acct-mgr-http-');
    try {
        const { stateDir: farmStateDir, profilesDir, sentinels } = createSyntheticFarm(tmp);
        const adminStateDir = path.join(tmp, 'admin-state');
        const clientStateDir = path.join(tmp, 'client-state');
        const unsupportedFileMethods = ['accounts_export_txt', 'accounts_open_export_path'];
        fs.mkdirSync(adminStateDir, { recursive: true });
        fs.mkdirSync(clientStateDir, { recursive: true });

        // 1) Admin Edition HTTP checks
        const adminSrv = await startIsolatedServerProcess({
            edition: 'admin',
            farmStateDir,
            profilesDir,
            stateDir: adminStateDir
        });
        try {
            const listRes = await adminSrv.callRpc('accounts_list', { forceRefresh: true });
            assert.equal(listRes.status, 200);
            assertPrivateAccountResponse(listRes);
            assert.equal(listRes.json.ok, true);
            assert.equal(listRes.json.result.summary.total, 3);
            const rawList = JSON.stringify(listRes.json);
            assert.equal(rawList.includes(sentinels.alphaPass), false);
            assert.equal(rawList.includes(sentinels.alphaRt), false);
            assert.equal(
                listRes.json.result.items.find((x) => x.email === 'alpha@example.test').createdAt,
                '2026-12-10T01:00:00.000Z'
            );

            const markRes = await adminSrv.callRpc('accounts_set_used', {
                email: 'alpha@example.test',
                used: true
            });
            assert.equal(markRes.status, 200);
            assert.equal(markRes.json.result.used, true);
            const afterMarkRes = await adminSrv.callRpc('accounts_list', { forceRefresh: true });
            assert.equal(afterMarkRes.status, 200);
            assert.equal(
                afterMarkRes.json.result.items.find((x) => x.email === 'alpha@example.test').used,
                true
            );

            const revealRes = await adminSrv.callRpc('accounts_secret_reveal', {
                email: 'alpha@example.test',
                field: 'password',
                confirm: true
            });
            assert.equal(revealRes.status, 200);
            assertPrivateAccountResponse(revealRes);
            assert.equal(revealRes.json.result.value, sentinels.alphaPass);

            // Trigger an error on accounts_secret_reveal and verify telemetry redaction via server.mjs unit hook
            const failRes = await adminSrv.callRpc('accounts_secret_reveal', {
                email: 'missing@example.test',
                field: 'password',
                confirm: true,
                injectedSecret: sentinels.alphaPass
            });
            assert.equal(failRes.status, 404);
            assertPrivateAccountResponse(failRes);
            for (const method of unsupportedFileMethods) {
                const response = await adminSrv.callRpc(method);
                assert.equal(response.status, 501);
                assert.equal(response.json.code, 'not_supported_local');
                assertPrivateAccountResponse(response);
            }
        } finally {
            await adminSrv.stop();
        }

        // Client edition must reject account operations before dispatch.
        const clientSrv = await startIsolatedServerProcess({
            edition: 'client',
            farmStateDir,
            profilesDir,
            stateDir: clientStateDir
        });
        try {
            const methods = [
                'accounts_list',
                'accounts_refresh',
                'accounts_secret_reveal',
                'accounts_set_used',
                'accounts_action_run',
                'accounts_action_status',
                'accounts_action_stop',
                'accounts_vault_config',
                'accounts_lease_force_release',
                'accounts_sync_flush',
                ...unsupportedFileMethods
            ];
            for (const m of methods) {
                const res = await clientSrv.callRpc(m, { email: 'alpha@example.test' });
                assert.equal(res.status, 403, `Client edition must return 403 for ${m}`);
                assert.equal(res.json.code, 'client_edition_rpc_forbidden');
                assertPrivateAccountResponse(res);
            }
        } finally {
            await clientSrv.stop();
        }

        // 3) Direct in-process telemetry capture assertion for accounts_* RPC errors
        const net = await import('node:net');
        const freePort = await new Promise((resolve, reject) => {
            const probe = net.createServer();
            probe.once('error', reject);
            probe.listen(0, '127.0.0.1', () => {
                const p = probe.address().port;
                probe.close(() => resolve(p));
            });
        });
        process.env.NODE_ENV = 'test';
        process.env.CAMOUFOX_UI_PORT = String(freePort);
        process.env.GMAIL_CREATOR_STATE_DIR = adminStateDir;
        process.env.CAMOUFOX_PROFILES_DIR = profilesDir;
        process.env.CAMOUFOX_FARM_STATE_DIR = farmStateDir;
        const rawMod = await import('../fingerprint/desktop/server.mjs');
        const srvMod = rawMod.__serverTestHooks;
        const captured = [];
        srvMod.setAdminTelemetryForTests({
            capture: (ev) => captured.push(ev),
            getQueueSize: () => 0
        });
        const localPort = await new Promise((resolve) => {
            srvMod.server.listen(freePort, '127.0.0.1', () => resolve(srvMod.server.address().port));
        });
        try {
            const resp = await fetch(`http://127.0.0.1:${localPort}/rpc`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    method: 'accounts_secret_reveal',
                    params: {
                        email: 'nonexistent@example.test',
                        field: 'password',
                        confirm: true,
                        leakedExtra: sentinels.alphaPass,
                        rtExtra: sentinels.alphaRt
                    }
                })
            });
            assert.equal(resp.status, 404);
            const ev = captured.find((x) => x.category === 'rpc-error' && x.context?.method === 'accounts_secret_reveal');
            assert.ok(ev, 'Expected rpc-error telemetry event');
            assert.equal(ev.context.params.redacted, true);
            assert.ok(ev.context.params.emailHash);
            const evJson = JSON.stringify(ev);
            assert.equal(evJson.includes(sentinels.alphaPass), false);
            assert.equal(evJson.includes(sentinels.alphaRt), false);
            assert.equal(evJson.includes('nonexistent@example.test'), false);
        } finally {
            await new Promise((resolve) => srvMod.server.close(() => resolve()));
            srvMod.setAdminTelemetryForTests(null);
        }
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
