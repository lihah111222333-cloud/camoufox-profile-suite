import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
    setCamoufoxModule,
    startProfile,
    stopAllActiveProfiles,
    stopProfile,
    unregisterProcessCleanupHooks
} from '../fingerprint/src/camoufox/client.js';
import { PROFILE_LEASE_DIRECTORY } from '../fingerprint/src/camoufox/profile-storage.js';
import { describeProcessOwner } from '../fingerprint/src/utils/process-owner.js';
import { __serverTestHooks } from '../fingerprint/desktop/server.mjs';

const { recoverDeadVaultProfileLease } = __serverTestHooks;

function makePlaywrightBackedMockLauncher() {
    const handles = [];
    return {
        handles,
        module: {
            async Camoufox(options = {}) {
                let connected = true;
                let closed = false;
                const childProc = Object.assign(new EventEmitter(), {
                    pid: 900_001 + handles.length,
                    exitCode: null,
                    signalCode: null
                });
                const browserProcess = {
                    process: childProc,
                    async close() {
                        if (childProc.exitCode === null && childProc.signalCode === null) {
                            childProc.exitCode = 0;
                            childProc.emit('exit', 0, null);
                            childProc.emit('close', 0, null);
                        }
                    }
                };
                let context = null;
                const browserImpl = {
                    options: { browserProcess }
                };
                const connection = {
                    toImpl(obj) {
                        if (obj === browser) return browserImpl;
                        if (obj === context) return { _browser: browserImpl };
                        return null;
                    }
                };
                const browser = Object.assign(new EventEmitter(), {
                    _connection: connection,
                    isConnected: () => connected,
                    async close() {
                        connected = false;
                        await context?.close();
                        await browserProcess.close();
                        browser.emit('disconnected');
                    },
                    async newContext() {
                        const page = Object.assign(new EventEmitter(), {
                            context: () => context,
                            isClosed: () => closed,
                            url: () => 'https://mail.google.com/mail/u/0/'
                        });
                        context = Object.assign(new EventEmitter(), {
                            _connection: connection,
                            browser: () => browser,
                            pages: () => [page],
                            isClosed: () => closed,
                            cookies: async () => [{ name: 'SID', value: 'fixture', domain: '.google.com', path: '/' }],
                            storageState: async () => ({
                                cookies: [{ name: 'SID', value: 'fixture', domain: '.google.com', path: '/' }],
                                origins: []
                            }),
                            async close() {
                                if (closed) return;
                                closed = true;
                                context.emit('close');
                            }
                        });
                        return context;
                    }
                });

                const simulateOsWindowClose = ({ exitDelayMs = 0 } = {}) => {
                    closed = true;
                    connected = false;
                    context?.emit('close');
                    browser.emit('disconnected');
                    const finishExit = () => {
                        if (childProc.exitCode === null && childProc.signalCode === null) {
                            childProc.exitCode = 0;
                            childProc.emit('exit', 0, null);
                            childProc.emit('close', 0, null);
                        }
                    };
                    if (exitDelayMs > 0) {
                        setTimeout(finishExit, exitDelayMs);
                    } else {
                        finishExit();
                    }
                };

                const simulateTransportLossOnly = () => {
                    connected = false;
                    browser.emit('disconnected');
                };

                const entry = { options, browser, childProc, browserProcess, simulateOsWindowClose, simulateTransportLossOnly };
                handles.push(entry);
                if (options.persistent_context) {
                    const persistentCtx = await browser.newContext();
                    entry.context = persistentCtx;
                    return persistentCtx;
                }
                return browser;
            }
        }
    };
}

test('native OS window close confirms real ChildProcess exit, clears ~native-exit-unconfirmed, and allows immediate relaunch', async (t) => {
    const profilesDir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-native-exit-fix-')));
    const launcher = makePlaywrightBackedMockLauncher();
    setCamoufoxModule(launcher.module);
    t.after(async () => {
        await stopAllActiveProfiles();
        unregisterProcessCleanupHooks();
        setCamoufoxModule();
        fs.rmSync(profilesDir, { recursive: true, force: true });
    });

    const profileId = 'acct-bzkx291798';
    const baseOpts = {
        profilesDir,
        enablePortScanProtection: false,
        enableGpuPerformanceScaling: false,
        useSharedBrowser: false,
        recordTraffic: false,
        recordWireLog: false
        // Notice: neckoMozLog is left at default (true), matching buildVaultEphemeralProfileLaunchConfig
    };

    await startProfile(profileId, baseOpts);
    const leaseDir = path.join(profilesDir, PROFILE_LEASE_DIRECTORY, profileId);
    assert.equal(fs.existsSync(path.join(leaseDir, '~native-exit-unconfirmed')), true);

    // User closes the native Camoufox browser window directly on macOS; Juggler disconnects 80ms before waitpid fires
    launcher.handles[0].simulateOsWindowClose({ exitDelayMs: 80 });
    await stopProfile(profileId, baseOpts);

    assert.equal(fs.existsSync(leaseDir), false, 'Confirmed OS ChildProcess exit must release lease and remove ~native-exit-unconfirmed');

    // Immediate relaunch in the same long-lived Studio server.mjs process must succeed without ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED
    const relaunched = await startProfile(profileId, baseOpts);
    assert.equal(relaunched.browser.isConnected(), true);
    assert.equal(await stopProfile(profileId, baseOpts), true);
    assert.equal(fs.existsSync(leaseDir), false);
});

test('delayed OS ChildProcess exit after transport-loss timeout reconciles automatically on next same-process startProfile', async (t) => {
    const profilesDir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-delayed-reconcile-')));
    const launcher = makePlaywrightBackedMockLauncher();
    setCamoufoxModule(launcher.module);
    t.after(async () => {
        await stopAllActiveProfiles();
        unregisterProcessCleanupHooks();
        setCamoufoxModule();
        fs.rmSync(profilesDir, { recursive: true, force: true });
    });

    const profileId = 'acct-delayed01';
    const opts = {
        profilesDir,
        enablePortScanProtection: false,
        enableGpuPerformanceScaling: false,
        useSharedBrowser: false,
        recordTraffic: false,
        recordHar: false,
        sslKeyLog: false,
        neckoMozLog: false
    };

    await startProfile(profileId, opts);
    const handle = launcher.handles[0];
    // Simulate transport loss while native browser process is genuinely still alive
    handle.simulateTransportLossOnly();

    // Manually trip fast unconfirmed state by having browser.close() fail while childProc is still alive
    handle.browser.close = async () => {
        throw new Error('Transport broken while child still running');
    };

    // Wait for stopProfile (childProc is still alive -> must fail-closed with ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED)
    assert.equal(await stopProfile(profileId, opts), false);
    await assert.rejects(startProfile(profileId, opts), { code: 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED' });

    // Now the orphaned child process finally finishes exiting at the OS level
    handle.childProc.exitCode = 0;
    handle.childProc.emit('exit', 0, null);

    // Same-process startProfile reconciles the confirmed ChildProcess exit and launches cleanly without restart!
    const reopened = await startProfile(profileId, opts);
    assert.equal(reopened.browser.isConnected(), true);
    assert.equal(await stopProfile(profileId, opts), true);
});

test('recoverDeadVaultProfileLease clears dead and PID-recycled ~native-exit-unconfirmed leases while protecting active owners and symlinks', (t) => {
    const tmpRoot = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-vault-lease-rec-')));
    t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

    const profilesDir = path.join(tmpRoot, 'profiles');
    const leaseRoot = path.join(profilesDir, PROFILE_LEASE_DIRECTORY);
    fs.mkdirSync(leaseRoot, { recursive: true, mode: 0o700 });

    // 1. Dead PID + ~native-exit-unconfirmed (exact MacBookdeMacBook-Pro.local v1.1.76 scenario)
    const deadId = 'acct-dead46195';
    const deadDir = path.join(leaseRoot, deadId);
    fs.mkdirSync(deadDir, { mode: 0o700 });
    fs.writeFileSync(path.join(deadDir, '999991-11111111-1111-4111-8111-111111111111'), describeProcessOwner(), { mode: 0o600 });
    fs.writeFileSync(path.join(deadDir, '~native-exit-unconfirmed'), '', { mode: 0o600 });

    const recDead = recoverDeadVaultProfileLease(deadId, profilesDir);
    assert.equal(recDead.recovered, true);
    assert.equal(fs.existsSync(deadDir), false);

    // 2. Recycled numeric PID (process.pid is alive, but OWNER_METADATA generation belongs to an old exited process)
    const recycledId = 'acct-recycledpid';
    const recycledDir = path.join(leaseRoot, recycledId);
    fs.mkdirSync(recycledDir, { mode: 0o700 });
    const realOwnerLine = describeProcessOwner().trim().split(' ');
    // Replace generation digest (field 2) with a stale 64-hex digest from an earlier process with the same PID
    realOwnerLine[1] = '0'.repeat(64);
    fs.writeFileSync(
        path.join(recycledDir, `${process.pid}-22222222-2222-4222-8222-222222222222`),
        `${realOwnerLine.join(' ')}\n`,
        { mode: 0o600 }
    );
    fs.writeFileSync(path.join(recycledDir, '~native-exit-unconfirmed'), '', { mode: 0o600 });

    const recRecycled = recoverDeadVaultProfileLease(recycledId, profilesDir);
    assert.equal(recRecycled.recovered, true, 'Recycled PID with mismatched generation must be recognized as dead');
    assert.equal(fs.existsSync(recycledDir), false);

    // 3. Genuine live owner (process.pid with matching describeProcessOwner()) MUST NOT be deleted
    const liveId = 'acct-liveowner';
    const liveDir = path.join(leaseRoot, liveId);
    fs.mkdirSync(liveDir, { mode: 0o700 });
    fs.writeFileSync(
        path.join(liveDir, `${process.pid}-33333333-3333-4333-8333-333333333333`),
        describeProcessOwner(),
        { mode: 0o600 }
    );
    fs.writeFileSync(path.join(liveDir, '~native-exit-unconfirmed'), '', { mode: 0o600 });

    const recLive = recoverDeadVaultProfileLease(liveId, profilesDir);
    assert.equal(recLive.recovered, false);
    assert.equal(recLive.reason, 'active_owner');
    assert.equal(fs.existsSync(liveDir), true);

    // 4. Symlink escape inside .camoufox-leases~ MUST be rejected without deleting target
    const outsideTarget = path.join(tmpRoot, 'outside-victim');
    fs.mkdirSync(outsideTarget, { mode: 0o700 });
    const victimFile = path.join(outsideTarget, 'keep.txt');
    fs.writeFileSync(victimFile, 'must-not-delete', { mode: 0o600 });
    fs.symlinkSync(outsideTarget, path.join(leaseRoot, 'acct-symlink'));

    const recSym = recoverDeadVaultProfileLease('acct-symlink', profilesDir);
    assert.equal(recSym.recovered, false);
    assert.equal(recSym.reason, 'unsafe_path');
    assert.equal(fs.existsSync(victimFile), true);
});
