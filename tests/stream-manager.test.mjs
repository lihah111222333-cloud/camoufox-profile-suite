import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
    allocateDisplaySlot,
    buildLockedOpenboxMenuXml,
    buildLockedOpenboxRcXml,
    createCloudStreamManager,
    createOpenboxConfig,
    isProcessAlive,
    terminateChildProcess,
    waitForEndpointOpen
} from '../cloud-server/stream-manager.mjs';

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

test('allocateDisplaySlot reserves displayNum synchronously to prevent TOCTOU across concurrent callers', async () => {
    const used = new Set();
    const checkCalls = [];
    const checkPortFree = async (port) => {
        checkCalls.push(port);
        await new Promise((r) => setTimeout(r, 25));
        // Pretend 5940 is busy, 5941 and 5942 are free
        return port !== 5940;
    };

    const [slotA, slotB] = await Promise.all([
        allocateDisplaySlot(used, {
            startNum: 40,
            endNum: 50,
            useUnixSocket: false,
            checkPortFree,
            pathExists: () => false
        }),
        allocateDisplaySlot(used, {
            startNum: 40,
            endNum: 50,
            useUnixSocket: false,
            checkPortFree,
            pathExists: () => false
        })
    ]);

    assert.notEqual(slotA.displayNum, slotB.displayNum);
    assert.deepEqual([slotA.displayNum, slotB.displayNum].sort((a, b) => a - b), [41, 42]);
    assert.equal(used.has(40), false, 'busy slot 40 should be released');
    assert.equal(used.has(41), true);
    assert.equal(used.has(42), true);
});

test('concurrent startStreamSession for same profileId shares single spawn; different user gets 409; concurrent rollback does not clobber live slot', async () => {
    const launchGate = createDeferred();
    const spawned = [];
    const rpcCalls = [];

    const mgr = createCloudStreamManager({
        useUnixSocket: true,
        openboxSettleMs: 0,
        reaperIntervalMs: 0,
        pathExistsImpl: () => false,
        spawnImpl: (cmd, args) => {
            const p = createFakeProcess();
            spawned.push({ cmd, args, proc: p });
            return p;
        },
        waitForEndpointImpl: async () => true,
        backendRpc: async (method, params) => {
            rpcCalls.push({ method, params });
            if (method === 'launch' && params.profileId === 'prof-1') {
                await launchGate.promise;
            }
            if (method === 'launch' && params.profileId === 'prof-fail') {
                throw new Error('simulated backend launch failure');
            }
            return { ok: true };
        }
    });

    const userA = { id: 'u1', username: 'alice', role: 'member' };
    const userB = { id: 'u2', username: 'bob', role: 'member' };
    const admin = { id: 'u0', username: 'admin', role: 'admin' };

    // Fire two concurrent launches for prof-1 (same user + admin), one by userB (should 409),
    // and one failing launch for prof-fail on a separate display slot
    const p1 = mgr.startStreamSession({ profileId: 'prof-1', user: userA });
    const p2 = mgr.startStreamSession({ profileId: 'prof-1', user: userA });
    const pAdmin = mgr.startStreamSession({ profileId: 'prof-1', user: admin });

    await assert.rejects(
        () => mgr.startStreamSession({ profileId: 'prof-1', user: userB }),
        (err) => err.status === 409 && err.code === 'profile_in_use'
    );

    await assert.rejects(
        () => mgr.startStreamSession({ profileId: 'prof-fail', user: userB }),
        /simulated backend launch failure/
    );

    launchGate.resolve();
    const [s1, s2, sAdmin] = await Promise.all([p1, p2, pAdmin]);

    assert.equal(s1, s2);
    assert.equal(s1, sAdmin);
    assert.equal(s1.displayNum, 40);
    assert.equal(s1.rfbPort, null);
    assert.ok(s1.rfbUnixPath.endsWith('vnc.sock'));
    assert.equal(fs.statSync(s1.tmpDir).mode & 0o777, 0o700);

    // Xvnc args verify Unix domain socket mode with 0600 and -nolisten tcp -rfbport -1
    const xvncForProf1 = spawned.find((x) => x.cmd === 'Xvnc' && x.args[0] === ':40');
    assert.ok(xvncForProf1);
    assert.ok(xvncForProf1.args.includes('-rfbunixpath'));
    assert.ok(xvncForProf1.args.includes('-rfbunixmode'));
    assert.ok(xvncForProf1.args.includes('0600'));
    assert.ok(xvncForProf1.args.includes('-nolisten'));
    assert.ok(xvncForProf1.args.includes('tcp'));
    assert.ok(xvncForProf1.args.includes('-rfbport'));
    assert.ok(xvncForProf1.args.includes('-1'));

    // openbox args verify --startup /bin/true
    const obForProf1 = spawned.find((x) => x.cmd === 'openbox');
    assert.ok(obForProf1.args.includes('--startup'));
    assert.ok(obForProf1.args.includes('/bin/true'));

    // Only 1 Xvnc spawn for prof-1 + 1 for prof-fail
    const xvncCount = spawned.filter((x) => x.cmd === 'Xvnc').length;
    assert.equal(xvncCount, 2);

    // prof-fail rolled back display 41 without clobbering prof-1's display 40
    const s3 = await mgr.startStreamSession({ profileId: 'prof-2', user: userB });
    assert.equal(s3.displayNum, 41, 'rolled-back slot 41 should be reusable while slot 40 remains reserved');
    assert.equal(mgr.getSession('prof-1')?.displayNum, 40);

    // Startup failure on prof-fail must NOT have triggered redundant stopStreamSession
    const stopCallsForFail = rpcCalls.filter((c) => c.method === 'stop' && c.params.profileId === 'prof-fail');
    assert.equal(stopCallsForFail.length, 0);

    await mgr.shutdownAll();
});

test('terminateUserSessions cancels an in-flight pending start and cleans up backend + processes', async () => {
    const launchGate = createDeferred();
    const spawned = [];
    const stoppedProfiles = [];
    let tmpDirCreated = null;

    const mgr = createCloudStreamManager({
        useUnixSocket: true,
        openboxSettleMs: 0,
        reaperIntervalMs: 0,
        pathExistsImpl: () => false,
        spawnImpl: (cmd, args) => {
            const p = createFakeProcess();
            if (cmd === 'Xvnc') {
                const idx = args.indexOf('-rfbunixpath');
                if (idx >= 0) tmpDirCreated = path.dirname(args[idx + 1]);
            }
            spawned.push({ cmd, proc: p });
            return p;
        },
        waitForEndpointImpl: async () => true,
        backendRpc: async (method, params) => {
            if (method === 'launch') {
                await launchGate.promise;
                return { ok: true };
            }
            if (method === 'stop') {
                stoppedProfiles.push(params.profileId);
                return { ok: true };
            }
            return { ok: true };
        }
    });

    const user = { id: 'u-revoked', username: 'mallory', role: 'member' };
    const startPromise = mgr.startStreamSession({ profileId: 'prof-race', user });
    // Let start proceed to backend launch await
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(mgr.hasPendingStarts(), true);
    assert.equal(mgr.hasPendingStarts('u-revoked'), true);
    assert.equal(mgr.hasPendingStarts('other-user'), false);

    const termPromise = mgr.terminateUserSessions('u-revoked', { reason: 'user_deleted' });
    launchGate.resolve();

    await assert.rejects(() => startPromise, (err) => err.code === 'session_cancelled');
    const terminated = await termPromise;

    assert.deepEqual(terminated, ['prof-race']);
    assert.equal(mgr.hasPendingStarts(), false);
    assert.equal(mgr.hasPendingStarts('u-revoked'), false);
    assert.equal(mgr.getSession('prof-race'), null);
    assert.ok(stoppedProfiles.includes('prof-race'), 'backend stop must be called to tear down launched Camoufox');
    for (const s of spawned) {
        assert.ok(s.proc.signals.includes('SIGTERM'), `${s.cmd} must be terminated`);
    }
    assert.ok(tmpDirCreated && !fs.existsSync(tmpDirCreated), 'tmpDir must be cleaned up');

    await mgr.shutdownAll();
});

test('openbox-rc.xml and openbox-menu.xml lock down keyboard shortcuts, ShowMenu, and Execute actions', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-ob-test-'));
    try {
        const { rcPath, menuPath } = createOpenboxConfig(dir);
        const rcXml = fs.readFileSync(rcPath, 'utf8');
        const menuXml = fs.readFileSync(menuPath, 'utf8');

        assert.equal(fs.statSync(rcPath).mode & 0o777, 0o600);
        assert.equal(fs.statSync(menuPath).mode & 0o777, 0o600);

        assert.match(rcXml, /<keyboard>\s*<\/keyboard>/);
        assert.doesNotMatch(rcXml, /ShowMenu/i);
        assert.doesNotMatch(rcXml, /Execute/i);
        assert.doesNotMatch(rcXml, /A-F2|C-A-t|xterm|terminal/i);
        assert.match(rcXml, /<context name="Root">\s*<\/context>/);
        assert.ok(rcXml.includes(`<file>${menuPath}</file>`));

        assert.doesNotMatch(menuXml, /Execute/i);
        assert.doesNotMatch(menuXml, /<item/i);
        assert.equal(buildLockedOpenboxMenuXml(), menuXml);
        assert.equal(buildLockedOpenboxRcXml(menuPath), rcXml);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('per-viewer registerWsClient & disconnectUserSockets supports excludeSessionId and cross-user viewing', async () => {
    const mgr = createCloudStreamManager({
        useUnixSocket: true,
        openboxSettleMs: 0,
        reaperIntervalMs: 0,
        pathExistsImpl: () => false,
        spawnImpl: () => createFakeProcess(),
        waitForEndpointImpl: async () => true,
        backendRpc: async () => ({ ok: true })
    });

    const ownerUser = { id: 'u-member', username: 'member1', role: 'member' };
    const adminUser = { id: 'u-admin', username: 'admin1', role: 'admin' };

    await mgr.startStreamSession({ profileId: 'prof-1', user: ownerUser });

    const wsMemberSess1 = createFakeWs();
    const wsMemberSess2 = createFakeWs();
    const wsAdminViewer = createFakeWs();

    assert.equal(mgr.registerWsClient('prof-1', { ws: wsMemberSess1, userId: ownerUser.id, sessionId: 'sess-1' }), true);
    assert.equal(mgr.registerWsClient('prof-1', { ws: wsMemberSess2, userId: ownerUser.id, sessionId: 'sess-2' }), true);
    assert.equal(mgr.registerWsClient('prof-1', { ws: wsAdminViewer, userId: adminUser.id, sessionId: 'sess-admin' }), true);

    assert.equal(mgr.listSessions()[0].viewers, 3);

    // Member changes password on sess-1 -> disconnect only sess-2, keep sess-1 and admin
    const count1 = mgr.disconnectUserSockets(ownerUser.id, null, 'password_changed', { excludeSessionId: 'sess-1' });
    assert.equal(count1, 1);
    assert.equal(wsMemberSess1.closed.length, 0);
    assert.equal(wsMemberSess2.closed.length, 1);
    assert.equal(wsAdminViewer.closed.length, 0);

    // Admin viewer revoked -> disconnects admin viewer even though session was started by ownerUser
    const count2 = mgr.disconnectUserSockets(adminUser.id, null, 'admin_revoked');
    assert.equal(count2, 1);
    assert.equal(wsAdminViewer.closed.length, 1);
    assert.equal(wsMemberSess1.closed.length, 0);
    assert.equal(mgr.listSessions()[0].viewers, 1);

    // Legacy raw ws compatibility still works
    const legacyWs = createFakeWs();
    assert.equal(mgr.registerWsClient('prof-1', legacyWs), true);
    const count3 = mgr.disconnectUserSockets(ownerUser.id, 'prof-1', 'logout');
    assert.equal(count3, 2);
    assert.equal(legacyWs.closed.length, 1);

    await mgr.shutdownAll();
});

test('reaper stops dead browsers after startup grace and 2 consecutive misses', async () => {
    let fakeNow = 1_000_000;
    let backendRunning = true;
    const audits = [];
    const stopRpcCalls = [];

    const mgr = createCloudStreamManager({
        useUnixSocket: true,
        openboxSettleMs: 0,
        reaperIntervalMs: 0,
        startupGraceMs: 20_000,
        idleTimeoutMs: 600_000,
        neverConnectedTimeoutMs: 600_000,
        nowImpl: () => fakeNow,
        pathExistsImpl: () => false,
        spawnImpl: () => createFakeProcess(),
        waitForEndpointImpl: async () => true,
        onAudit: (ev) => audits.push(ev),
        backendRpc: async (method, params) => {
            if (method === 'profiles') {
                return [{ id: 'prof-dead', running: backendRunning }];
            }
            if (method === 'stop') {
                stopRpcCalls.push(params.profileId);
            }
            return { ok: true };
        }
    });

    await mgr.startStreamSession({
        profileId: 'prof-dead',
        user: { id: 'u1', username: 'alice', role: 'member' }
    });
    const ws = createFakeWs();
    mgr.registerWsClient('prof-dead', { ws, userId: 'u1', sessionId: 's1' });

    // Within startup grace period -> browser disappearing should NOT kill yet
    backendRunning = false;
    fakeNow += 10_000;
    await mgr._runReaperTick();
    assert.ok(mgr.getSession('prof-dead'));

    // Past startup grace -> miss #1 (threshold is 2)
    fakeNow += 15_000;
    await mgr._runReaperTick();
    assert.ok(mgr.getSession('prof-dead'));

    // Miss #2 -> reaped with skipBackendStop: true
    fakeNow += 15_000;
    await mgr._runReaperTick();
    assert.equal(mgr.getSession('prof-dead'), null);
    assert.equal(stopRpcCalls.length, 0, 'browser_exited reaper should pass skipBackendStop: true');
    assert.equal(ws.closed.length, 1);
    const stopAudit = audits.find((a) => a.action === 'stream.stop');
    assert.equal(stopAudit?.detail?.reason, 'browser_exited');

    await mgr.shutdownAll();
});

test('reaper stops abandoned idle sessions (never connected & after last viewer leaves)', async () => {
    let fakeNow = 2_000_000;
    const audits = [];
    const stopRpcCalls = [];

    const mgr = createCloudStreamManager({
        useUnixSocket: true,
        openboxSettleMs: 0,
        reaperIntervalMs: 0,
        startupGraceMs: 20_000,
        neverConnectedTimeoutMs: 120_000,
        idleTimeoutMs: 600_000,
        nowImpl: () => fakeNow,
        pathExistsImpl: () => false,
        spawnImpl: () => createFakeProcess(),
        waitForEndpointImpl: async () => true,
        onAudit: (ev) => audits.push(ev),
        backendRpc: async (method, params) => {
            if (method === 'profiles') {
                return [
                    { id: 'prof-never', running: true },
                    { id: 'prof-idle', running: true }
                ];
            }
            if (method === 'stop') {
                stopRpcCalls.push(params.profileId);
            }
            return { ok: true };
        }
    });

    const user = { id: 'u1', username: 'alice', role: 'member' };
    await mgr.startStreamSession({ profileId: 'prof-never', user });
    await mgr.startStreamSession({ profileId: 'prof-idle', user });

    const ws = createFakeWs();
    mgr.registerWsClient('prof-idle', { ws, userId: 'u1', sessionId: 's1' });

    // After 2 min: prof-never (never connected) is reaped; prof-idle (has viewer) stays alive
    fakeNow += 120_000;
    await mgr._runReaperTick();
    assert.equal(mgr.getSession('prof-never'), null);
    assert.ok(mgr.getSession('prof-idle'));
    assert.deepEqual(stopRpcCalls, ['prof-never']);

    // Viewer disconnects from prof-idle
    ws.emit('close');
    // 5 min after viewer left -> still below 10 min idleTimeoutMs
    fakeNow += 300_000;
    await mgr._runReaperTick();
    assert.ok(mgr.getSession('prof-idle'));

    // 10 min after viewer left -> reaped
    fakeNow += 300_000;
    await mgr._runReaperTick();
    assert.equal(mgr.getSession('prof-idle'), null);
    assert.deepEqual(stopRpcCalls, ['prof-never', 'prof-idle']);
    assert.equal(audits.filter((a) => a.action === 'stream.stop' && a.detail.reason === 'idle_timeout').length, 2);

    await mgr.shutdownAll();
});

test('terminateChildProcess sends SIGTERM then falls back to SIGKILL when process ignores SIGTERM', async () => {
    const politeProc = createFakeProcess({ ignoreSigterm: false });
    assert.equal(isProcessAlive(politeProc), true);
    const res1 = await terminateChildProcess(politeProc, 100);
    assert.equal(res1.exited, true);
    assert.equal(res1.forced, false);
    assert.deepEqual(politeProc.signals, ['SIGTERM']);
    assert.equal(isProcessAlive(politeProc), false);

    const stubbornProc = createFakeProcess({ ignoreSigterm: true });
    const res2 = await terminateChildProcess(stubbornProc, 60);
    assert.equal(res2.exited, true);
    assert.equal(res2.forced, true);
    assert.deepEqual(stubbornProc.signals, ['SIGTERM', 'SIGKILL']);
    assert.equal(isProcessAlive(stubbornProc), false);
});

test('spawn ENOENT error handlers prevent uncaught exception and clean up resources', async () => {
    const mgr = createCloudStreamManager({
        useUnixSocket: true,
        openboxSettleMs: 20,
        reaperIntervalMs: 0,
        waitTimeoutMs: 250,
        pathExistsImpl: () => false,
        spawnImpl: (cmd) => {
            if (cmd === 'Xvnc') {
                return createFakeProcess({ emitErrorOnSpawn: Object.assign(new Error('spawn Xvnc ENOENT'), { code: 'ENOENT' }) });
            }
            return createFakeProcess();
        },
        waitForEndpointImpl: async () => {
            await new Promise((r) => setTimeout(r, 30));
            return true;
        },
        backendRpc: async () => ({ ok: true })
    });

    await assert.rejects(
        () => mgr.startStreamSession({
            profileId: 'prof-enoent',
            user: { id: 'u1', username: 'alice', role: 'member' }
        }),
        /ENOENT/
    );
    assert.equal(mgr.getSession('prof-enoent'), null);
    await mgr.shutdownAll();
});

test('waitForEndpointOpen supports Unix domain sockets and respects timeout', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-sock-test-'));
    const sockPath = path.join(tmpDir, 'test.sock');
    const server = net.createServer((c) => c.end());

    try {
        // Start listening slightly asynchronously to verify retry loop
        setTimeout(() => server.listen(sockPath), 80);
        const ok = await waitForEndpointOpen({ path: sockPath }, 2000, 300);
        assert.equal(ok, true);

        // Non-existent socket should time out cleanly
        await assert.rejects(
            () => waitForEndpointOpen({ path: path.join(tmpDir, 'missing.sock') }, 250, 100),
            /Timed out waiting/
        );
    } finally {
        await new Promise((r) => server.close(r));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('onSessionCountChange fires on session add/remove and swallows callback errors', async () => {
    const counts = [];
    const mgr = createCloudStreamManager({
        useUnixSocket: true,
        openboxSettleMs: 0,
        reaperIntervalMs: 0,
        pathExistsImpl: () => false,
        spawnImpl: () => createFakeProcess(),
        waitForEndpointImpl: async () => true,
        backendRpc: async () => ({ ok: true }),
        onSessionCountChange: (count) => {
            counts.push(count);
            throw new Error('listener boom');
        }
    });

    const user = { id: 'u1', username: 'alice', role: 'member' };
    await mgr.startStreamSession({ profileId: 'p1', user });
    await mgr.startStreamSession({ profileId: 'p2', user });
    await mgr.stopStreamSession('p1');
    await mgr.stopStreamSession('p2');

    assert.deepEqual(counts, [1, 2, 1, 0]);
    await mgr.shutdownAll();
});
