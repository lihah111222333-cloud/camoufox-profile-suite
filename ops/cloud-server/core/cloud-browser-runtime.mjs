// SPDX-License-Identifier: AGPL-3.0-or-later
// Unified L1 Cloud Browser Runtime & StreamNodeAdapter (LocalStreamNodeAdapter).
// Provides common Xvnc + openbox display slot allocation, child-process supervision,
// RFB endpoint connection primitives, and the control/execution decoupling interface
// shared by stream-manager.mjs, vault-stream-runner.mjs, and future Cloud BaaS nodes.
//
// Zero dependency on farm/, biz/, extensions/, or products/.

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_DISPLAY_START = 40;
export const DEFAULT_DISPLAY_END = 199;
export const DEFAULT_CONNECT_ATTEMPT_TIMEOUT_MS = 1000;
export const DEFAULT_TERMINATE_TIMEOUT_MS = 1500;
export const DEFAULT_OPENBOX_SETTLE_MS = 250;
export const DEFAULT_WAIT_TIMEOUT_MS = 8000;

export function waitForEndpointOpen(target, timeoutMs = DEFAULT_WAIT_TIMEOUT_MS, attemptTimeoutMs = DEFAULT_CONNECT_ATTEMPT_TIMEOUT_MS) {
    const deadline = Date.now() + timeoutMs;
    const isUnix = typeof target === 'string' || Boolean(target && target.path);
    const connectOpts = typeof target === 'string'
        ? { path: target }
        : (target && target.path ? { path: target.path } : { host: target.host, port: target.port });
    const label = isUnix ? connectOpts.path : `${connectOpts.host}:${connectOpts.port}`;

    return new Promise((resolve, reject) => {
        let settled = false;
        let retryTimer = null;

        const finish = (err) => {
            if (settled) return;
            settled = true;
            if (retryTimer) {
                clearTimeout(retryTimer);
                retryTimer = null;
            }
            if (err) reject(err);
            else resolve(true);
        };

        const scheduleRetry = () => {
            if (settled) return;
            if (Date.now() >= deadline) {
                finish(new Error(`Timed out waiting for ${label}`));
                return;
            }
            const remaining = Math.max(10, Math.min(120, deadline - Date.now()));
            retryTimer = setTimeout(tryConnect, remaining);
        };

        const tryConnect = () => {
            if (settled) return;
            if (isUnix && !fs.existsSync(connectOpts.path)) {
                scheduleRetry();
                return;
            }
            const remaining = deadline - Date.now();
            if (remaining <= 0) {
                finish(new Error(`Timed out waiting for ${label}`));
                return;
            }
            let doneAttempt = false;
            const sock = net.createConnection(connectOpts);
            const perAttemptTimeout = Math.max(50, Math.min(attemptTimeoutMs, remaining));
            sock.setTimeout(perAttemptTimeout);

            const failAttempt = () => {
                if (doneAttempt) return;
                doneAttempt = true;
                sock.destroy();
                scheduleRetry();
            };

            sock.once('connect', () => {
                if (doneAttempt) return;
                doneAttempt = true;
                sock.setTimeout(0);
                sock.destroy();
                finish(null);
            });
            sock.once('timeout', failAttempt);
            sock.once('error', failAttempt);
        };

        tryConnect();
    });
}

export function isTcpPortFree(port) {
    return new Promise((resolve) => {
        const srv = net.createServer();
        srv.once('error', () => resolve(false));
        srv.once('listening', () => srv.close(() => resolve(true)));
        srv.listen(port, '127.0.0.1');
    });
}

export async function allocateDisplaySlot(
    usedDisplays,
    {
        startNum = DEFAULT_DISPLAY_START,
        endNum = DEFAULT_DISPLAY_END,
        useUnixSocket = process.platform === 'linux',
        checkPortFree = isTcpPortFree,
        pathExists = fs.existsSync
    } = {}
) {
    for (let n = startNum; n <= endNum; n++) {
        if (usedDisplays.has(n)) continue;
        // Reserve synchronously BEFORE any await to prevent TOCTOU across concurrent callers
        usedDisplays.add(n);
        try {
            const xLock = `/tmp/.X${n}-lock`;
            const xSock = `/tmp/.X11-unix/X${n}`;
            if (pathExists(xLock) || pathExists(xSock)) {
                usedDisplays.delete(n);
                continue;
            }
            if (useUnixSocket) {
                return { displayNum: n, display: `:${n}`, rfbPort: null };
            }
            const rfbPort = 5900 + n;
            const free = await checkPortFree(rfbPort);
            if (free) {
                return { displayNum: n, display: `:${n}`, rfbPort };
            }
            usedDisplays.delete(n);
        } catch (err) {
            usedDisplays.delete(n);
            throw err;
        }
    }
    throw new Error(`没有空闲的云端显示槽位（DISPLAY ${startNum}-${endNum} 已满）`);
}

export function isProcessAlive(proc) {
    return Boolean(proc && proc.exitCode === null && proc.signalCode === null);
}

export async function terminateChildProcess(proc, timeoutMs = DEFAULT_TERMINATE_TIMEOUT_MS) {
    if (!proc) return { exited: true, forced: false };
    if (!isProcessAlive(proc)) return { exited: true, forced: false };

    return new Promise((resolve) => {
        let settled = false;
        let forced = false;
        let timer = null;
        let killGraceTimer = null;

        const done = (result) => {
            if (settled) return;
            settled = true;
            if (timer) clearTimeout(timer);
            if (killGraceTimer) clearTimeout(killGraceTimer);
            proc.removeListener?.('exit', onExit);
            proc.removeListener?.('close', onExit);
            resolve(result);
        };

        const onExit = () => done({ exited: true, forced });
        proc.once?.('exit', onExit);
        proc.once?.('close', onExit);

        try {
            proc.kill('SIGTERM');
        } catch {
            done({ exited: true, forced: false });
            return;
        }

        if (!isProcessAlive(proc)) {
            done({ exited: true, forced: false });
            return;
        }

        timer = setTimeout(() => {
            if (!isProcessAlive(proc)) {
                done({ exited: true, forced: false });
                return;
            }
            forced = true;
            try {
                proc.kill('SIGKILL');
            } catch {
                done({ exited: true, forced: true });
                return;
            }
            if (!isProcessAlive(proc)) {
                done({ exited: true, forced: true });
                return;
            }
            killGraceTimer = setTimeout(() => {
                done({ exited: !isProcessAlive(proc), forced: true });
            }, 300);
        }, Math.max(10, timeoutMs));
    });
}

export function buildLockedOpenboxMenuXml() {
    return `<?xml version="1.0" encoding="UTF-8"?>
<openbox_menu xmlns="http://openbox.org/3.4/menu">
  <menu id="root-menu" label="Empty">
  </menu>
</openbox_menu>
`;
}

export function buildLockedOpenboxRcXml(menuPath) {
    const escapedMenuPath = String(menuPath)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');

    return `<?xml version="1.0" encoding="UTF-8"?>
<openbox_config xmlns="http://openbox.org/3.4/rc">
  <desktops>
    <number>1</number>
    <firstdesk>1</firstdesk>
  </desktops>
  <keyboard></keyboard>
  <mouse>
    <context name="Frame">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
    </context>
    <context name="Client">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Middle" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Right" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
    </context>
    <context name="Root">
    </context>
  </mouse>
  <menu>
    <file>${escapedMenuPath}</file>
  </menu>
  <applications>
    <application class="*">
      <decor>no</decor>
      <maximized>yes</maximized>
      <focus>yes</focus>
    </application>
  </applications>
</openbox_config>
`;
}

export function createOpenboxConfig(dir) {
    const menuPath = path.join(dir, 'openbox-menu.xml');
    const rcPath = path.join(dir, 'openbox-rc.xml');
    fs.writeFileSync(menuPath, buildLockedOpenboxMenuXml(), { mode: 0o600 });
    fs.writeFileSync(rcPath, buildLockedOpenboxRcXml(menuPath), { mode: 0o600 });
    return { rcPath, menuPath };
}

export function buildXvncArgs({
    display,
    width,
    height,
    useUnixSocket = process.platform === 'linux',
    rfbUnixPath = null,
    rfbPort = null,
    allowClipboard = true,
    dpi = 96
}) {
    const clipFlag = allowClipboard ? '1' : '0';
    return [
        display,
        '-geometry', `${width}x${height}`,
        '-depth', '24',
        ...(useUnixSocket
            ? [
                '-rfbunixpath', rfbUnixPath,
                '-rfbunixmode', '0600',
                '-nolisten', 'tcp',
                '-rfbport', '-1'
            ]
            : [
                '-rfbport', String(rfbPort),
                '-localhost', 'yes'
            ]),
        '-SecurityTypes', 'None',
        '-AlwaysShared',
        `-AcceptCutText=${clipFlag}`,
        `-SendCutText=${clipFlag}`,
        '-dpi', String(dpi)
    ];
}

export function connectRfbEndpoint(endpoint, { timeoutMs = 5000 } = {}) {
    const connectOpts = typeof endpoint === 'string'
        ? { path: endpoint }
        : (endpoint && endpoint.path
            ? { path: endpoint.path }
            : { host: endpoint?.host || '127.0.0.1', port: Number(endpoint?.port) });

    return new Promise((resolve, reject) => {
        let settled = false;
        const sock = net.createConnection(connectOpts);
        if (timeoutMs > 0) {
            sock.setTimeout(timeoutMs);
        }
        const finish = (err) => {
            if (settled) return;
            settled = true;
            sock.setTimeout(0);
            if (err) {
                try { sock.destroy(); } catch {}
                reject(err);
            } else {
                resolve(sock);
            }
        };
        sock.once('connect', () => finish(null));
        sock.once('error', (err) => finish(err));
        sock.once('timeout', () => finish(new Error('RFB connection timed out')));
    });
}

export async function startXvncAndOpenbox({
    usedDisplays,
    workDir = null,
    width = 1440,
    height = 900,
    useUnixSocket = process.platform === 'linux',
    displayStart = DEFAULT_DISPLAY_START,
    displayEnd = DEFAULT_DISPLAY_END,
    tmpDirMode = 0o700,
    waitTimeoutMs = DEFAULT_WAIT_TIMEOUT_MS,
    openboxSettleMs = DEFAULT_OPENBOX_SETTLE_MS,
    terminateTimeoutMs = DEFAULT_TERMINATE_TIMEOUT_MS,
    allowClipboard = true,
    spawnImpl = spawn,
    waitForEndpointImpl = waitForEndpointOpen,
    checkPortFreeImpl = isTcpPortFree,
    pathExistsImpl = fs.existsSync,
    assertNotCancelled = null
}) {
    let slot = null;
    let reservedDisplay = false;
    let resolvedWorkDir = workDir || null;
    let createdTempDir = false;
    let xvncProc = null;
    let openboxProc = null;
    let xvncStderr = '';
    let xvncSpawnError = null;
    let openboxSpawnError = null;

    try {
        if (typeof assertNotCancelled === 'function') assertNotCancelled();
        slot = await allocateDisplaySlot(usedDisplays, {
            startNum: displayStart,
            endNum: displayEnd,
            useUnixSocket,
            checkPortFree: checkPortFreeImpl,
            pathExists: pathExistsImpl
        });
        reservedDisplay = true;

        if (typeof assertNotCancelled === 'function') assertNotCancelled();

        if (!resolvedWorkDir) {
            resolvedWorkDir = fs.mkdtempSync(path.join(os.tmpdir(), `cfx-vnc-${slot.displayNum}-`));
            createdTempDir = true;
        } else {
            fs.mkdirSync(resolvedWorkDir, { recursive: true, mode: tmpDirMode });
        }
        fs.chmodSync(resolvedWorkDir, tmpDirMode);

        const { rcPath, menuPath } = createOpenboxConfig(resolvedWorkDir);
        const rfbUnixPath = useUnixSocket ? path.join(resolvedWorkDir, 'vnc.sock') : null;
        const xvncArgs = buildXvncArgs({
            display: slot.display,
            width,
            height,
            useUnixSocket,
            rfbUnixPath,
            rfbPort: slot.rfbPort,
            allowClipboard
        });

        xvncProc = spawnImpl('Xvnc', xvncArgs, {
            stdio: ['ignore', 'ignore', 'pipe']
        });
        xvncProc.on?.('error', (err) => {
            xvncSpawnError = err;
        });
        xvncProc.stderr?.on('data', (chunk) => {
            xvncStderr = (xvncStderr + chunk.toString('utf8')).slice(-2000);
        });

        const endpoint = useUnixSocket
            ? { path: rfbUnixPath }
            : { host: '127.0.0.1', port: slot.rfbPort };

        await waitForEndpointImpl(endpoint, waitTimeoutMs);
        if (xvncSpawnError) throw xvncSpawnError;

        if (typeof assertNotCancelled === 'function') assertNotCancelled();

        openboxProc = spawnImpl('openbox', ['--config-file', rcPath, '--startup', '/bin/true'], {
            env: { ...process.env, DISPLAY: slot.display },
            stdio: 'ignore'
        });
        openboxProc.on?.('error', (err) => {
            openboxSpawnError = err;
        });

        if (openboxSettleMs > 0) {
            await new Promise((r) => setTimeout(r, openboxSettleMs));
        }
        if (openboxSpawnError) throw openboxSpawnError;

        if (typeof assertNotCancelled === 'function') assertNotCancelled();

        return {
            slot,
            display: slot.display,
            displayNum: slot.displayNum,
            rfbPort: useUnixSocket ? null : slot.rfbPort,
            rfbUnixPath,
            endpoint,
            workDir: resolvedWorkDir,
            rcPath,
            menuPath,
            xvncProc,
            openboxProc,
            getXvncStderr: () => xvncStderr
        };
    } catch (err) {
        await stopXvncAndOpenbox({
            xvncProc,
            openboxProc,
            workDir: createdTempDir || workDir ? resolvedWorkDir : null,
            displayNum: reservedDisplay && slot ? slot.displayNum : null,
            usedDisplays,
            terminateTimeoutMs,
            removeWorkDir: Boolean(createdTempDir || workDir)
        });
        if (xvncStderr && err && typeof err === 'object' && !String(err.message || '').includes('Xvnc')) {
            err.xvncStderr = xvncStderr;
        }
        throw err;
    }
}

export async function stopXvncAndOpenbox({
    xvncProc = null,
    openboxProc = null,
    workDir = null,
    displayNum = null,
    usedDisplays = null,
    terminateTimeoutMs = DEFAULT_TERMINATE_TIMEOUT_MS,
    removeWorkDir = true
} = {}) {
    await Promise.allSettled([
        terminateChildProcess(openboxProc, terminateTimeoutMs),
        terminateChildProcess(xvncProc, terminateTimeoutMs)
    ]);
    if (removeWorkDir && workDir) {
        try {
            fs.rmSync(workDir, { recursive: true, force: true });
        } catch {
            // best-effort cleanup
        }
    }
    if (displayNum !== null && displayNum !== undefined && usedDisplays instanceof Set) {
        usedDisplays.delete(displayNum);
    }
}

/**
 * Default local implementation of the StreamNodeAdapter contract:
 *   - nodeId: string
 *   - startSession(req): Promise<ActiveCloudStream>
 *   - stopSession(sessionId, reason?): Promise<{ stopped: boolean, revision?: number | null }>
 *   - attachRfbStream(sessionId, ws, meta?): Promise<boolean>
 *   - getHealth(): Promise<{ nodeId, activeSessions, maxSessions, loadAvg }>
 */
export function createLocalStreamNodeAdapter({
    nodeId = os.hostname() || 'local-node',
    displayStart = DEFAULT_DISPLAY_START,
    displayEnd = DEFAULT_DISPLAY_END,
    maxSessions = null,
    usedDisplays: providedUsedDisplays = null,
    useUnixSocket = process.platform === 'linux',
    tmpDirMode = 0o700,
    waitTimeoutMs = DEFAULT_WAIT_TIMEOUT_MS,
    openboxSettleMs = DEFAULT_OPENBOX_SETTLE_MS,
    terminateTimeoutMs = DEFAULT_TERMINATE_TIMEOUT_MS,
    spawnImpl = spawn,
    waitForEndpointImpl = waitForEndpointOpen,
    checkPortFreeImpl = isTcpPortFree,
    pathExistsImpl = fs.existsSync,
    connectRfbImpl = connectRfbEndpoint,
    launchBrowserImpl = null,
    nowImpl = () => Date.now()
} = {}) {
    const usedDisplays = providedUsedDisplays instanceof Set ? providedUsedDisplays : new Set();
    const resolvedMaxSessions = Number.isInteger(Number(maxSessions)) && Number(maxSessions) > 0
        ? Number(maxSessions)
        : Math.max(1, (displayEnd - displayStart) + 1);
    const sessions = new Map();

    async function startSession(req = {}) {
        if (sessions.size >= resolvedMaxSessions) {
            const err = new Error(`节点 ${nodeId} 已达到最大并发会话上限 (${resolvedMaxSessions})`);
            err.status = 503;
            err.code = 'node_capacity_exceeded';
            throw err;
        }
        const sessionId = String(req.sessionId || crypto.randomUUID()).trim();
        if (sessions.has(sessionId)) {
            return sessions.get(sessionId);
        }

        const width = Math.max(800, Math.min(3840, Number(req.width) || 1440));
        const height = Math.max(600, Math.min(2160, Number(req.height) || 900));
        const allowClipboard = req.clipboardMode !== 'disabled';

        const displayCtx = await startXvncAndOpenbox({
            usedDisplays,
            workDir: req.workDir || null,
            width,
            height,
            useUnixSocket,
            displayStart,
            displayEnd,
            tmpDirMode,
            waitTimeoutMs,
            openboxSettleMs,
            terminateTimeoutMs,
            allowClipboard,
            spawnImpl,
            waitForEndpointImpl,
            checkPortFreeImpl,
            pathExistsImpl
        });

        let browserHandle = null;
        try {
            const launcher = typeof req.launchBrowserImpl === 'function'
                ? req.launchBrowserImpl
                : launchBrowserImpl;
            if (typeof launcher === 'function') {
                browserHandle = await launcher({
                    ...req,
                    sessionId,
                    display: displayCtx.display,
                    displayNum: displayCtx.displayNum,
                    width,
                    height,
                    workDir: displayCtx.workDir
                });
            }
        } catch (err) {
            await stopXvncAndOpenbox({
                xvncProc: displayCtx.xvncProc,
                openboxProc: displayCtx.openboxProc,
                workDir: displayCtx.workDir,
                displayNum: displayCtx.displayNum,
                usedDisplays,
                terminateTimeoutMs
            });
            throw err;
        }

        const startedAtMs = nowImpl();
        const session = {
            nodeId,
            sessionId,
            subjectId: req.subjectId || req.accountId || req.profileId || null,
            tenantId: req.tenantId || 'default',
            productId: req.productId || 'platform-studio',
            display: displayCtx.display,
            displayNum: displayCtx.displayNum,
            rfbPort: displayCtx.rfbPort,
            rfbUnixPath: displayCtx.rfbUnixPath,
            endpoint: displayCtx.endpoint,
            width,
            height,
            workDir: displayCtx.workDir,
            xvncProc: displayCtx.xvncProc,
            openboxProc: displayCtx.openboxProc,
            browserHandle,
            wsClients: new Set(),
            startedAt: new Date(startedAtMs).toISOString(),
            startedAtMs,
            status: 'running',
            closing: false
        };
        sessions.set(sessionId, session);
        return session;
    }

    async function stopSession(sessionId, reason = 'stopped') {
        const key = String(sessionId || '').trim();
        const session = sessions.get(key);
        if (!session) {
            return { stopped: true, hadSession: false, revision: null };
        }
        if (session.closing) {
            return { stopped: true, hadSession: true, revision: null };
        }
        session.closing = true;
        session.status = 'stopping';
        sessions.delete(key);

        for (const entry of [...session.wsClients]) {
            try { entry.ws.close?.(4003, reason); } catch {}
            try { entry.ws.terminate?.(); } catch {}
            try { entry.rfbSocket?.destroy?.(); } catch {}
        }
        session.wsClients.clear();

        let revision = null;
        if (session.browserHandle) {
            // Strictly graceful browser shutdown — NEVER SIGKILL active browser (AGENTS.md §5)
            try {
                if (typeof session.browserHandle.gracefulStop === 'function') {
                    const stopOut = await session.browserHandle.gracefulStop(reason);
                    if (stopOut?.revision !== undefined) revision = stopOut.revision;
                } else if (typeof session.browserHandle.stop === 'function') {
                    const stopOut = await session.browserHandle.stop(reason);
                    if (stopOut?.revision !== undefined) revision = stopOut.revision;
                } else if (typeof session.browserHandle.close === 'function') {
                    await session.browserHandle.close();
                }
            } catch {
                // Always finish Xvnc/openbox teardown even if browser stop reported error
            }
        }

        await stopXvncAndOpenbox({
            xvncProc: session.xvncProc,
            openboxProc: session.openboxProc,
            workDir: session.workDir,
            displayNum: session.displayNum,
            usedDisplays,
            terminateTimeoutMs
        });

        session.status = 'stopped';
        return { stopped: true, hadSession: true, revision };
    }

    async function attachRfbStream(sessionId, ws, meta = {}) {
        const session = sessions.get(String(sessionId || '').trim());
        if (!session || session.closing || !ws) {
            return false;
        }
        const rfbSocket = await connectRfbImpl(session.endpoint);
        const entry = {
            ws,
            rfbSocket,
            userId: meta?.userId ?? null,
            sessionId: meta?.sessionId ?? session.sessionId,
            attachedAt: new Date(nowImpl()).toISOString()
        };
        session.wsClients.add(entry);

        let cleaned = false;
        const cleanup = () => {
            if (cleaned) return;
            cleaned = true;
            session.wsClients.delete(entry);
            try { rfbSocket.destroy(); } catch {}
        };

        rfbSocket.on?.('data', (chunk) => {
            if (ws.readyState === 1 || typeof ws.send === 'function') {
                try { ws.send(chunk); } catch { cleanup(); }
            }
        });
        rfbSocket.once?.('close', () => {
            session.wsClients.delete(entry);
            try { ws.close?.(1000, 'rfb_closed'); } catch {}
        });
        rfbSocket.on?.('error', () => {
            cleanup();
            try { ws.close?.(1011, 'rfb_error'); } catch {}
        });

        ws.on?.('message', (data) => {
            const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
            try { rfbSocket.write(buf); } catch { cleanup(); }
        });
        ws.once?.('close', cleanup);
        ws.on?.('error', cleanup);
        return true;
    }

    async function getHealth() {
        const load = typeof os.loadavg === 'function' ? os.loadavg() : [0];
        let activeCount = 0;
        for (const s of sessions.values()) {
            if (!s.closing) activeCount += 1;
        }
        return {
            nodeId,
            activeSessions: activeCount,
            maxSessions: resolvedMaxSessions,
            loadAvg: Number(load[0]) || 0
        };
    }

    function getSession(sessionId) {
        const s = sessions.get(String(sessionId || '').trim());
        return s && !s.closing ? s : null;
    }

    function listSessions() {
        return [...sessions.values()]
            .filter((s) => !s.closing)
            .map((s) => ({
                nodeId: s.nodeId,
                sessionId: s.sessionId,
                subjectId: s.subjectId,
                tenantId: s.tenantId,
                productId: s.productId,
                display: s.display,
                displayNum: s.displayNum,
                width: s.width,
                height: s.height,
                status: s.status,
                startedAt: s.startedAt,
                viewers: s.wsClients.size
            }));
    }

    async function shutdownAll(reason = 'node_shutdown') {
        const ids = [...sessions.keys()];
        await Promise.allSettled(ids.map((id) => stopSession(id, reason)));
    }

    return {
        nodeId,
        startSession,
        stopSession,
        attachRfbStream,
        getHealth,
        getSession,
        listSessions,
        shutdownAll
    };
}

export function createCloudBrowserRuntime(opts = {}) {
    const defaultAdapter = createLocalStreamNodeAdapter(opts);
    return {
        defaultAdapter,
        createLocalStreamNodeAdapter,
        allocateDisplaySlot,
        buildLockedOpenboxMenuXml,
        buildLockedOpenboxRcXml,
        buildXvncArgs,
        connectRfbEndpoint,
        createOpenboxConfig,
        isProcessAlive,
        isTcpPortFree,
        startXvncAndOpenbox,
        stopXvncAndOpenbox,
        terminateChildProcess,
        waitForEndpointOpen
    };
}
