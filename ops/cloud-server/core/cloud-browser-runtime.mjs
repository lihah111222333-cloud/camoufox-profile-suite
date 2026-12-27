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
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __runtimeFilename = fileURLToPath(import.meta.url);
const __runtimeDirname = path.dirname(__runtimeFilename);

export const DEFAULT_DISPLAY_START = 40;
export const DEFAULT_DISPLAY_END = 199;
export const DEFAULT_CONNECT_ATTEMPT_TIMEOUT_MS = 1000;
export const DEFAULT_TERMINATE_TIMEOUT_MS = 1500;
export const DEFAULT_OPENBOX_SETTLE_MS = 250;
export const DEFAULT_WAIT_TIMEOUT_MS = 8000;
export const RFB_WS_HIGH_WATERMARK = 512 * 1024;
export const RFB_WS_LOW_WATERMARK = 128 * 1024;
export const WS_CLOSE_GRACE_MS = 200;

function closeWsGracefullyThenTerminate(ws, code = 4003, reason = 'stopped', graceMs = WS_CLOSE_GRACE_MS) {
    if (!ws) return;
    const cleanReason = String(reason || 'stopped').slice(0, 120);
    try { ws.close?.(code, cleanReason); } catch {}
    if (typeof ws.terminate === 'function') {
        const timer = setTimeout(() => {
            try {
                if (ws.readyState !== 3) {
                    ws.terminate();
                }
            } catch {}
        }, Math.max(10, Number(graceMs) || WS_CLOSE_GRACE_MS));
        timer.unref?.();
    }
}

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
            sessionMode: req.sessionMode === 'ephemeral' ? 'ephemeral' : 'persistent',
            subjectId: req.subjectId || req.accountId || req.profileId || null,
            profileId: browserHandle?.profileId || req.profileId || null,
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
            ephemeralRoot: browserHandle?.ephemeralRoot || null,
            exitSummary: browserHandle?.exitSummary || null,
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

    function disconnectSessionSockets(sessionId, { closeCode = 4003, reason = 'force_kicked' } = {}) {
        const key = String(sessionId || '').trim();
        const session = sessions.get(key);
        if (!session) return 0;
        let disconnected = 0;
        for (const entry of [...session.wsClients]) {
            disconnected += 1;
            closeWsGracefullyThenTerminate(entry.ws, closeCode, reason);
            try { entry.rfbSocket?.destroy?.(); } catch {}
        }
        session.wsClients.clear();
        return disconnected;
    }

    async function stopSession(sessionId, reason = 'stopped') {
        const key = String(sessionId || '').trim();
        const session = sessions.get(key);
        if (!session) {
            return {
                stopped: true,
                hadSession: false,
                revision: null,
                stateSaved: false,
                ephemeralDestroyed: false,
                promoted: false,
                promotedSubjectId: null,
                promotedProfileId: null,
                promoteError: null,
                promoteErrorCode: null
            };
        }
        if (session.closing) {
            return {
                stopped: true,
                hadSession: true,
                revision: null,
                stateSaved: false,
                ephemeralDestroyed: false,
                promoted: false,
                promotedSubjectId: null,
                promotedProfileId: null,
                promoteError: null,
                promoteErrorCode: null
            };
        }
        session.closing = true;
        session.status = 'stopping';
        sessions.delete(key);

        for (const entry of [...session.wsClients]) {
            closeWsGracefullyThenTerminate(entry.ws, 4003, reason);
            try { entry.rfbSocket?.destroy?.(); } catch {}
        }
        session.wsClients.clear();

        let revision = null;
        let stateSaved = false;
        let ephemeralDestroyed = false;
        let promoted = false;
        let promotedSubjectId = null;
        let promotedProfileId = null;
        let promoteError = null;
        let promoteErrorCode = null;
        if (session.browserHandle) {
            // Strictly graceful browser shutdown — NEVER SIGKILL active browser (AGENTS.md §5)
            try {
                let stopOut = null;
                if (typeof session.browserHandle.gracefulStop === 'function') {
                    stopOut = await session.browserHandle.gracefulStop(reason);
                } else if (typeof session.browserHandle.stop === 'function') {
                    stopOut = await session.browserHandle.stop(reason);
                } else if (typeof session.browserHandle.close === 'function') {
                    await session.browserHandle.close();
                }
                if (stopOut && typeof stopOut === 'object') {
                    if (stopOut.revision !== undefined) revision = stopOut.revision;
                    if (stopOut.stateSaved !== undefined) stateSaved = Boolean(stopOut.stateSaved);
                    if (stopOut.ephemeralDestroyed !== undefined) ephemeralDestroyed = Boolean(stopOut.ephemeralDestroyed);
                    if (stopOut.promoted !== undefined) promoted = Boolean(stopOut.promoted);
                    if (stopOut.promotedSubjectId !== undefined) promotedSubjectId = stopOut.promotedSubjectId ?? null;
                    if (stopOut.promotedProfileId !== undefined) promotedProfileId = stopOut.promotedProfileId ?? null;
                    if (stopOut.promoteError !== undefined) promoteError = stopOut.promoteError ?? null;
                    if (stopOut.promoteErrorCode !== undefined) promoteErrorCode = stopOut.promoteErrorCode ?? null;
                }
            } catch (err) {
                // Always finish Xvnc/openbox teardown even if browser stop/promote reported error
                if (err && typeof err === 'object') {
                    if (err.promoteError) {
                        promoteError = String(err.promoteError);
                        promoteErrorCode = err.promoteErrorCode
                            ? String(err.promoteErrorCode)
                            : (err.code ? String(err.code) : null);
                    } else if (
                        err.code
                        && /(?:promote|persistence_storage|symlink_escape|environment_in_use)/i.test(String(err.code))
                    ) {
                        promoteError = err.message ? String(err.message) : 'promote_failed';
                        promoteErrorCode = String(err.code);
                    }
                }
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
        return {
            stopped: true,
            hadSession: true,
            revision,
            stateSaved,
            ephemeralDestroyed,
            promoted,
            promotedSubjectId,
            promotedProfileId,
            promoteError,
            promoteErrorCode
        };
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
        let rfbPaused = false;
        let wsPaused = false;
        const cleanup = () => {
            if (cleaned) return;
            cleaned = true;
            session.wsClients.delete(entry);
            try { rfbSocket.destroy(); } catch {}
        };

        rfbSocket.on?.('data', (chunk) => {
            if (ws.readyState !== 1) return;
            try {
                const trackBackpressure = typeof ws.bufferedAmount === 'number' && typeof ws.send === 'function' && ws.send.length >= 2;
                if (trackBackpressure && ws.bufferedAmount > RFB_WS_HIGH_WATERMARK && !rfbPaused) {
                    rfbPaused = true;
                    rfbSocket.pause?.();
                }
                if (trackBackpressure) {
                    ws.send(chunk, { binary: true }, () => {
                        if (rfbPaused && ws.bufferedAmount < RFB_WS_LOW_WATERMARK && !rfbSocket.destroyed) {
                            rfbPaused = false;
                            rfbSocket.resume?.();
                        }
                    });
                } else {
                    ws.send(chunk);
                }
            } catch {
                cleanup();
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
            if (rfbSocket.destroyed) return;
            const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
            try {
                const ok = rfbSocket.write(buf);
                if (ok === false && !wsPaused) {
                    wsPaused = true;
                    try { ws.pause?.(); } catch {}
                    rfbSocket.once?.('drain', () => {
                        wsPaused = false;
                        if (ws.readyState === 1) {
                            try { ws.resume?.(); } catch {}
                        }
                    });
                }
            } catch {
                cleanup();
            }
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
        disconnectSessionSockets,
        attachRfbStream,
        getHealth,
        getSession,
        listSessions,
        shutdownAll
    };
}

// ---------------------------------------------------------------------------
// OAuth Callback URL Matching, Payload Extraction & Ephemeral Camoufox Launcher
// ---------------------------------------------------------------------------

function isLoopbackHostname(hostname) {
    const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
    return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h.startsWith('127.');
}

function redactRuntimeProxySummary(rawProxy) {
    if (!rawProxy) return null;
    if (typeof rawProxy === 'string') {
        const trimmed = rawProxy.trim();
        if (!trimmed) return null;
        try {
            const parsed = new URL(trimmed);
            if (parsed.username || parsed.password) {
                const pathPart = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '';
                return { proxy: `${parsed.protocol}//[REDACTED]@${parsed.host}${pathPart}`.slice(0, 160) };
            }
            return { proxy: `${parsed.protocol}//${parsed.host}`.slice(0, 160) };
        } catch {
            // Greedy up to the last '@' inside authority so passwords containing raw '@' never leak
            const clean = trimmed
                .replace(/((?:socks5h?|socks4a?|https?):\/\/)([^/\s"'<>]+)@/gi, '$1[REDACTED]@')
                .slice(0, 160);
            return clean ? { proxy: clean } : null;
        }
    }
    if (typeof rawProxy === 'object' && !Array.isArray(rawProxy)) {
        if (typeof rawProxy.server === 'string' && rawProxy.server.trim()) {
            return redactRuntimeProxySummary(rawProxy.server);
        }
        const scheme = String(rawProxy.type || rawProxy.kind || 'socks5').trim().toLowerCase();
        const host = String(rawProxy.host || '').trim();
        const port = Number(rawProxy.port);
        if (host && Number.isInteger(port) && port > 0 && port <= 65535) {
            return { proxy: `${scheme}://${host}:${port}` };
        }
    }
    return null;
}

function normalizeRuntimeProxyForEngine(rawProxy) {
    if (!rawProxy) return null;
    if (typeof rawProxy === 'string') {
        const trimmed = rawProxy.trim();
        return trimmed ? trimmed.replace(/^socks5h:\/\//i, 'socks5://') : null;
    }
    if (typeof rawProxy === 'object' && !Array.isArray(rawProxy)) {
        if (typeof rawProxy.server === 'string' && rawProxy.server.trim()) {
            return {
                server: rawProxy.server.trim().replace(/^socks5h:\/\//i, 'socks5://'),
                ...(rawProxy.username !== undefined ? { username: String(rawProxy.username) } : {}),
                ...(rawProxy.password !== undefined ? { password: String(rawProxy.password) } : {})
            };
        }
        const host = String(rawProxy.host || '').trim();
        const port = Number(rawProxy.port);
        if (host && Number.isInteger(port) && port > 0 && port <= 65535) {
            const scheme = String(rawProxy.type || rawProxy.kind || 'socks5').trim().toLowerCase().replace(/^socks5h$/i, 'socks5');
            const bracketed = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
            return {
                server: `${scheme}://${bracketed}:${port}`,
                ...(rawProxy.username !== undefined ? { username: String(rawProxy.username) } : {}),
                ...(rawProxy.password !== undefined ? { password: String(rawProxy.password) } : {})
            };
        }
    }
    return null;
}

function compilePatternMatcher(rawPattern) {
    const pattern = String(rawPattern || '').trim();
    if (!pattern) return null;
    if (pattern.length >= 2 && pattern.startsWith('/') && pattern.endsWith('/')) {
        const body = pattern.slice(1, -1);
        if (body.length > 0 && body.length <= 256) {
            try {
                const re = new RegExp(body, 'i');
                return (urlStr, parsed) => re.test(urlStr) || re.test(`${parsed.origin}${parsed.pathname}`);
            } catch {
                // fall back to literal/glob matching
            }
        }
    }
    if (pattern.includes('*')) {
        const escaped = pattern
            .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
            .replace(/\*/g, '.*');
        try {
            const re = new RegExp(`^${escaped}$`, 'i');
            return (urlStr, parsed) => re.test(urlStr) || re.test(`${parsed.origin}${parsed.pathname}`) || re.test(parsed.pathname);
        } catch {
            return null;
        }
    }
    const lower = pattern.toLowerCase();
    return (urlStr, parsed) => {
        const fullLower = urlStr.toLowerCase();
        const baseLower = `${parsed.origin}${parsed.pathname}`.toLowerCase();
        return fullLower.startsWith(lower)
            || baseLower === lower
            || baseLower.startsWith(lower)
            || parsed.pathname.toLowerCase() === lower
            || parsed.pathname.toLowerCase().startsWith(lower);
    };
}

export function matchCallbackUrl(rawUrl, captureCallback) {
    if (!rawUrl || !captureCallback || typeof captureCallback !== 'object') return false;
    let parsed;
    try {
        parsed = new URL(String(rawUrl));
    } catch {
        return false;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;

    const rawPattern = captureCallback.urlPattern || captureCallback.callbackPattern || '';
    const patternMatcher = compilePatternMatcher(rawPattern);
    const redirectHosts = Array.isArray(captureCallback.redirectHosts)
        ? captureCallback.redirectHosts.map((h) => String(h || '').trim().toLowerCase()).filter(Boolean)
        : [];
    const loopbackPorts = Array.isArray(captureCallback.loopbackPorts)
        ? captureCallback.loopbackPorts.map((p) => Number(p)).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
        : [];

    if (!patternMatcher && redirectHosts.length === 0 && loopbackPorts.length === 0) {
        return false;
    }

    const hostname = parsed.hostname.toLowerCase();
    const hostWithPort = parsed.host.toLowerCase();
    const effectivePort = parsed.port
        ? Number(parsed.port)
        : (parsed.protocol === 'https:' ? 443 : 80);

    if (loopbackPorts.length > 0 && isLoopbackHostname(hostname) && loopbackPorts.includes(effectivePort)) {
        if (!patternMatcher) return true;
        const patternPinsExternalHost = /^https?:\/\/(?!127\.|localhost\b|\[::1\])/i.test(String(rawPattern).trim());
        if (patternPinsExternalHost) return true;
        return patternMatcher(parsed.href, parsed);
    }

    if (redirectHosts.length > 0) {
        const hostMatched = redirectHosts.some((allowed) => allowed === hostname || allowed === hostWithPort);
        if (hostMatched) {
            return patternMatcher ? patternMatcher(parsed.href, parsed) : true;
        }
        return false;
    }

    return patternMatcher ? patternMatcher(parsed.href, parsed) : false;
}

export function extractCallbackPayload(rawUrl, { nowImpl = () => Date.now() } = {}) {
    const parsed = new URL(String(rawUrl));
    const params = {};
    for (const [k, v] of parsed.searchParams.entries()) {
        params[k] = v;
    }
    // Support OAuth implicit/hybrid hash fragment parameters when present (without clobbering query params)
    if (parsed.hash && parsed.hash.length > 1) {
        const rawFrag = parsed.hash.slice(1);
        if (rawFrag.includes('=')) {
            const fragParams = new URLSearchParams(rawFrag);
            for (const [k, v] of fragParams.entries()) {
                if (!(k in params)) params[k] = v;
            }
        }
    }
    return {
        url: parsed.href,
        origin: parsed.origin,
        pathname: parsed.pathname,
        code: typeof params.code === 'string' && params.code.length > 0 ? params.code : null,
        state: typeof params.state === 'string' && params.state.length > 0 ? params.state : null,
        error: typeof params.error === 'string' && params.error.length > 0 ? params.error : null,
        errorDescription: typeof params.error_description === 'string' && params.error_description.length > 0
            ? params.error_description
            : null,
        params,
        capturedAt: new Date(nowImpl()).toISOString()
    };
}

async function loadDefaultBrowserSessionEngine() {
    const candidates = [
        path.resolve(__runtimeDirname, '..', '..', '..', 'fingerprint', 'src', 'camoufox', 'browser-session-engine.mjs'),
        path.resolve(__runtimeDirname, '..', '..', 'src', 'camoufox', 'browser-session-engine.mjs'),
        path.resolve(__runtimeDirname, '..', '..', '..', 'src', 'camoufox', 'browser-session-engine.mjs')
    ];
    for (const cand of candidates) {
        if (!fs.existsSync(cand)) continue;
        const mod = await import(pathToFileURL(cand).href);
        if (typeof mod?.createBrowserSessionEngine === 'function') {
            return mod.createBrowserSessionEngine();
        }
    }
    throw new Error(`Unable to locate L0 browser-session-engine.mjs from ${__runtimeDirname}`);
}

async function startLoopbackCallbackListeners(ports, captureCallback, onHit, { host = '127.0.0.1' } = {}) {
    const servers = [];
    const openSockets = new Set();
    const seenPorts = new Set();

    for (const rawPort of ports) {
        const port = Number(rawPort);
        if (!Number.isInteger(port) || port < 1 || port > 65535 || seenPorts.has(port)) continue;
        seenPorts.add(port);

        const srv = http.createServer((req, res) => {
            const reqUrl = `http://${req.headers.host || `${host}:${port}`}${req.url || '/'}`;
            if (matchCallbackUrl(reqUrl, captureCallback)) {
                onHit(reqUrl);
                const html = '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>OAuth 回调已捕获</title></head><body style="margin:0;background:#0b0e14;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh"><main style="text-align:center;padding:24px"><h2 style="margin:0 0 8px;color:#4ade80">授权回调已安全捕获</h2><p style="color:#94a3b8;font-size:13px">回调结果已加密回传至业务平台，可等待窗口自动关闭。</p></main></body></html>';
                res.writeHead(200, {
                    'Content-Type': 'text/html; charset=utf-8',
                    'Cache-Control': 'no-store'
                });
                res.end(html);
                return;
            }
            res.writeHead(204);
            res.end();
        });
        srv.on('connection', (sock) => {
            openSockets.add(sock);
            sock.on('error', () => {});
            sock.once('close', () => openSockets.delete(sock));
        });
        srv.on('error', () => {});

        try {
            await new Promise((resolve, reject) => {
                srv.once('error', reject);
                srv.listen(port, host, () => {
                    srv.removeListener('error', reject);
                    resolve();
                });
            });
            servers.push(srv);
        } catch {
            try { srv.close(); } catch {}
        }
    }

    return {
        servers,
        async closeAll() {
            for (const sock of [...openSockets]) {
                try { sock.destroy(); } catch {}
            }
            openSockets.clear();
            await Promise.allSettled(
                servers.map((srv) => new Promise((resolve) => {
                    try { srv.closeAllConnections?.(); } catch {}
                    srv.close(() => resolve());
                }))
            );
        }
    };
}

/**
 * Real visual Camoufox browser launcher for Cloud BaaS sessions supporting:
 *   - sessionMode: 'ephemeral' (0o700 tmp profile dir, burned on gracefulStop) | 'persistent'
 *   - Direct navigation to validated startUrl
 *   - OAuth callback URL capture (Playwright frame navigation + optional loopback HTTP listener)
 *   - Optional onPromoteSnapshot hook before ephemeral destruction
 *   - Strictly graceful browser shutdown (AGENTS.md §5: never SIGKILL active Camoufox)
 */
export function createCamoufoxEphemeralLauncher({
    sessionEngine = null,
    loadSessionEngineImpl = loadDefaultBrowserSessionEngine,
    tmpRoot = null,
    persistentProfilesDir = null,
    onCallbackCaptured: defaultOnCallback = null,
    onPromoteSnapshot: defaultOnPromote = null,
    loopbackHost = '127.0.0.1',
    nowImpl = () => Date.now()
} = {}) {
    return async function launchCamoufoxSession(ctx = {}) {
        const sessionId = String(ctx.sessionId || crypto.randomUUID()).trim();
        const sessionMode = ctx.sessionMode === 'persistent' ? 'persistent' : 'ephemeral';
        const isEphemeral = sessionMode === 'ephemeral';
        const profileId = String(
            ctx.profileId || ctx.subjectId || (isEphemeral ? `eph-${sessionId.slice(0, 12)}` : `acct-${sessionId.slice(0, 12)}`)
        ).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80) || `eph-${sessionId.slice(0, 12)}`;

        let ephemeralRoot = null;
        let profilesDir = ctx.profilesDir || persistentProfilesDir || null;
        if (isEphemeral) {
            const baseTmp = tmpRoot ? path.resolve(tmpRoot) : os.tmpdir();
            fs.mkdirSync(baseTmp, { recursive: true });
            ephemeralRoot = fs.mkdtempSync(path.join(baseTmp, 'cfx-ephemeral-'));
            fs.chmodSync(ephemeralRoot, 0o700);
            profilesDir = ephemeralRoot;
        } else if (profilesDir) {
            fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });
        }

        const captureCallback = ctx.captureCallback && typeof ctx.captureCallback === 'object'
            ? ctx.captureCallback
            : null;
        const onCallback = typeof ctx.onCallbackCaptured === 'function'
            ? ctx.onCallbackCaptured
            : defaultOnCallback;
        const onPromote = typeof ctx.onPromoteSnapshot === 'function'
            ? ctx.onPromoteSnapshot
            : defaultOnPromote;

        let callbackCaptured = false;
        const capturedCallbacks = [];
        const handlePotentialCallbackUrl = (candidateUrl) => {
            if (!captureCallback || callbackCaptured) return false;
            if (!matchCallbackUrl(candidateUrl, captureCallback)) return false;
            callbackCaptured = true;
            const payload = extractCallbackPayload(candidateUrl, { nowImpl });
            payload.autoCloseOnCallback = Boolean(captureCallback.autoCloseOnCallback);
            capturedCallbacks.push(payload);
            if (typeof onCallback === 'function') {
                try {
                    Promise.resolve(onCallback(payload)).catch(() => {});
                } catch {
                    // callback handler error must not crash browser runtime
                }
            }
            return true;
        };

        let loopbackGroup = null;
        let managed = null;

        try {
            if (captureCallback && Array.isArray(captureCallback.loopbackPorts) && captureCallback.loopbackPorts.length > 0) {
                loopbackGroup = await startLoopbackCallbackListeners(
                    captureCallback.loopbackPorts,
                    captureCallback,
                    handlePotentialCallbackUrl,
                    { host: loopbackHost }
                );
            }

            const engine = sessionEngine || await loadSessionEngineImpl();
            const rawProxy = ctx.proxy ?? ctx.proxyOverride ?? null;
            const normalizedProxy = normalizeRuntimeProxyForEngine(rawProxy);
            const preset = ctx.fingerprintPreset && typeof ctx.fingerprintPreset === 'object'
                ? ctx.fingerprintPreset
                : (typeof ctx.fingerprintPreset === 'string' && ctx.fingerprintPreset.trim()
                    ? { presetId: ctx.fingerprintPreset.trim() }
                    : {});

            const width = Math.max(800, Math.min(3840, Number(ctx.width || preset.width) || 1440));
            const height = Math.max(600, Math.min(2160, Number(ctx.height || preset.height) || 900));

            const resolvedTimezoneId = preset.timezoneId || preset.timezone || '';
            const launchSpec = {
                id: profileId,
                profileId,
                key: ctx.subjectId || sessionId,
                proxy: normalizedProxy,
                options: {
                    ...(preset.os ? { os: preset.os } : {}),
                    ...(preset.country ? { country: preset.country } : {}),
                    ...(preset.locale ? { locale: preset.locale } : {}),
                    ...(resolvedTimezoneId ? { timezoneId: resolvedTimezoneId } : {}),
                    ...(preset.presetId ? { presetId: preset.presetId } : {}),
                    ...(normalizedProxy ? { geoip: false } : {}),
                    window: [width, height],
                    ...(ctx.display ? { env: { ...process.env, DISPLAY: ctx.display } } : {})
                }
            };

            managed = await engine.launch(launchSpec, {
                displayMode: ctx.display ? 'headed' : 'xvfb',
                profilesDir,
                proxy: normalizedProxy,
                browserExtensions: Array.isArray(ctx.browserExtensions) ? ctx.browserExtensions : []
            });

            const playwrightCtx = typeof managed?.getPlaywrightContext === 'function'
                ? managed.getPlaywrightContext()
                : null;

            const attachPageCapture = (page) => {
                if (!page || !captureCallback) return;
                page.on?.('framenavigated', (frame) => {
                    try {
                        const frameUrl = typeof frame?.url === 'function' ? frame.url() : '';
                        if (frameUrl) handlePotentialCallbackUrl(frameUrl);
                    } catch {}
                });
                page.on?.('request', (req) => {
                    try {
                        const reqUrl = typeof req?.url === 'function' ? req.url() : '';
                        if (reqUrl) handlePotentialCallbackUrl(reqUrl);
                    } catch {}
                });
            };

            let stopped = false;
            let navigationPromise = null;
            if (playwrightCtx) {
                const existingPages = typeof playwrightCtx.pages === 'function' ? playwrightCtx.pages() : [];
                for (const p of existingPages) attachPageCapture(p);
                playwrightCtx.on?.('page', attachPageCapture);

                if (ctx.startUrl) {
                    const targetPage = existingPages[0]
                        || (typeof playwrightCtx.newPage === 'function' ? await playwrightCtx.newPage() : null);
                    if (targetPage) {
                        attachPageCapture(targetPage);
                        if (typeof targetPage.goto === 'function') {
                            // Kick off navigation after capture listeners are attached without blocking session creation on slow hosts
                            navigationPromise = Promise.resolve(
                                targetPage.goto(ctx.startUrl, { waitUntil: 'domcontentloaded' })
                            )
                                .then(() => {
                                    if (stopped) return;
                                    const finalUrl = typeof targetPage.url === 'function' ? targetPage.url() : '';
                                    if (finalUrl) handlePotentialCallbackUrl(finalUrl);
                                })
                                .catch(() => {});
                        }
                    }
                }
            }

            return {
                sessionId,
                profileId: managed?.profileId || profileId,
                sessionMode,
                ephemeralRoot,
                specHash: managed?.specHash || null,
                exitSummary: redactRuntimeProxySummary(rawProxy),
                capturedCallbacks,
                navigationPromise,
                managed,
                async gracefulStop(reason = 'stopped') {
                    if (stopped) {
                        return {
                            stateSaved: false,
                            revision: null,
                            ephemeralDestroyed: isEphemeral,
                            promoted: false,
                            promotedSubjectId: null,
                            promotedProfileId: null,
                            promoteError: null,
                            promoteErrorCode: null
                        };
                    }
                    stopped = true;
                    let stopOut = { stateSaved: false, revision: null };
                    let promoted = false;
                    let promotedSubjectId = null;
                    let promotedProfileId = null;
                    let promoteError = null;
                    let promoteErrorCode = null;
                    try {
                        if (loopbackGroup) {
                            await loopbackGroup.closeAll();
                            loopbackGroup = null;
                        }
                        if (managed && typeof managed.gracefulStop === 'function') {
                            stopOut = (await managed.gracefulStop(reason)) || stopOut;
                        }
                        const effectivePromote = typeof ctx.getPromoteConfig === 'function'
                            ? ctx.getPromoteConfig()
                            : ctx.promoteOnClose;
                        if (
                            isEphemeral
                            && ephemeralRoot
                            && reason !== 'launch_failed'
                            && effectivePromote
                            && typeof onPromote === 'function'
                        ) {
                            const onlyOnCallback = Boolean(
                                typeof effectivePromote === 'object'
                                && effectivePromote !== null
                                && !Array.isArray(effectivePromote)
                                && effectivePromote.onlyOnCallback === true
                            );
                            const effectiveCallbackCaptured = callbackCaptured
                                || (typeof ctx.getCallbackCaptured === 'function' && Boolean(ctx.getCallbackCaptured()));
                            if (!onlyOnCallback || effectiveCallbackCaptured) {
                                try {
                                    const promRes = await onPromote({
                                        sessionId,
                                        tenantId: ctx.tenantId,
                                        subjectId: ctx.subjectId,
                                        profileId: managed?.profileId || profileId,
                                        profileDir: ephemeralRoot,
                                        reason,
                                        specHash: managed?.specHash || null,
                                        callbackCaptured: effectiveCallbackCaptured,
                                        promoteConfig: effectivePromote
                                    });
                                    if (promRes && typeof promRes === 'object') {
                                        promoted = promRes.promoted !== undefined ? Boolean(promRes.promoted) : true;
                                        if (promoted) {
                                            promotedSubjectId = promRes.subjectId ?? promRes.promotedSubjectId ?? null;
                                            promotedProfileId = promRes.profileId ?? promRes.promotedProfileId ?? null;
                                        } else {
                                            if (promRes.promoteError) promoteError = String(promRes.promoteError);
                                            if (promRes.promoteErrorCode) promoteErrorCode = String(promRes.promoteErrorCode);
                                        }
                                        if (promRes.revision !== undefined) {
                                            stopOut = { ...stopOut, revision: promRes.revision };
                                        }
                                    } else {
                                        promoted = promRes !== false;
                                    }
                                } catch (err) {
                                    promoted = false;
                                    promotedSubjectId = null;
                                    promotedProfileId = null;
                                    promoteError = err?.message ? String(err.message) : 'promote_failed';
                                    promoteErrorCode = err?.code ? String(err.code) : null;
                                }
                            }
                        }
                    } finally {
                        if (isEphemeral && ephemeralRoot) {
                            try {
                                fs.rmSync(ephemeralRoot, { recursive: true, force: true });
                            } catch {
                                // best-effort cleanup
                            }
                        }
                    }
                    return {
                        stateSaved: Boolean(stopOut?.stateSaved),
                        revision: stopOut?.revision ?? null,
                        ephemeralDestroyed: isEphemeral,
                        promoted,
                        promotedSubjectId,
                        promotedProfileId,
                        promoteError,
                        promoteErrorCode
                    };
                }
            };
        } catch (err) {
            if (loopbackGroup) {
                try { await loopbackGroup.closeAll(); } catch {}
            }
            if (managed && typeof managed.gracefulStop === 'function') {
                try { await managed.gracefulStop('launch_failed'); } catch {}
            }
            if (isEphemeral && ephemeralRoot) {
                try { fs.rmSync(ephemeralRoot, { recursive: true, force: true }); } catch {}
            }
            throw err;
        }
    };
}

export function createCloudBrowserRuntime(opts = {}) {
    const defaultAdapter = createLocalStreamNodeAdapter(opts);
    return {
        defaultAdapter,
        createLocalStreamNodeAdapter,
        createCamoufoxEphemeralLauncher,
        matchCallbackUrl,
        extractCallbackPayload,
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
