import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function loadCloudBrowserRuntimeModule() {
    const candidates = [
        path.resolve(__dirname, 'core', 'cloud-browser-runtime.mjs'),
        path.resolve(process.cwd(), 'ops', 'cloud-server', 'core', 'cloud-browser-runtime.mjs'),
        path.resolve(process.cwd(), 'cloud-server', 'core', 'cloud-browser-runtime.mjs')
    ];
    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
            return import(pathToFileURL(candidate).href);
        }
    }
    throw new Error(`Unable to locate core/cloud-browser-runtime.mjs from ${__dirname}`);
}

const _cloudBrowserRuntime = await loadCloudBrowserRuntimeModule();

export const {
    allocateDisplaySlot,
    buildLockedOpenboxMenuXml,
    buildLockedOpenboxRcXml,
    buildXvncArgs,
    connectRfbEndpoint,
    createCloudBrowserRuntime,
    createLocalStreamNodeAdapter,
    createOpenboxConfig,
    isProcessAlive,
    isTcpPortFree,
    startXvncAndOpenbox,
    stopXvncAndOpenbox,
    terminateChildProcess,
    waitForEndpointOpen
} = _cloudBrowserRuntime;

const DEFAULT_DISPLAY_START = 40;
const DEFAULT_DISPLAY_END = 199;
const DEFAULT_REAPER_INTERVAL_MS = 15_000;
const DEFAULT_IDLE_TIMEOUT_MS = Number(process.env.CLOUD_IDLE_TIMEOUT_MS) || 10 * 60 * 1000;
const DEFAULT_NEVER_CONNECTED_TIMEOUT_MS = Number(process.env.CLOUD_NEVER_CONNECTED_TIMEOUT_MS) || 2 * 60 * 1000;
const DEFAULT_STARTUP_GRACE_MS = 20_000;
const DEFAULT_TERMINATE_TIMEOUT_MS = 1500;
const DEFAULT_RPC_TIMEOUT_MS = 15_000;
const LAUNCH_RPC_TIMEOUT_MS = 60_000;
const DEAD_BROWSER_CHECK_THRESHOLD = 2;

function createAbortError(message, status = 409, code = 'session_cancelled') {
    const err = new Error(message);
    err.status = status;
    err.code = code;
    return err;
}

export function createCloudStreamManager({
    backendBaseUrl = 'http://127.0.0.1:5274',
    backendRpc = null,
    internalToken = String(process.env.STUDIO_INTERNAL_TOKEN || '').trim(),
    onAudit = () => {},
    onSessionCountChange = () => {},
    useUnixSocket = process.platform === 'linux',
    tmpDirMode = 0o700,
    displayStart = DEFAULT_DISPLAY_START,
    displayEnd = DEFAULT_DISPLAY_END,
    reaperIntervalMs = DEFAULT_REAPER_INTERVAL_MS,
    idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
    neverConnectedTimeoutMs = DEFAULT_NEVER_CONNECTED_TIMEOUT_MS,
    startupGraceMs = DEFAULT_STARTUP_GRACE_MS,
    terminateTimeoutMs = DEFAULT_TERMINATE_TIMEOUT_MS,
    openboxSettleMs = 250,
    waitTimeoutMs = 8000,
    spawnImpl = spawn,
    waitForEndpointImpl = waitForEndpointOpen,
    checkPortFreeImpl = isTcpPortFree,
    pathExistsImpl = fs.existsSync,
    usedDisplays: providedUsedDisplays = null,
    nowImpl = () => Date.now()
} = {}) {
    // profileId -> {
    //   id, profileId, userId, username, displayNum, display,
    //   rfbPort, rfbUnixPath, xvncProc, openboxProc, tmpDir,
    //   wsClients: Set<{ ws, userId, sessionId }>,
    //   startedAt, startedAtMs, lastViewerLeftAtMs, hasHadViewer,
    //   deadBrowserMisses, width, height, closing
    // }
    const sessions = new Map();
    // profileId -> { promise, userId, username, cancelled, cancelReason, actor }
    const pendingStarts = new Map();
    const usedDisplays = providedUsedDisplays instanceof Set ? providedUsedDisplays : new Set();

    let reaperTimer = null;
    let reaperRunning = false;
    let isShuttingDown = false;

    async function callBackendRpc(method, params = {}) {
        if (typeof backendRpc === 'function') {
            return backendRpc(method, params);
        }
        const headers = { 'Content-Type': 'application/json' };
        if (internalToken) {
            headers['X-Camoufox-Internal-Token'] = internalToken;
        }
        const timeoutMs = method === 'launch' ? LAUNCH_RPC_TIMEOUT_MS : DEFAULT_RPC_TIMEOUT_MS;
        const res = await fetch(`${backendBaseUrl}/rpc`, {
            method: 'POST',
            headers,
            body: JSON.stringify({ method, params }),
            signal: AbortSignal.timeout(timeoutMs)
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            const err = new Error(data?.message || data?.error || `Backend RPC ${method} failed (${res.status})`);
            err.status = res.status;
            err.code = data?.code || null;
            throw err;
        }
        return data?.result;
    }

    function notifySessionCount() {
        try {
            onSessionCountChange(sessions.size);
        } catch {}
    }

    function getSession(profileId) {
        const s = sessions.get(profileId);
        return s && !s.closing ? s : null;
    }

    function hasPendingStarts(userId = null) {
        if (!userId) return pendingStarts.size > 0;
        for (const pending of pendingStarts.values()) {
            if (pending.userId === userId) return true;
        }
        return false;
    }

    function listSessions() {
        const out = [];
        for (const s of sessions.values()) {
            if (s.closing) continue;
            out.push({
                profileId: s.profileId,
                userId: s.userId,
                username: s.username,
                display: s.display,
                rfbPort: s.rfbPort,
                rfbUnixPath: s.rfbUnixPath,
                width: s.width,
                height: s.height,
                startedAt: s.startedAt,
                viewers: s.wsClients.size
            });
        }
        return out;
    }

    function registerWsClient(profileId, clientOrWs) {
        const s = sessions.get(profileId);
        if (!s || s.closing || !clientOrWs) return false;
        const isWrapper = Boolean(
            typeof clientOrWs === 'object' &&
            clientOrWs.ws &&
            typeof clientOrWs.ws === 'object'
        );
        const ws = isWrapper ? clientOrWs.ws : clientOrWs;
        const entry = {
            ws,
            userId: isWrapper ? (clientOrWs.userId ?? s.userId) : s.userId,
            sessionId: isWrapper ? (clientOrWs.sessionId ?? null) : null
        };
        s.wsClients.add(entry);
        s.hasHadViewer = true;
        s.lastViewerLeftAtMs = null;

        const onDetach = () => {
            if (!s.wsClients.delete(entry)) return;
            if (s.wsClients.size === 0 && !s.closing) {
                s.lastViewerLeftAtMs = nowImpl();
            }
        };
        ws.once?.('close', onDetach);
        ws.once?.('error', onDetach);
        return true;
    }

    function disconnectUserSockets(
        userId,
        profileId = null,
        reason = '权限已撤销或会话结束',
        { excludeSessionId = null } = {}
    ) {
        let disconnected = 0;
        for (const s of sessions.values()) {
            if (profileId && s.profileId !== profileId) continue;
            for (const entry of [...s.wsClients]) {
                if (userId && entry.userId !== userId) continue;
                if (excludeSessionId && entry.sessionId && entry.sessionId === excludeSessionId) continue;
                s.wsClients.delete(entry);
                disconnected += 1;
                try {
                    entry.ws.close?.(4003, reason);
                } catch {}
                try {
                    entry.ws.terminate?.();
                } catch {}
            }
            if (s.wsClients.size === 0 && !s.closing && s.lastViewerLeftAtMs === null) {
                s.lastViewerLeftAtMs = nowImpl();
            }
        }
        return disconnected;
    }

    function ensureReaperRunning() {
        if (isShuttingDown || reaperTimer || !(reaperIntervalMs > 0)) return;
        reaperTimer = setInterval(() => {
            void runReaperTick();
        }, reaperIntervalMs);
        reaperTimer.unref?.();
    }

    function stopReaperTimer() {
        if (reaperTimer) {
            clearInterval(reaperTimer);
            reaperTimer = null;
        }
    }

    async function runReaperTick() {
        if (reaperRunning || isShuttingDown) return;
        const activeSessions = [...sessions.values()].filter((s) => !s.closing);
        if (activeSessions.length === 0) return;

        reaperRunning = true;
        try {
            const now = nowImpl();
            const idleToStop = [];
            const browserCheckCandidates = [];

            for (const s of activeSessions) {
                if (s.wsClients.size === 0) {
                    const idleSince = s.hasHadViewer
                        ? (s.lastViewerLeftAtMs ?? s.startedAtMs)
                        : s.startedAtMs;
                    const limitMs = s.hasHadViewer ? idleTimeoutMs : neverConnectedTimeoutMs;
                    if (limitMs > 0 && (now - idleSince) >= limitMs) {
                        idleToStop.push(s.profileId);
                        continue;
                    }
                }
                if ((now - s.startedAtMs) >= startupGraceMs) {
                    browserCheckCandidates.push(s);
                }
            }

            for (const pid of idleToStop) {
                await stopStreamSession(pid, { reason: 'idle_timeout', skipBackendStop: false });
            }

            if (browserCheckCandidates.length > 0 && !isShuttingDown) {
                let profiles = null;
                try {
                    profiles = await callBackendRpc('profiles', {});
                } catch {
                    profiles = null;
                }
                if (Array.isArray(profiles)) {
                    const runningIds = new Set();
                    for (const p of profiles) {
                        if (p && p.running === true && p.id) {
                            runningIds.add(p.id);
                        }
                    }
                    const deadToStop = [];
                    for (const s of browserCheckCandidates) {
                        if (s.closing || sessions.get(s.profileId) !== s) continue;
                        if (runningIds.has(s.profileId)) {
                            s.deadBrowserMisses = 0;
                        } else {
                            s.deadBrowserMisses += 1;
                            if (s.deadBrowserMisses >= DEAD_BROWSER_CHECK_THRESHOLD) {
                                deadToStop.push(s.profileId);
                            }
                        }
                    }
                    for (const pid of deadToStop) {
                        await stopStreamSession(pid, { reason: 'browser_exited', skipBackendStop: true });
                    }
                }
            }
        } finally {
            reaperRunning = false;
        }
    }

    async function cleanupStartupArtifacts({ slot, reservedDisplay, openboxProc, xvncProc, tmpDir, stopBackendForProfileId = null }) {
        if (stopBackendForProfileId) {
            try {
                await callBackendRpc('stop', { profileId: stopBackendForProfileId });
            } catch {}
        }
        await Promise.allSettled([
            terminateChildProcess(openboxProc, terminateTimeoutMs),
            terminateChildProcess(xvncProc, terminateTimeoutMs)
        ]);
        if (tmpDir) {
            try {
                fs.rmSync(tmpDir, { recursive: true, force: true });
            } catch {}
        }
        if (reservedDisplay && slot) {
            usedDisplays.delete(slot.displayNum);
        }
    }

    async function startStreamSession({
        profileId,
        user,
        width = 1440,
        height = 900
    }) {
        const isAdminRole = user.role === 'owner' || user.role === 'admin';

        const existing = sessions.get(profileId);
        if (existing && !existing.closing) {
            if (existing.userId !== user.id && !isAdminRole) {
                const err = new Error(`该环境正由 ${existing.username} 使用中，无法同时操作`);
                err.status = 409;
                err.code = 'profile_in_use';
                throw err;
            }
            return existing;
        }

        const inflight = pendingStarts.get(profileId);
        if (inflight) {
            if (inflight.userId !== user.id && !isAdminRole) {
                const err = new Error(`该环境正由 ${inflight.username} 启动中，无法同时操作`);
                err.status = 409;
                err.code = 'profile_in_use';
                throw err;
            }
            return inflight.promise;
        }

        const safeW = Math.max(1024, Math.min(2560, Number(width) || 1440));
        const safeH = Math.max(680, Math.min(1600, Number(height) || 900));

        const pendingEntry = {
            promise: null,
            userId: user.id,
            username: user.username,
            cancelled: false,
            cancelReason: null,
            actor: null
        };

        const startPromise = (async () => {
            let slot = null;
            let reservedDisplay = false;
            let tmpDir = null;
            let xvncProc = null;
            let openboxProc = null;
            let startupCompleted = false;
            let backendLaunched = false;
            let xvncStderr = '';
            let xvncSpawnError = null;
            let openboxSpawnError = null;

            try {
                if (pendingEntry.cancelled) {
                    throw createAbortError(`启动已取消 (${pendingEntry.cancelReason || 'cancelled'})`);
                }

                slot = await allocateDisplaySlot(usedDisplays, {
                    startNum: displayStart,
                    endNum: displayEnd,
                    useUnixSocket,
                    checkPortFree: checkPortFreeImpl,
                    pathExists: pathExistsImpl
                });
                reservedDisplay = true;

                if (pendingEntry.cancelled) {
                    throw createAbortError(`启动已取消 (${pendingEntry.cancelReason || 'cancelled'})`);
                }

                tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `cfx-vnc-${slot.displayNum}-`));
                fs.chmodSync(tmpDir, tmpDirMode);
                const { rcPath } = createOpenboxConfig(tmpDir);
                const rfbUnixPath = useUnixSocket ? path.join(tmpDir, 'vnc.sock') : null;

                // Xvnc listens strictly on a per-session 0600 Unix domain socket (default on Linux)
                // or 127.0.0.1 TCP fallback when useUnixSocket === false.
                const xvncArgs = buildXvncArgs({
                    display: slot.display,
                    width: safeW,
                    height: safeH,
                    useUnixSocket,
                    rfbUnixPath,
                    rfbPort: slot.rfbPort,
                    allowClipboard: true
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

                if (pendingEntry.cancelled) {
                    throw createAbortError(`启动已取消 (${pendingEntry.cancelReason || 'cancelled'})`);
                }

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

                if (pendingEntry.cancelled) {
                    throw createAbortError(`启动已取消 (${pendingEntry.cancelReason || 'cancelled'})`);
                }

                const startedAtMs = nowImpl();
                const session = {
                    id: crypto.randomUUID(),
                    profileId,
                    userId: user.id,
                    username: user.username,
                    displayNum: slot.displayNum,
                    display: slot.display,
                    rfbPort: useUnixSocket ? null : slot.rfbPort,
                    rfbUnixPath,
                    width: safeW,
                    height: safeH,
                    xvncProc,
                    openboxProc,
                    tmpDir,
                    wsClients: new Set(),
                    startedAt: new Date(startedAtMs).toISOString(),
                    startedAtMs,
                    lastViewerLeftAtMs: null,
                    hasHadViewer: false,
                    deadBrowserMisses: 0,
                    closing: false
                };

                xvncProc.once?.('exit', () => {
                    // Guard: only trigger stopStreamSession if startup succeeded and this exact session is still registered
                    if (!startupCompleted) return;
                    if (sessions.get(profileId) !== session || session.closing) return;
                    void stopStreamSession(profileId, { reason: 'xvnc_exited', skipBackendStop: false });
                });

                // Launch Camoufox via local backend on this isolated virtual DISPLAY
                await callBackendRpc('launch', {
                    profileId,
                    display: slot.display
                });
                backendLaunched = true;

                if (pendingEntry.cancelled || isShuttingDown) {
                    throw createAbortError(`启动已取消 (${pendingEntry.cancelReason || 'cancelled'})`);
                }

                sessions.set(profileId, session);
                startupCompleted = true;
                ensureReaperRunning();
                notifySessionCount();

                onAudit({
                    userId: user.id,
                    username: user.username,
                    action: 'stream.start',
                    target: profileId,
                    detail: {
                        display: slot.display,
                        width: safeW,
                        height: safeH,
                        transport: useUnixSocket ? 'unix' : 'tcp'
                    }
                });

                return session;
            } catch (err) {
                if (sessions.get(profileId)?.xvncProc === xvncProc) {
                    sessions.delete(profileId);
                }
                await cleanupStartupArtifacts({
                    slot,
                    reservedDisplay,
                    openboxProc,
                    xvncProc,
                    tmpDir,
                    stopBackendForProfileId: backendLaunched ? profileId : null
                });
                if (xvncStderr && err && typeof err === 'object' && !String(err.message || '').includes('Xvnc')) {
                    err.xvncStderr = xvncStderr;
                }
                throw err;
            } finally {
                if (pendingStarts.get(profileId) === pendingEntry) {
                    pendingStarts.delete(profileId);
                }
            }
        })();

        pendingEntry.promise = startPromise;
        pendingStarts.set(profileId, pendingEntry);
        return startPromise;
    }

    async function stopStreamSession(profileId, { reason = 'manual', actor = null, skipBackendStop = false } = {}) {
        const pending = pendingStarts.get(profileId);
        if (pending) {
            pending.cancelled = true;
            pending.cancelReason = reason;
            pending.actor = actor;
            try {
                await pending.promise;
            } catch {
                // Expected cancellation / rollback during startup
            }
        }

        const s = sessions.get(profileId);
        if (!s) {
            if (!skipBackendStop) {
                try {
                    await callBackendRpc('stop', { profileId });
                } catch {}
            }
            return { stopped: true, hadSession: Boolean(pending) };
        }
        if (s.closing) return { stopped: true, hadSession: true };
        s.closing = true;
        sessions.delete(profileId);
        notifySessionCount();

        // Immediately terminate all viewer WebSockets so remote user's screen goes dark instantaneously
        for (const entry of [...s.wsClients]) {
            try { entry.ws.close?.(4000, reason); } catch {}
            try { entry.ws.terminate?.(); } catch {}
        }
        s.wsClients.clear();

        if (!skipBackendStop) {
            try {
                await callBackendRpc('stop', { profileId });
            } catch {
                // Continue cleaning up virtual X display even if browser already exited
            }
        }

        await Promise.allSettled([
            terminateChildProcess(s.openboxProc, terminateTimeoutMs),
            terminateChildProcess(s.xvncProc, terminateTimeoutMs)
        ]);
        try {
            fs.rmSync(s.tmpDir, { recursive: true, force: true });
        } catch {}
        usedDisplays.delete(s.displayNum);

        onAudit({
            userId: actor?.id || s.userId,
            username: actor?.username || s.username,
            action: 'stream.stop',
            target: profileId,
            detail: { reason, ownerUser: s.username }
        });

        return { stopped: true, hadSession: true };
    }

    async function terminateUserSessions(userId, { reason = 'permission_revoked', actor = null, allowedProfileIds = null } = {}) {
        const targets = new Set();

        for (const s of sessions.values()) {
            if (s.userId !== userId) continue;
            if (allowedProfileIds && allowedProfileIds.has(s.profileId)) continue;
            targets.add(s.profileId);
        }

        for (const [pid, pending] of pendingStarts.entries()) {
            if (pending.userId !== userId) continue;
            if (allowedProfileIds && allowedProfileIds.has(pid)) continue;
            pending.cancelled = true;
            pending.cancelReason = reason;
            pending.actor = actor;
            targets.add(pid);
        }

        const stopped = [];
        for (const pid of targets) {
            await stopStreamSession(pid, { reason, actor });
            stopped.push(pid);
        }
        return stopped;
    }

    async function shutdownAll() {
        isShuttingDown = true;
        stopReaperTimer();

        for (const pending of pendingStarts.values()) {
            pending.cancelled = true;
            pending.cancelReason = 'gateway_shutdown';
        }
        const ids = new Set([...sessions.keys(), ...pendingStarts.keys()]);
        await Promise.allSettled([...ids].map((id) => stopStreamSession(id, { reason: 'gateway_shutdown' })));
    }

    return {
        getSession,
        hasPendingStarts,
        listSessions,
        registerWsClient,
        disconnectUserSockets,
        startStreamSession,
        stopStreamSession,
        terminateUserSessions,
        shutdownAll,
        // Exposed for deterministic testing & diagnostics
        _runReaperTick: runReaperTick
    };
}
