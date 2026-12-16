// SPDX-License-Identifier: AGPL-3.0-or-later
// Account Vault Cloud Stream Runner:
// Launches isolated per-session Xvnc + openbox + Camoufox instances strictly locked
// to each account's pulled ProfileSpecV2 viewport and PG account/resource leases.
//
// Critical invariants:
//   - Subaccounts get FULL browser operation permissions inside the cloud browser
//     (no DevTools/download/page/clipboard restrictions; Xvnc keeps CutText enabled).
//   - Xvnc -geometry is locked strictly to ProfileSpecV2 screen/window dimensions
//     (client width/height overrides are ignored).
//   - NEVER SIGKILL an active Camoufox browser (AGENTS.md §5): always flush
//     storage-state.json via graceful stop and push snapshot with leaseToken + fencingToken
//     before releasing PG resource/account leases and tearing down Xvnc/openbox/workdir.
//   - NEVER writes to desktop-state.json (Line A) or farm/state/.

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
    allocateDisplaySlot,
    createOpenboxConfig,
    isTcpPortFree,
    terminateChildProcess,
    waitForEndpointOpen
} from './stream-manager.mjs';
import {
    computeProfileIdentitySha256,
    VAULT_ERROR_CODES
} from './account-vault-contract.mjs';

let _cachedFarmProfileSpecMod = undefined;
async function loadFarmProfileSpecModule() {
    if (_cachedFarmProfileSpecMod !== undefined) return _cachedFarmProfileSpecMod;
    const candidates = [
        process.env.CAMOUFOX_FARM_ROOT
            ? path.resolve(process.env.CAMOUFOX_FARM_ROOT, 'core', 'profile-spec-v2.mjs')
            : null,
        path.resolve(__dirname, '../../farm/core/profile-spec-v2.mjs')
    ].filter(Boolean);
    for (const candidate of candidates) {
        if (!fs.existsSync(candidate)) continue;
        try {
            _cachedFarmProfileSpecMod = await import(pathToFileURL(candidate).href);
            return _cachedFarmProfileSpecMod;
        } catch {
            // Try next candidate or self-contained fallback
        }
    }
    _cachedFarmProfileSpecMod = null;
    return null;
}

async function defaultValidateSpecBeforeLaunch(opts = {}) {
    const farmMod = await loadFarmProfileSpecModule();
    if (farmMod && typeof farmMod.validateSpecBeforeLaunch === 'function') {
        return farmMod.validateSpecBeforeLaunch(opts);
    }
    // Self-contained flat cloud release fallback (zero dependency on ../../farm)
    const { profileSpec, expectedIdentitySha256 = null, throwOnError = true } = opts;
    if (!profileSpec || typeof profileSpec !== 'object') {
        const err = new Error('Missing or invalid ProfileSpecV2');
        err.status = 409;
        err.statusCode = 409;
        err.code = VAULT_ERROR_CODES.IDENTITY_DRIFT;
        if (throwOnError) throw err;
        return { ok: false, errors: [err.message] };
    }
    const actualSha = computeProfileIdentitySha256(profileSpec);
    if (expectedIdentitySha256) {
        const expectedNorm = String(expectedIdentitySha256).trim().toLowerCase();
        if (expectedNorm && actualSha !== expectedNorm) {
            const err = new Error(`ProfileSpec identity mismatch: expected ${expectedNorm}, got ${actualSha}`);
            err.status = 409;
            err.statusCode = 409;
            err.code = VAULT_ERROR_CODES.IDENTITY_DRIFT;
            err.expectedIdentitySha256 = expectedNorm;
            err.incomingIdentitySha256 = actualSha;
            if (throwOnError) throw err;
            return { ok: false, errors: [err.message], actualIdentitySha256: actualSha };
        }
    }
    return { ok: true, actualIdentitySha256: actualSha, errors: [] };
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DEFAULT_DISPLAY_START = 40;
const DEFAULT_DISPLAY_END = 199;
const DEFAULT_VIEWPORT_WIDTH = 1440;
const DEFAULT_VIEWPORT_HEIGHT = 900;
const MIN_VIEWPORT_WIDTH = 800;
const MAX_VIEWPORT_WIDTH = 3840;
const MIN_VIEWPORT_HEIGHT = 600;
const MAX_VIEWPORT_HEIGHT = 2160;
const DEFAULT_IDLE_TIMEOUT_MS = Number(process.env.VAULT_STREAM_IDLE_TIMEOUT_MS) || 10 * 60 * 1000;
const DEFAULT_NEVER_CONNECTED_TIMEOUT_MS = Number(process.env.VAULT_STREAM_NEVER_CONNECTED_TIMEOUT_MS) || 2 * 60 * 1000;
const DEFAULT_HEARTBEAT_INTERVAL_MS = 30_000;
const DEFAULT_REAPER_INTERVAL_MS = 15_000;
const DEFAULT_LEASE_TTL_SEC = 180;
const DEFAULT_TERMINATE_TIMEOUT_MS = 1500;
const DEFAULT_OPENBOX_SETTLE_MS = 250;
const DEFAULT_WAIT_TIMEOUT_MS = 8000;
const DEFAULT_RPC_TIMEOUT_MS = 15_000;
const LAUNCH_RPC_TIMEOUT_MS = 60_000;
const STOP_RPC_TIMEOUT_MS = 30_000;
const DEFAULT_MACHINE_ID = 'cloud-stream';
const DEFAULT_LINUX_WORK_ROOT = '/var/lib/camoufox-vault-sessions';
const GOOD_STATE_MIN_COOKIES = 3;

function isPlainObject(value) {
    return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function makeVaultError(message, status, code, extra = {}) {
    const err = new Error(message);
    err.status = status;
    err.statusCode = status;
    err.code = code;
    return Object.assign(err, extra);
}

function isSafeDeviceId(deviceId) {
    if (typeof deviceId !== 'string') return false;
    const trimmed = deviceId.trim();
    if (!trimmed || trimmed !== deviceId) return false;
    if (trimmed === '.' || trimmed === '..') return false;
    if (trimmed.includes('/') || trimmed.includes('\\') || trimmed.includes('\0') || trimmed.includes('..')) {
        return false;
    }
    return true;
}

function clampInt(val, min, max) {
    const n = Math.trunc(Number(val));
    if (!Number.isFinite(n)) return null;
    return Math.max(min, Math.min(max, n));
}

function extractRawDimensions(candidate) {
    if (candidate === null || candidate === undefined) return null;
    if (Array.isArray(candidate) && candidate.length >= 2) {
        const w = Number(candidate[0]);
        const h = Number(candidate[1]);
        if (Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0) {
            return { width: w, height: h };
        }
        return null;
    }
    if (typeof candidate === 'string') {
        const m = /^\s*(\d+)\s*[xX*×]\s*(\d+)\s*$/.exec(candidate);
        if (m) {
            const w = Number(m[1]);
            const h = Number(m[2]);
            if (Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0) {
                return { width: w, height: h };
            }
        }
        return null;
    }
    if (isPlainObject(candidate)) {
        const pairs = [
            [candidate.width, candidate.height],
            [candidate.outerWidth, candidate.outerHeight],
            [candidate.availWidth, candidate.availHeight],
            [candidate.innerWidth, candidate.innerHeight],
            [candidate.maxWidth, candidate.maxHeight],
            [candidate.minWidth, candidate.minHeight],
            [candidate.w, candidate.h]
        ];
        for (const [rw, rh] of pairs) {
            const w = Number(rw);
            const h = Number(rh);
            if (Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0) {
                return { width: w, height: h };
            }
        }
    }
    return null;
}

/**
 * Resolve the locked Xvnc viewport dimensions strictly from a pulled ProfileSpecV2.
 * Extraction priority:
 *   spec.immutable.screen -> spec.immutable.window -> spec.screen -> spec.window
 *   -> spec.immutable.hardwareProfile.screen -> spec.hardwareProfile.screen
 *   -> fallback 1440x900
 */
export function resolveLockedViewportFromSpec(profileSpec) {
    if (!isPlainObject(profileSpec)) {
        return { width: DEFAULT_VIEWPORT_WIDTH, height: DEFAULT_VIEWPORT_HEIGHT };
    }
    const candidates = [
        profileSpec.immutable?.screen,
        profileSpec.immutable?.window,
        profileSpec.screen,
        profileSpec.window,
        profileSpec.immutable?.hardwareProfile?.screen,
        profileSpec.hardwareProfile?.screen
    ];
    for (const candidate of candidates) {
        const raw = extractRawDimensions(candidate);
        if (raw) {
            const width = clampInt(raw.width, MIN_VIEWPORT_WIDTH, MAX_VIEWPORT_WIDTH);
            const height = clampInt(raw.height, MIN_VIEWPORT_HEIGHT, MAX_VIEWPORT_HEIGHT);
            if (width && height) {
                return { width, height };
            }
        }
    }
    return { width: DEFAULT_VIEWPORT_WIDTH, height: DEFAULT_VIEWPORT_HEIGHT };
}

function normalizeAccountMeta(rawAccount) {
    if (!isPlainObject(rawAccount)) return null;
    const id = rawAccount.id || rawAccount.accountId || null;
    if (!id) return null;
    return {
        id: String(id),
        email: String(rawAccount.email || ''),
        acctId: String(rawAccount.acctId || rawAccount.acct_id || ''),
        primaryDeviceId:
            rawAccount.primaryDeviceId
            || rawAccount.primary_device_id
            || rawAccount.device?.primaryNativeProfileId
            || null,
        exitSn: rawAccount.exitSn || rawAccount.exit_sn || rawAccount.exit?.sn || null,
        exitIp: rawAccount.exitIp || rawAccount.exit_ip || rawAccount.exit?.ip || null,
        exitCountry: rawAccount.exitCountry || rawAccount.exit_country || rawAccount.exit?.country || null,
        exitCity: rawAccount.exitCity || rawAccount.exit_city || rawAccount.exit?.city || null,
        exitOrg: rawAccount.exitOrg || rawAccount.exit_org || rawAccount.exit?.org || null,
        stage: rawAccount.stage || null,
        cooldownUntil: rawAccount.cooldownUntil || rawAccount.cooldown_until || null
    };
}

function parseExitSnFromProxy(proxy) {
    if (!proxy) return null;
    let username = '';
    if (typeof proxy === 'string') {
        try {
            const u = new URL(proxy);
            username = decodeURIComponent(u.username || '');
        } catch {
            username = proxy;
        }
    } else if (isPlainObject(proxy)) {
        if (proxy.username) {
            username = String(proxy.username);
        } else if (typeof proxy.server === 'string') {
            try {
                const u = new URL(proxy.server);
                username = decodeURIComponent(u.username || '');
            } catch {
                username = proxy.server;
            }
        }
    }
    const m = /scanner\+([A-Za-z0-9._-]+)/i.exec(username);
    return m ? m[1] : null;
}

function readTunnelsJsonReadOnly() {
    const envTunnelsJson = typeof process.env.CAMOUFOX_TUNNELS_JSON === 'string'
        ? process.env.CAMOUFOX_TUNNELS_JSON.trim()
        : '';
    const candidates = [
        envTunnelsJson || null,
        process.env.CAMOUFOX_FARM_STATE_DIR ? path.join(process.env.CAMOUFOX_FARM_STATE_DIR, 'tunnels.json') : null,
        path.resolve(__dirname, '../../farm/state/tunnels.json')
    ].filter(Boolean);
    for (const fp of candidates) {
        try {
            if (!fs.existsSync(fp)) continue;
            const parsed = JSON.parse(fs.readFileSync(fp, 'utf8'));
            if (isPlainObject(parsed?.groups)) {
                return parsed.groups;
            }
        } catch {
            // Read-only best-effort fallback
        }
    }
    return {};
}

function defaultResolveExitProxy({ account, profileSpec } = {}) {
    let proxy = profileSpec?.proxy || null;
    let exitSn = account?.exitSn || profileSpec?.exitSn || profileSpec?.exit || parseExitSnFromProxy(proxy) || null;
    let exitIp = account?.exitIp || profileSpec?.exitIp || null;

    if (!proxy && exitSn) {
        const groups = readTunnelsJsonReadOnly();
        const entry = groups[exitSn];
        if (entry && entry.proxy) {
            proxy = String(entry.proxy);
            if (!exitIp) {
                exitIp = entry.lastProbe?.ip || entry.ip || null;
            }
        }
    }

    if (!proxy && !exitSn && !exitIp) {
        return null;
    }
    return {
        proxy: proxy || null,
        exitSn: exitSn ? String(exitSn).trim() : null,
        exitIp: exitIp ? String(exitIp).trim() : null
    };
}

function selectInitialStorageState(bundle) {
    const latest = bundle?.storageState || null;
    const good = bundle?.goodStorageState || null;
    const latestCookies = Number(bundle?.loginCookieCount || 0);
    const goodCookies = Number(bundle?.goodCookieCount || 0);

    if (good && (!latest || (goodCookies >= GOOD_STATE_MIN_COOKIES && latestCookies < goodCookies))) {
        return good;
    }
    return latest || good || null;
}

function ensureSessionWorkRoot(configuredRoot) {
    if (configuredRoot && typeof configuredRoot === 'string' && configuredRoot.trim()) {
        const target = configuredRoot.trim();
        fs.mkdirSync(target, { recursive: true, mode: 0o700 });
        return target;
    }
    if (process.platform === 'linux') {
        try {
            fs.mkdirSync(DEFAULT_LINUX_WORK_ROOT, { recursive: true, mode: 0o700 });
            fs.accessSync(DEFAULT_LINUX_WORK_ROOT, fs.constants.W_OK);
            return DEFAULT_LINUX_WORK_ROOT;
        } catch {
            // Fall back to os.tmpdir() when /var/lib is not writable
        }
    }
    const fallback = path.join(os.tmpdir(), 'camoufox-vault-sessions');
    fs.mkdirSync(fallback, { recursive: true, mode: 0o700 });
    return fallback;
}

function readStorageStateFromDisk(storageStatePath) {
    if (!storageStatePath) return null;
    try {
        if (!fs.existsSync(storageStatePath)) return null;
        const raw = fs.readFileSync(storageStatePath, 'utf8').trim();
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        return isPlainObject(parsed) || Array.isArray(parsed) ? parsed : null;
    } catch {
        return null;
    }
}

function isStorageStateEmpty(state) {
    if (!state) return true;
    const cookies = Array.isArray(state) ? state : (Array.isArray(state.cookies) ? state.cookies : []);
    return cookies.length === 0;
}

async function defaultLaunchBrowser(ctx) {
    const candidates = [
        process.env.CAMOUFOX_FARM_ROOT
            ? path.resolve(process.env.CAMOUFOX_FARM_ROOT, 'core', 'account-profile.mjs')
            : null,
        path.resolve(__dirname, '../../farm/core/account-profile.mjs')
    ].filter(Boolean);
    let ap = null;
    for (const candidate of candidates) {
        if (!fs.existsSync(candidate)) continue;
        ap = await import(pathToFileURL(candidate).href);
        break;
    }
    if (!ap || typeof ap.openAccountProfile !== 'function') {
        const err = new Error('Account Vault farm launcher (farm/core/account-profile.mjs) not found; set CAMOUFOX_FARM_ROOT on flat cloud hosts.');
        err.status = 503;
        err.statusCode = 503;
        err.code = VAULT_ERROR_CODES.NOT_CONFIGURED;
        throw err;
    }
    // Launch Camoufox on isolated DISPLAY with full user permissions (no DevTools/download/page restrictions)
    const opened = await ap.openAccountProfile({
        key: ctx.email || ctx.accountId,
        proxy: ctx.proxy || null,
        skipProbe: true,
        options: {
            profileId: ctx.deviceId,
            profilesDir: ctx.profilesDir,
            headless: false,
            expectedIdentitySha256: ctx.expectedIdentitySha256 || null,
            enforceCamoufoxVersion: true,
            allowIdentityMigration: false,
            env: {
                ...process.env,
                DISPLAY: ctx.display
            }
        }
    });

    const browserSession = opened?.session || opened;
    return {
        session: browserSession,
        profileId: opened?.profileId || ctx.deviceId,
        async saveLoginState() {
            if (browserSession?.context && typeof ap.saveLoginState === 'function') {
                return ap.saveLoginState(browserSession, { profilesDir: ctx.profilesDir });
            }
            return null;
        },
        async stop() {
            // Flush cookies cleanly to storage-state.json before closing browser (AGENTS.md §5)
            if (browserSession?.context && typeof ap.saveLoginState === 'function') {
                try {
                    await ap.saveLoginState(browserSession, { profilesDir: ctx.profilesDir });
                } catch {
                    // Best-effort pre-stop save; browserSession.stop() also persists storage state
                }
            }
            if (typeof browserSession?.stop === 'function') {
                await browserSession.stop();
            } else if (typeof browserSession?.close === 'function') {
                await browserSession.close();
            }
        },
        isAlive() {
            if (!browserSession) return false;
            if (typeof browserSession.isRunning === 'function') {
                return Boolean(browserSession.isRunning());
            }
            if (browserSession.browser && typeof browserSession.browser.isConnected === 'function') {
                return Boolean(browserSession.browser.isConnected());
            }
            return true;
        }
    };
}

async function stopBrowserGracefully(browserHandle) {
    if (!browserHandle) return;
    // Never SIGKILL an active Camoufox browser (AGENTS.md §5)
    if (typeof browserHandle.saveLoginState === 'function') {
        try {
            await browserHandle.saveLoginState();
        } catch {
            // Continue into graceful stop even if pre-save fails
        }
    }
    if (typeof browserHandle.stop === 'function') {
        await browserHandle.stop();
        return;
    }
    if (typeof browserHandle.session?.stop === 'function') {
        await browserHandle.session.stop();
        return;
    }
    if (typeof browserHandle.close === 'function') {
        await browserHandle.close();
    }
}

export function createVaultStreamRunner({
    vaultStore = null,
    getVaultStore = null,
    backendBaseUrl = null,
    backendRpc = null,
    internalToken = '',
    usedDisplays: providedUsedDisplays = null,
    useUnixSocket = process.platform === 'linux',
    displayStart = DEFAULT_DISPLAY_START,
    displayEnd = DEFAULT_DISPLAY_END,
    sessionWorkRoot = null,
    tmpDirMode = 0o700,
    idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
    neverConnectedTimeoutMs = DEFAULT_NEVER_CONNECTED_TIMEOUT_MS,
    heartbeatIntervalMs = DEFAULT_HEARTBEAT_INTERVAL_MS,
    reaperIntervalMs = DEFAULT_REAPER_INTERVAL_MS,
    leaseTtlSec = DEFAULT_LEASE_TTL_SEC,
    machineId = DEFAULT_MACHINE_ID,
    terminateTimeoutMs = DEFAULT_TERMINATE_TIMEOUT_MS,
    openboxSettleMs = DEFAULT_OPENBOX_SETTLE_MS,
    waitTimeoutMs = DEFAULT_WAIT_TIMEOUT_MS,
    resolveExitProxy = null,
    launchBrowserImpl = null,
    validateSpecImpl = defaultValidateSpecBeforeLaunch,
    installedCamoufoxVersion = null,
    enforceCrossHostParity = undefined,
    spawnImpl = spawn,
    waitForEndpointImpl = waitForEndpointOpen,
    checkPortFreeImpl = isTcpPortFree,
    pathExistsImpl = fs.existsSync,
    nowImpl = () => Date.now(),
    onAudit = () => {},
    onSessionCountChange = () => {},
    disableDirectEgress = false
} = {}) {
    const displayPool = providedUsedDisplays instanceof Set ? providedUsedDisplays : new Set();
    const normalizedBackendBaseUrl = typeof backendBaseUrl === 'string' && backendBaseUrl.trim()
        ? backendBaseUrl.trim().replace(/\/+$/, '')
        : null;
    const effectiveInternalToken = String(internalToken || '').trim();
    const hasBackendRpcDelegate = typeof backendRpc === 'function' || Boolean(normalizedBackendBaseUrl);

    // accountId -> session
    const sessions = new Map();
    // sessionId -> session
    const sessionsById = new Map();
    // accountId -> { promise, userId, username, cancelled, cancelReason, actor }
    const pendingStarts = new Map();

    let reaperTimer = null;
    let reaperRunning = false;
    let isShuttingDown = false;

    async function callBackendRpc(method, params = {}) {
        const timeoutMs = method === 'vault_session_launch'
            ? LAUNCH_RPC_TIMEOUT_MS
            : (method === 'vault_session_stop' ? STOP_RPC_TIMEOUT_MS : DEFAULT_RPC_TIMEOUT_MS);
        if (typeof backendRpc === 'function') {
            return backendRpc(method, params, { timeoutMs });
        }
        if (!normalizedBackendBaseUrl) {
            throw makeVaultError('未配置 Studio 后端 RPC 地址', 503, VAULT_ERROR_CODES.NOT_CONFIGURED);
        }
        const headers = { 'Content-Type': 'application/json' };
        if (effectiveInternalToken) {
            headers['X-Camoufox-Internal-Token'] = effectiveInternalToken;
        }
        const res = await fetch(`${normalizedBackendBaseUrl}/rpc`, {
            method: 'POST',
            headers,
            body: JSON.stringify({ method, params }),
            signal: AbortSignal.timeout(timeoutMs)
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            const err = new Error(data?.message || data?.error || `Backend RPC ${method} failed (${res.status})`);
            err.status = res.status;
            err.statusCode = res.status;
            err.code = data?.code || null;
            throw err;
        }
        return data?.result;
    }

    async function launchBrowserViaBackendRpc(ctx) {
        const launchResult = await callBackendRpc('vault_session_launch', {
            sessionId: ctx.sessionId,
            accountId: ctx.accountId,
            deviceId: ctx.deviceId,
            email: ctx.email,
            display: ctx.display,
            profileSpec: ctx.profileSpec,
            storageState: ctx.storageState,
            goodStorageState: ctx.goodStorageState,
            expectedIdentitySha256: ctx.expectedIdentitySha256,
            proxy: ctx.proxy,
            width: ctx.width,
            height: ctx.height
        });

        let stopped = false;
        let stopPromise = null;
        let lastStorageState = null;

        return {
            backendDelegated: true,
            sessionId: ctx.sessionId,
            profileId: launchResult?.deviceId || ctx.deviceId,
            async saveLoginState() {
                // Backend vault_session_stop atomically flushes storage-state.json before closing browser
                return null;
            },
            async stop() {
                if (stopPromise) return stopPromise;
                stopPromise = (async () => {
                    try {
                        const res = await callBackendRpc('vault_session_stop', {
                            sessionId: ctx.sessionId
                        });
                        if (res && res.storageState !== undefined && res.storageState !== null) {
                            lastStorageState = res.storageState;
                        }
                        return res;
                    } finally {
                        stopped = true;
                    }
                })();
                return stopPromise;
            },
            getStorageState() {
                return lastStorageState;
            },
            async isAlive() {
                if (stopped) return false;
                try {
                    const status = await callBackendRpc('vault_session_status', {
                        sessionId: ctx.sessionId
                    });
                    if (status && typeof status.running === 'boolean') {
                        return status.running;
                    }
                    return true;
                } catch {
                    // Ignore transient backend RPC errors during periodic liveness checks
                    return true;
                }
            }
        };
    }

    function resolveVaultStoreOrThrow() {
        const store = typeof getVaultStore === 'function' ? getVaultStore() : vaultStore;
        if (!store) {
            throw makeVaultError('Account Vault 服务未配置', 503, 'vault_not_configured');
        }
        return store;
    }

    function notifySessionCount() {
        try {
            let activeCount = 0;
            for (const s of sessions.values()) {
                if (!s.closing) activeCount += 1;
            }
            onSessionCountChange(activeCount);
        } catch {
            // ignore callback errors
        }
    }

    function formatSessionSummary(s) {
        return {
            sessionId: s.sessionId,
            accountId: s.accountId,
            deviceId: s.deviceId,
            email: s.email,
            userId: s.userId,
            username: s.username,
            display: s.display,
            displayNum: s.displayNum,
            rfbPort: s.rfbPort,
            rfbUnixPath: s.rfbUnixPath,
            width: s.width,
            height: s.height,
            startedAt: s.startedAt,
            expiresAt: s.expiresAt,
            viewers: s.wsClients.size
        };
    }

    function getSession(accountId) {
        if (!accountId) return null;
        const key = String(accountId).trim();
        const direct = sessions.get(key);
        if (direct) return !direct.closing ? direct : null;
        const lower = key.toLowerCase();
        for (const s of sessions.values()) {
            if (!s.closing && s.email && s.email.toLowerCase() === lower) {
                return s;
            }
        }
        return null;
    }

    function getSessionById(sessionId) {
        if (!sessionId) return null;
        const s = sessionsById.get(String(sessionId));
        return s && !s.closing ? s : null;
    }

    function listSessions() {
        const out = [];
        for (const s of sessions.values()) {
            if (s.closing) continue;
            out.push(formatSessionSummary(s));
        }
        return out;
    }

    function getActiveStreamsMap() {
        const map = new Map();
        for (const s of sessions.values()) {
            if (s.closing) continue;
            map.set(s.accountId, formatSessionSummary(s));
        }
        return map;
    }

    function registerWsClient(sessionId, clientOrWs) {
        const s = sessionsById.get(String(sessionId)) || sessions.get(String(sessionId));
        if (!s || s.closing || !clientOrWs) return false;
        const isWrapper = Boolean(
            typeof clientOrWs === 'object'
            && clientOrWs.ws
            && typeof clientOrWs.ws === 'object'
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
        accountId = null,
        reason = '权限已撤销或会话结束',
        { excludeSessionId = null } = {}
    ) {
        let disconnected = 0;
        const targetAcct = accountId ? String(accountId) : null;
        for (const s of sessions.values()) {
            if (targetAcct && s.accountId !== targetAcct && s.sessionId !== targetAcct) continue;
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

    async function checkSessionTimeoutOrLiveness(s) {
        if (!s || s.closing || sessions.get(s.accountId) !== s) return false;
        const now = nowImpl();

        if (s.grantExpiresAtMs && now >= s.grantExpiresAtMs) {
            await stopAccountSession(s.accountId, { reason: 'grant_expired' });
            return true;
        }
        if (s.sessionHardExpiresAtMs && now >= s.sessionHardExpiresAtMs) {
            await stopAccountSession(s.accountId, { reason: 'max_session_timeout' });
            return true;
        }
        if (s.wsClients.size === 0) {
            const idleSince = s.hasHadViewer
                ? (s.lastViewerLeftAtMs ?? s.startedAtMs)
                : s.startedAtMs;
            const limitMs = s.hasHadViewer ? idleTimeoutMs : neverConnectedTimeoutMs;
            if (limitMs > 0 && (now - idleSince) >= limitMs) {
                await stopAccountSession(s.accountId, {
                    reason: s.hasHadViewer ? 'idle_timeout' : 'never_connected_timeout'
                });
                return true;
            }
        }
        if (typeof s.browserHandle?.isAlive === 'function') {
            try {
                const alive = await s.browserHandle.isAlive();
                if (alive === false) {
                    await stopAccountSession(s.accountId, { reason: 'browser_exited' });
                    return true;
                }
            } catch {
                // ignore transient liveness check error
            }
        }
        return false;
    }

    async function runReaperTick() {
        if (reaperRunning || isShuttingDown) return;
        const active = [...sessions.values()].filter((s) => !s.closing);
        if (active.length === 0) return;

        reaperRunning = true;
        try {
            for (const s of active) {
                await checkSessionTimeoutOrLiveness(s);
            }
        } finally {
            reaperRunning = false;
        }
    }

    async function runSessionHeartbeat(s) {
        if (!s || s.closing || s.heartbeatRunning || sessions.get(s.accountId) !== s) return;
        s.heartbeatRunning = true;
        try {
            const stopped = await checkSessionTimeoutOrLiveness(s);
            if (stopped || s.closing) return;

            const store = typeof getVaultStore === 'function' ? getVaultStore() : vaultStore;
            if (!store) return;

            // 1) Re-check grant for non-admin sessions
            if (!s.isAdmin && typeof store.checkUserAccountGrant === 'function') {
                const check = await store.checkUserAccountGrant({
                    userId: s.userId,
                    accountId: s.accountId,
                    requiredPerm: 'launch_cloud'
                });
                if (!check?.allowed) {
                    await stopAccountSession(s.accountId, {
                        reason: check?.reason === 'expired' ? 'grant_expired' : 'grant_revoked'
                    });
                    return;
                }
            }

            // 2) Renew PG account lease
            if (typeof store.heartbeatLease === 'function') {
                const renewed = await store.heartbeatLease({
                    accountIdOrEmail: s.accountId,
                    accountId: s.accountId,
                    leaseToken: s.leaseToken,
                    fencingToken: s.fencingToken,
                    pid: process.pid,
                    machineId,
                    ttlSec: leaseTtlSec
                });
                if (renewed?.expiresAt) {
                    s.leaseExpiresAt = renewed.expiresAt;
                }
            }

            // 3) Renew PG resource leases
            if (s.resourceLeases.length > 0 && typeof store.heartbeatResourceLeases === 'function') {
                await store.heartbeatResourceLeases({
                    leases: s.resourceLeases.map((r) => ({
                        resourceKey: r.resourceKey,
                        leaseToken: r.leaseToken,
                        fencingToken: r.fencingToken
                    })),
                    ttlSec: leaseTtlSec,
                    holderMachineId: machineId,
                    machineId
                });
            }
        } catch (err) {
            const code = String(err?.code || '');
            const status = Number(err?.status || err?.statusCode || 0);
            if (
                status === 409
                || status === 403
                || status === 410
                || code === 'vault_lease_revoked'
                || code === 'vault_grant_revoked'
                || code === 'vault_grant_expired'
                || code === 'vault_grant_forbidden'
            ) {
                await stopAccountSession(s.accountId, { reason: code || 'lease_revoked' });
            }
        } finally {
            s.heartbeatRunning = false;
        }
    }

    function startSessionHeartbeatTimer(s) {
        if (!(heartbeatIntervalMs > 0) || s.heartbeatTimer) return;
        s.heartbeatTimer = setInterval(() => {
            void runSessionHeartbeat(s);
        }, heartbeatIntervalMs);
        s.heartbeatTimer.unref?.();
    }

    async function releaseLeasesBestEffort(store, { accountId, lease, resourceLeases, actor, ip }) {
        if (!store) return;
        if (Array.isArray(resourceLeases) && resourceLeases.length > 0 && typeof store.releaseResourceLeases === 'function') {
            try {
                await store.releaseResourceLeases({
                    leases: resourceLeases.map((r) => ({
                        resourceKey: r.resourceKey,
                        leaseToken: r.leaseToken,
                        fencingToken: r.fencingToken
                    })),
                    holderMachineId: machineId,
                    machineId,
                    holderActor: actor || 'system',
                    actor: actor || 'system',
                    ip: ip || null
                });
            } catch {
                // Best-effort cleanup; never block account lease or Xvnc teardown
            }
        }
        if (lease?.leaseToken && typeof store.releaseLease === 'function') {
            try {
                await store.releaseLease({
                    accountIdOrEmail: accountId,
                    accountId,
                    leaseToken: lease.leaseToken,
                    fencingToken: lease.fencingToken,
                    machineId,
                    actor: actor || 'system',
                    ip: ip || null
                });
            } catch {
                // Best-effort cleanup (lease may already be revoked/force-released)
            }
        }
    }

    async function startAccountSession({
        accountId,
        user,
        isAdmin = false,
        ip = null
    } = {}) {
        if (isShuttingDown) {
            throw makeVaultError('服务正在关闭，暂无法启动云端会话', 503, 'gateway_shutdown');
        }
        if (!accountId || !String(accountId).trim()) {
            throw makeVaultError('缺少账号标识 accountId', 400, 'vault_invalid_input');
        }
        if (!user || !user.id) {
            throw makeVaultError('缺少用户信息', 401, 'vault_unauthorized');
        }

        const store = resolveVaultStoreOrThrow();

        // 1) Resolve account & verify grant (fail-closed for non-admins)
        let grant = null;
        let rawAccount = null;
        if (!isAdmin) {
            if (typeof store.checkUserAccountGrant !== 'function') {
                throw makeVaultError('Vault 存储未实现授权校验', 503, 'vault_not_configured');
            }
            const check = await store.checkUserAccountGrant({
                userId: user.id,
                accountId,
                requiredPerm: 'launch_cloud'
            });
            if (!check?.allowed) {
                const isExpired = check?.code === 'vault_grant_expired' || check?.reason === 'expired';
                throw makeVaultError(
                    isExpired ? '该账号的授权已过期' : '无权启动该账号的云端浏览器',
                    isExpired ? 410 : 403,
                    check?.code || (isExpired ? 'vault_grant_expired' : 'vault_grant_forbidden')
                );
            }
            grant = check.grant || null;
            rawAccount = check.account || null;
        } else {
            if (typeof store.getAccount !== 'function') {
                throw makeVaultError('Vault 存储未实现账号查询', 503, 'vault_not_configured');
            }
            rawAccount = await store.getAccount(accountId);
            if (!rawAccount) {
                throw makeVaultError('账号不存在', 404, 'vault_not_found');
            }
        }

        const account = normalizeAccountMeta(rawAccount);
        if (!account?.id) {
            throw makeVaultError('账号不存在', 404, 'vault_not_found');
        }
        const canonicalAccountId = account.id;

        // If a previous session for this account is currently stopping, wait for its graceful teardown first
        const closingSession = sessions.get(canonicalAccountId);
        if (closingSession && closingSession.closing && closingSession.stopPromise) {
            await closingSession.stopPromise.catch(() => {});
        }

        // 2) Check existing active / pending session for canonicalAccountId
        const existing = sessions.get(canonicalAccountId);
        if (existing && !existing.closing) {
            if (existing.userId === user.id) {
                return existing;
            }
            throw makeVaultError(
                `该账号正由 ${existing.username || '其他用户'} 在云端使用中`,
                409,
                'vault_lease_conflict',
                {
                    holder: {
                        userId: existing.userId,
                        username: existing.username
                    }
                }
            );
        }

        const inflight = pendingStarts.get(canonicalAccountId);
        if (inflight) {
            if (inflight.userId === user.id) {
                return inflight.promise;
            }
            throw makeVaultError(
                `该账号正由 ${inflight.username || '其他用户'} 启动中`,
                409,
                'vault_lease_conflict',
                {
                    holder: {
                        userId: inflight.userId,
                        username: inflight.username
                    }
                }
            );
        }

        // 3) Validate account.primaryDeviceId exists
        const deviceId = account.primaryDeviceId ? String(account.primaryDeviceId).trim() : '';
        if (!deviceId || !isSafeDeviceId(deviceId)) {
            throw makeVaultError('该账号尚未绑定有效的浏览器设备，无法启动云端环境', 409, 'device_missing');
        }

        const sessionId = crypto.randomUUID();
        const pendingEntry = {
            sessionId,
            promise: null,
            accountId: canonicalAccountId,
            userId: user.id,
            username: user.username || '',
            cancelled: false,
            cancelReason: null,
            actor: null
        };

        const startPromise = (async () => {
            let lease = null;
            let resourceLeases = [];
            let slot = null;
            let reservedDisplay = false;
            let workDir = null;
            let xvncProc = null;
            let openboxProc = null;
            let browserHandle = null;
            let dbSessionCreated = false;
            let startupCompleted = false;
            let xvncStderr = '';
            let xvncSpawnError = null;
            let openboxSpawnError = null;

            const assertNotCancelled = () => {
                if (pendingEntry.cancelled || isShuttingDown) {
                    throw makeVaultError(
                        `启动已取消 (${pendingEntry.cancelReason || 'cancelled'})`,
                        409,
                        'session_cancelled'
                    );
                }
            };

            try {
                assertNotCancelled();

                // 4) Acquire PG account lease
                lease = await store.acquireLease({
                    accountIdOrEmail: canonicalAccountId,
                    accountId: canonicalAccountId,
                    deviceId,
                    machineId,
                    hostname: os.hostname(),
                    holderHostname: os.hostname(),
                    pid: process.pid,
                    holderPid: process.pid,
                    actor: user.username || user.id,
                    holderActor: user.username || user.id,
                    ttlSec: leaseTtlSec,
                    ip
                });

                assertNotCancelled();

                // 5) Pull device bundle (ProfileSpecV2 + latest/good storageState)
                const bundle = await store.pullDeviceBundle({
                    accountIdOrEmail: canonicalAccountId,
                    deviceId,
                    includeGoodState: true,
                    machineId,
                    actor: user.username || user.id,
                    ip
                });
                const profileSpec = bundle?.profileSpec || bundle?.device?.profileSpec || null;
                if (!isPlainObject(profileSpec)) {
                    throw makeVaultError('设备缺少有效的 ProfileSpec 配置', 409, 'device_missing');
                }
                const expectedIdentitySha256 =
                    bundle?.identitySha256
                    || bundle?.device?.identitySha256
                    || null;
                const snapshotRevisionIn =
                    bundle?.revision !== undefined && bundle?.revision !== null
                        ? Number(bundle.revision)
                        : null;

                assertNotCancelled();

                // 6) Fail-closed pre-launch ProfileSpecV2 identity & parity validation
                const validateFn = typeof validateSpecImpl === 'function' ? validateSpecImpl : defaultValidateSpecBeforeLaunch;
                await validateFn({
                    profileSpec,
                    expectedIdentitySha256,
                    ...(installedCamoufoxVersion !== undefined && installedCamoufoxVersion !== null
                        ? { installedCamoufoxVersion }
                        : {}),
                    ...(enforceCrossHostParity !== undefined
                        ? { enforceCrossHostParity }
                        : {}),
                    throwOnError: true
                });

                assertNotCancelled();

                // 7) Resolve exit proxy & acquire PG resource leases (tunnel:<SN>, exit-ip:<IP>)
                const exitInfo = typeof resolveExitProxy === 'function'
                    ? await resolveExitProxy({ account, profileSpec })
                    : defaultResolveExitProxy({ account, profileSpec });
                const proxy = exitInfo?.proxy || null;
                const exitSn = exitInfo?.exitSn || account.exitSn || null;
                const exitIp = exitInfo?.exitIp || account.exitIp || null;

                if (disableDirectEgress && !proxy) {
                    throw makeVaultError('禁止直连出口：该账号未配置可用代理出口', 409, 'vault_proxy_required');
                }

                const resourceKeys = [];
                if (exitSn) resourceKeys.push(`tunnel:${String(exitSn).trim()}`);
                if (exitIp) resourceKeys.push(`exit-ip:${String(exitIp).trim()}`);
                if (resourceKeys.length > 0 && typeof store.acquireResourceLeases === 'function') {
                    const resLeaseOut = await store.acquireResourceLeases({
                        keys: resourceKeys,
                        ttlSec: leaseTtlSec,
                        holderMachineId: machineId,
                        machineId,
                        holderHostname: os.hostname(),
                        hostname: os.hostname(),
                        holderPid: process.pid,
                        pid: process.pid,
                        holderActor: user.username || user.id,
                        actor: user.username || user.id,
                        meta: {
                            accountId: canonicalAccountId,
                            sessionId,
                            userId: user.id
                        },
                        ip
                    });
                    resourceLeases = Array.isArray(resLeaseOut?.leases) ? resLeaseOut.leases : [];
                }

                assertNotCancelled();

                // 8) Lock Xvnc viewport strictly to ProfileSpecV2 screen/window dimensions
                const { width, height } = resolveLockedViewportFromSpec(profileSpec);

                // 9) Allocate display slot, create isolated 0700 workdir, spawn Xvnc + openbox
                slot = await allocateDisplaySlot(displayPool, {
                    startNum: displayStart,
                    endNum: displayEnd,
                    useUnixSocket,
                    checkPortFree: checkPortFreeImpl,
                    pathExists: pathExistsImpl
                });
                reservedDisplay = true;

                assertNotCancelled();

                const workRoot = ensureSessionWorkRoot(sessionWorkRoot);
                workDir = path.join(workRoot, sessionId);
                fs.mkdirSync(workDir, { recursive: true, mode: tmpDirMode });
                fs.chmodSync(workDir, tmpDirMode);

                const { rcPath } = createOpenboxConfig(workDir);
                const rfbUnixPath = useUnixSocket ? path.join(workDir, 'vnc.sock') : null;

                // Xvnc keeps -AcceptCutText=1 and -SendCutText=1 so subaccount clipboard works freely
                const xvncArgs = [
                    slot.display,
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
                            '-rfbport', String(slot.rfbPort),
                            '-localhost', 'yes'
                        ]),
                    '-SecurityTypes', 'None',
                    '-AlwaysShared',
                    '-AcceptCutText=1',
                    '-SendCutText=1',
                    '-dpi', '96'
                ];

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

                assertNotCancelled();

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

                assertNotCancelled();

                // 10) Materialize isolated profile.json & storage-state.json (0600) when launching locally,
                // or delegate ephemeral materialization to studio backend RPC; record DB session ('starting')
                const useBackendRpcLaunch = typeof launchBrowserImpl !== 'function' && hasBackendRpcDelegate;
                const initialStorageState = selectInitialStorageState(bundle);

                let profilesDir = null;
                let profileDir = null;
                let profileJsonPath = null;
                let storageStatePath = null;
                let goodStorageStatePath = null;

                if (!useBackendRpcLaunch) {
                    profilesDir = path.join(workDir, 'profiles');
                    profileDir = path.join(profilesDir, deviceId);
                    fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });

                    profileJsonPath = path.join(profileDir, 'profile.json');
                    storageStatePath = path.join(profileDir, 'storage-state.json');
                    goodStorageStatePath = path.join(profileDir, 'storage-state.good.json');

                    const localProfileSpec = {
                        ...profileSpec,
                        id: profileSpec.id || deviceId,
                        profileDir,
                        storageStatePath
                    };
                    fs.writeFileSync(profileJsonPath, JSON.stringify(localProfileSpec, null, 2), { mode: 0o600 });

                    if (initialStorageState) {
                        fs.writeFileSync(storageStatePath, JSON.stringify(initialStorageState, null, 2), { mode: 0o600 });
                    }
                    if (bundle?.goodStorageState) {
                        fs.writeFileSync(goodStorageStatePath, JSON.stringify(bundle.goodStorageState, null, 2), { mode: 0o600 });
                    }
                }

                if (typeof store.createCloudStreamSession === 'function') {
                    await store.createCloudStreamSession({
                        sessionId,
                        accountId: canonicalAccountId,
                        deviceId,
                        userId: user.id,
                        username: user.username || '',
                        displayNum: slot.displayNum,
                        leaseFencingToken: lease.fencingToken,
                        snapshotRevisionIn
                    });
                    dbSessionCreated = true;
                }

                assertNotCancelled();

                // 11) Launch Camoufox browser on DISPLAY=:N (full permissions, NO DevTools/download/page restrictions)
                const launchFn = typeof launchBrowserImpl === 'function'
                    ? launchBrowserImpl
                    : (hasBackendRpcDelegate ? launchBrowserViaBackendRpc : defaultLaunchBrowser);
                browserHandle = await launchFn({
                    sessionId,
                    accountId: canonicalAccountId,
                    deviceId,
                    email: account.email,
                    display: slot.display,
                    displayNum: slot.displayNum,
                    width,
                    height,
                    workDir,
                    profilesDir,
                    profileDir,
                    profileJsonPath,
                    storageStatePath,
                    goodStorageStatePath,
                    profileSpec,
                    storageState: initialStorageState,
                    goodStorageState: bundle?.goodStorageState || null,
                    expectedIdentitySha256,
                    proxy,
                    exitSn,
                    exitIp,
                    user: { id: user.id, username: user.username || '' },
                    browserOptions: {
                        profileId: deviceId,
                        profilesDir,
                        headless: false,
                        expectedIdentitySha256,
                        enforceCamoufoxVersion: true,
                        allowIdentityMigration: false,
                        env: { DISPLAY: slot.display }
                    }
                });

                assertNotCancelled();

                // 12) Mark cloud_stream_sessions -> 'running', register session & start heartbeat/reaper
                const startedAtMs = nowImpl();
                const maxSessionMinutes = Number(grant?.maxSessionMinutes);
                const maxSessionExpiresMs = (Number.isFinite(maxSessionMinutes) && maxSessionMinutes > 0)
                    ? startedAtMs + maxSessionMinutes * 60_000
                    : null;
                const parsedGrantExpiresMs = grant?.expiresAt ? Date.parse(grant.expiresAt) : NaN;
                const grantExpiresAtMs = Number.isFinite(parsedGrantExpiresMs) ? parsedGrantExpiresMs : null;

                let sessionHardExpiresAtMs = null;
                if (maxSessionExpiresMs !== null && grantExpiresAtMs !== null) {
                    sessionHardExpiresAtMs = Math.min(maxSessionExpiresMs, grantExpiresAtMs);
                } else {
                    sessionHardExpiresAtMs = maxSessionExpiresMs ?? grantExpiresAtMs;
                }

                const expiresAt = sessionHardExpiresAtMs !== null
                    ? new Date(sessionHardExpiresAtMs).toISOString()
                    : (lease.expiresAt || null);

                if (dbSessionCreated && typeof store.updateCloudStreamSession === 'function') {
                    await store.updateCloudStreamSession({
                        sessionId,
                        status: 'running'
                    });
                }

                const session = {
                    sessionId,
                    accountId: canonicalAccountId,
                    deviceId,
                    email: account.email,
                    userId: user.id,
                    username: user.username || '',
                    isAdmin: Boolean(isAdmin),
                    display: slot.display,
                    displayNum: slot.displayNum,
                    rfbPort: useUnixSocket ? null : slot.rfbPort,
                    rfbUnixPath,
                    width,
                    height,
                    startedAt: new Date(startedAtMs).toISOString(),
                    startedAtMs,
                    expiresAt,
                    sessionHardExpiresAtMs,
                    grantExpiresAtMs,
                    maxSessionMinutes: Number.isFinite(maxSessionMinutes) && maxSessionMinutes > 0 ? maxSessionMinutes : null,
                    leaseToken: lease.leaseToken,
                    fencingToken: lease.fencingToken,
                    leaseExpiresAt: lease.expiresAt || null,
                    resourceLeases,
                    exitSn,
                    exitIp,
                    snapshotRevisionIn,
                    workDir,
                    profilesDir,
                    profileDir,
                    storageStatePath,
                    xvncProc,
                    openboxProc,
                    browserHandle,
                    wsClients: new Set(),
                    hasHadViewer: false,
                    lastViewerLeftAtMs: null,
                    heartbeatTimer: null,
                    heartbeatRunning: false,
                    closing: false,
                    stopPromise: null,
                    ip
                };

                xvncProc.once?.('exit', () => {
                    if (!startupCompleted) return;
                    if (sessions.get(canonicalAccountId) !== session || session.closing) return;
                    void stopAccountSession(canonicalAccountId, { reason: 'xvnc_exited' });
                });

                sessions.set(canonicalAccountId, session);
                sessionsById.set(sessionId, session);
                startupCompleted = true;

                startSessionHeartbeatTimer(session);
                ensureReaperRunning();
                notifySessionCount();

                onAudit({
                    userId: user.id,
                    username: user.username || '',
                    action: 'vault.stream.start',
                    target: canonicalAccountId,
                    detail: {
                        sessionId,
                        deviceId,
                        email: account.email,
                        display: slot.display,
                        width,
                        height,
                        exitSn,
                        exitIp,
                        transport: useUnixSocket ? 'unix' : 'tcp'
                    }
                });

                return session;
            } catch (err) {
                if (sessions.get(canonicalAccountId)?.sessionId === sessionId) {
                    sessions.delete(canonicalAccountId);
                }
                if (sessionsById.get(sessionId)?.sessionId === sessionId) {
                    sessionsById.delete(sessionId);
                }

                // Graceful browser stop if it already started (NEVER SIGKILL!)
                if (browserHandle) {
                    try {
                        await stopBrowserGracefully(browserHandle);
                    } catch {
                        // Best-effort rollback
                    }
                }

                if (dbSessionCreated && typeof store.updateCloudStreamSession === 'function') {
                    try {
                        await store.updateCloudStreamSession({
                            sessionId,
                            status: 'failed',
                            stopReason: String(err?.code || err?.message || 'start_failed').slice(0, 200),
                            stoppedAt: new Date(nowImpl()).toISOString()
                        });
                    } catch {
                        // Best-effort DB status update
                    }
                }

                await Promise.allSettled([
                    terminateChildProcess(openboxProc, terminateTimeoutMs),
                    terminateChildProcess(xvncProc, terminateTimeoutMs)
                ]);

                if (workDir) {
                    try {
                        fs.rmSync(workDir, { recursive: true, force: true });
                    } catch {}
                }
                if (reservedDisplay && slot) {
                    displayPool.delete(slot.displayNum);
                }

                await releaseLeasesBestEffort(store, {
                    accountId: canonicalAccountId,
                    lease,
                    resourceLeases,
                    actor: user.username || user.id,
                    ip
                });

                if (xvncStderr && err && typeof err === 'object' && !String(err.message || '').includes('Xvnc')) {
                    err.xvncStderr = xvncStderr;
                }
                throw err;
            } finally {
                if (pendingStarts.get(canonicalAccountId) === pendingEntry) {
                    pendingStarts.delete(canonicalAccountId);
                }
            }
        })();

        pendingEntry.promise = startPromise;
        pendingStarts.set(canonicalAccountId, pendingEntry);
        return startPromise;
    }

    async function stopAccountSession(
        accountIdOrSessionId,
        { reason = 'user_stopped', actor = null, skipPushOnEmpty = false } = {}
    ) {
        const key = String(accountIdOrSessionId || '').trim();
        if (!key) {
            return { stopped: true, hadSession: false };
        }

        // Cancel inflight startup for this account or sessionId if any
        let pending = pendingStarts.get(key) || null;
        if (!pending) {
            for (const entry of pendingStarts.values()) {
                if (entry.sessionId === key) {
                    pending = entry;
                    break;
                }
            }
        }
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

        let session = sessions.get(key) || sessionsById.get(key) || null;
        if (!session) {
            const lower = key.toLowerCase();
            for (const s of sessions.values()) {
                if (s.email && s.email.toLowerCase() === lower) {
                    session = s;
                    break;
                }
            }
        }
        if (!session) {
            return { stopped: true, hadSession: Boolean(pending) };
        }

        // Idempotent & serialized per session
        if (session.stopPromise) {
            return session.stopPromise;
        }

        session.closing = true;
        if (session.heartbeatTimer) {
            clearInterval(session.heartbeatTimer);
            session.heartbeatTimer = null;
        }
        notifySessionCount();

        session.stopPromise = (async () => {
            const store = typeof getVaultStore === 'function' ? getVaultStore() : vaultStore;
            const actorName = actor?.username || actor?.id || (typeof actor === 'string' ? actor : null) || session.username || session.userId;
            let pushResult = null;
            let pushError = null;

            try {
                if (store && typeof store.updateCloudStreamSession === 'function') {
                    try {
                        await store.updateCloudStreamSession({
                            sessionId: session.sessionId,
                            status: 'stopping',
                            stopReason: reason
                        });
                    } catch {
                        // Best-effort transition
                    }
                }

                // 1) Immediately disconnect all attached VNC WebSockets
                for (const entry of [...session.wsClients]) {
                    try { entry.ws.close?.(4003, reason); } catch {}
                    try { entry.ws.terminate?.(); } catch {}
                }
                session.wsClients.clear();

                // 2) Stop browser cleanly (NEVER SIGKILL!) so cookies flush to storage-state.json
                try {
                    await stopBrowserGracefully(session.browserHandle);
                } catch {
                    // Continue snapshot push & lease release even if browser had already exited
                }

                // 3) Push updated snapshot WITH leaseToken + fencingToken
                let updatedStorageState = null;
                if (typeof session.browserHandle?.getStorageState === 'function') {
                    try {
                        updatedStorageState = await session.browserHandle.getStorageState();
                    } catch {
                        updatedStorageState = null;
                    }
                }
                if (!updatedStorageState && !session.browserHandle?.backendDelegated) {
                    updatedStorageState = readStorageStateFromDisk(session.storageStatePath);
                }

                const shouldPush = Boolean(
                    store
                    && typeof store.pushDeviceBundle === 'function'
                    && updatedStorageState
                    && !(skipPushOnEmpty && isStorageStateEmpty(updatedStorageState))
                );

                if (shouldPush) {
                    try {
                        pushResult = await store.pushDeviceBundle({
                            accountIdOrEmail: session.accountId,
                            deviceId: session.deviceId,
                            profileSpec: null,
                            storageState: updatedStorageState,
                            leaseToken: session.leaseToken,
                            fencingToken: session.fencingToken,
                            requireLease: true,
                            rejectOnGoodDowngrade: false,
                            machineId,
                            actor: actorName,
                            ip: session.ip
                        });
                    } catch (err) {
                        // Gracefully record fencing/downgrade errors without leaking leases or Xvnc
                        pushError = {
                            code: err?.code || 'push_failed',
                            message: err?.message || String(err)
                        };
                    }
                }

                // 4) Update vault.cloud_stream_sessions status -> 'stopped'
                if (store && typeof store.updateCloudStreamSession === 'function') {
                    try {
                        await store.updateCloudStreamSession({
                            sessionId: session.sessionId,
                            status: 'stopped',
                            stopReason: reason,
                            snapshotRevisionOut: pushResult?.revision ?? null,
                            stoppedAt: new Date(nowImpl()).toISOString()
                        });
                    } catch {
                        // Best-effort DB status update
                    }
                }

                // 5) Release PG resource_leases and PG account_leases
                await releaseLeasesBestEffort(store, {
                    accountId: session.accountId,
                    lease: {
                        leaseToken: session.leaseToken,
                        fencingToken: session.fencingToken
                    },
                    resourceLeases: session.resourceLeases,
                    actor: actorName,
                    ip: session.ip
                });
            } finally {
                // 6) Terminate openbox & Xvnc, delete isolated workdir, release display slot
                await Promise.allSettled([
                    terminateChildProcess(session.openboxProc, terminateTimeoutMs),
                    terminateChildProcess(session.xvncProc, terminateTimeoutMs)
                ]);
                if (session.workDir) {
                    try {
                        fs.rmSync(session.workDir, { recursive: true, force: true });
                    } catch {}
                }
                displayPool.delete(session.displayNum);

                if (sessions.get(session.accountId) === session) {
                    sessions.delete(session.accountId);
                }
                if (sessionsById.get(session.sessionId) === session) {
                    sessionsById.delete(session.sessionId);
                }
                notifySessionCount();

                onAudit({
                    userId: actor?.id || session.userId,
                    username: actorName,
                    action: 'vault.stream.stop',
                    target: session.accountId,
                    detail: {
                        sessionId: session.sessionId,
                        deviceId: session.deviceId,
                        email: session.email,
                        reason,
                        ownerUser: session.username,
                        snapshotRevisionOut: pushResult?.revision ?? null,
                        preservedGoodSnapshot: Boolean(pushResult?.preservedGoodSnapshot),
                        pushWarning: pushResult?.warning || pushError?.code || null
                    }
                });
            }

            return {
                stopped: true,
                hadSession: true,
                sessionId: session.sessionId,
                accountId: session.accountId,
                pushResult,
                pushError
            };
        })();

        return session.stopPromise;
    }

    async function revokeUserSessions(
        userId,
        { accountId = null, reason = 'grant_revoked', actor = null } = {}
    ) {
        if (!userId) return [];
        const targetAcct = accountId ? String(accountId).trim() : null;
        const targetAcctLower = targetAcct ? targetAcct.toLowerCase() : null;

        // Immediately close all matching viewer WebSockets so remote screens go dark instantaneously
        disconnectUserSockets(userId, targetAcct, reason);

        const targetAccountIds = new Set();
        for (const s of sessions.values()) {
            if (s.userId !== userId) continue;
            if (
                targetAcct
                && s.accountId !== targetAcct
                && s.sessionId !== targetAcct
                && (!s.email || s.email.toLowerCase() !== targetAcctLower)
            ) {
                continue;
            }
            targetAccountIds.add(s.accountId);
        }

        for (const [acctId, pending] of pendingStarts.entries()) {
            if (pending.userId !== userId) continue;
            if (targetAcct && acctId !== targetAcct) continue;
            pending.cancelled = true;
            pending.cancelReason = reason;
            pending.actor = actor;
            targetAccountIds.add(acctId);
        }

        const targets = [...targetAccountIds];
        await Promise.allSettled(
            targets.map((acctId) => stopAccountSession(acctId, { reason, actor }))
        );
        return targets;
    }

    async function shutdownAll() {
        isShuttingDown = true;
        stopReaperTimer();

        for (const pending of pendingStarts.values()) {
            pending.cancelled = true;
            pending.cancelReason = 'gateway_shutdown';
        }
        const ids = new Set([...sessions.keys(), ...pendingStarts.keys()]);
        await Promise.allSettled(
            [...ids].map((acctId) => stopAccountSession(acctId, { reason: 'gateway_shutdown' }))
        );
    }

    return {
        startAccountSession,
        stopAccountSession,
        getSession,
        getSessionById,
        listSessions,
        getActiveStreamsMap,
        registerWsClient,
        disconnectUserSockets,
        revokeUserSessions,
        shutdownAll,
        // Exposed for deterministic testing & diagnostics
        _runReaperTick: runReaperTick,
        _runSessionHeartbeat: (accountId) => {
            const s = sessions.get(String(accountId));
            return s ? runSessionHeartbeat(s) : Promise.resolve();
        }
    };
}
