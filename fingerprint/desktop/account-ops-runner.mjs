// SPDX-License-Identifier: AGPL-3.0-or-later
// Camoufox Studio Admin Edition — Controlled Account Ops Runner (Phase 2: open_browser)
//
// Invariants:
// - Per-account mutex (one active job per email)
// - Pre-spawn active lease check (.camoufox-leases~/<deviceId> live PID => 409)
// - Pre-spawn /tmp/hold_quit_<deviceId> cleanup (refuses launch if unremovable)
// - Detached independent process group with stdout/stderr redirected to 0600 log file
//   under <stateDir>/account-jobs/<deviceId>.log (NO pipes => zero EPIPE on parent exit)
// - Log retention cap: max 3 files per device and max 7 days
// - Strict environment whitelist matching CLI execution (zero CAMOUFOX_UI_* / CAMOUFOX_EDITION / DSH_*)
// - App restart recovery: stop/status/log fallback to live lease + log file by email
// - Graceful stop order: write hold_quit file -> wait >= 15s -> SIGTERM (NEVER SIGKILL)
// - logTail read from log file on demand and sanitized (max 80 lines)

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn as defaultSpawn } from 'node:child_process';
import {
    countLoginCookies,
    inspectProfileLease,
    isProcessAlive,
    normalizeEmail,
    profileIdForAccount,
    readOfflineDirtyMarker
} from './account-manager-store.mjs';
import {
    loadVaultClientConfig,
    materializeDeviceBundle,
    readLocalDeviceVaultMeta
} from './account-vault-client.mjs';
import {
    DEFAULT_LEASE_HEARTBEAT_MS,
    DEFAULT_LEASE_TTL_SEC,
    VAULT_ERROR_CODES,
    computeProfileIdentitySha256
} from './account-vault-contract.mjs';

let profileSpecV2Mod = null;
try {
    profileSpecV2Mod = await import('../../farm/core/profile-spec-v2.mjs');
} catch {
    profileSpecV2Mod = null;
}

const VAULT_ACCOUNT_META_ALLOWLIST = Object.freeze([
    'email',
    'accountId',
    'exit_sn',
    'exit_ip',
    'exit_org',
    'exit_city',
    'exit_country',
    'primary_device_id',
    'identitySha256',
    'camoufoxVersion'
]);

function readJsonFileIfExists(filePath) {
    if (!filePath || !fs.existsSync(filePath)) return null;
    try {
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
    } catch {
        return null;
    }
}

function buildSafeVaultAccountMeta(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const out = {};
    let hasAny = false;
    for (const key of VAULT_ACCOUNT_META_ALLOWLIST) {
        if (!Object.prototype.hasOwnProperty.call(raw, key)) continue;
        const val = raw[key];
        if (val === undefined) continue;
        if (val === null) {
            out[key] = null;
            hasAny = true;
        } else if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
            out[key] = val;
            hasAny = true;
        }
    }
    return hasAny ? out : null;
}

function validatePulledProfileSpecOrThrow({
    profileSpec,
    expectedIdentitySha256 = null,
    expectedCamoufoxVersion = null,
    installedCamoufoxVersion = null,
    allowVersionMinorDrift = false
}) {
    if (!profileSpec || typeof profileSpec !== 'object') return;
    if (profileSpecV2Mod && typeof profileSpecV2Mod.validateSpecBeforeLaunch === 'function') {
        const effInstalled = installedCamoufoxVersion
            ?? profileSpecV2Mod.detectInstalledCamoufoxVersion?.()?.version
            ?? null;
        const hasEmbeddedV2Prefs = Boolean(
            Number(profileSpec.schemaVersion || 0) >= 2 && profileSpec.immutable?.sessionPrefs
        );
        profileSpecV2Mod.validateSpecBeforeLaunch({
            profileSpec,
            expectedIdentitySha256,
            expectedCamoufoxVersion,
            installedCamoufoxVersion: effInstalled,
            allowVersionMinorDrift: Boolean(allowVersionMinorDrift),
            enforceCrossHostParity: hasEmbeddedV2Prefs,
            throwOnError: true
        });
        return;
    }
    // Fallback when running in flat desktop-only deployment without farm/core/profile-spec-v2.mjs
    if (expectedIdentitySha256) {
        const expected = String(expectedIdentitySha256).trim().toLowerCase();
        const actual = computeProfileIdentitySha256(profileSpec);
        if (!actual || actual !== expected) {
            throw Object.assign(
                new Error(`Profile identitySha256 mismatch (expected=${expected}, actual=${actual || 'null'})`),
                {
                    status: 409,
                    code: VAULT_ERROR_CODES.IDENTITY_DRIFT || 'vault_identity_drift',
                    expectedIdentitySha256: expected,
                    actualIdentitySha256: actual
                }
            );
        }
    }
}

const HERE = path.dirname(fileURLToPath(import.meta.url));

export const DEFAULT_STOP_WAIT_MS = 15_000;
export const DEFAULT_SIGTERM_WAIT_MS = 5_000;
export const MAX_LOG_TAIL_LINES = 80;
export const MAX_LOG_FILES_PER_DEVICE = 3;
export const MAX_LOG_AGE_MS = 7 * 24 * 60 * 60 * 1000;
export const LOG_TAIL_READ_BYTES = 64 * 1024;
export const PRE_RESTART_STATUS_LABEL = '运行中（本次 App 启动前打开）';

export const ENV_WHITELIST = Object.freeze([
    'HOME',
    'TMPDIR',
    'USER',
    'LOGNAME',
    'LANG',
    'SHELL',
    'no_proxy',
    'NO_PROXY'
]);

const SUPPORTED_ACTIONS = new Set(['open_browser']);

export function redactLogLine(line) {
    return String(line || '')
        .replace(/cfx_m_[A-Za-z0-9_-]+/gi, '[REDACTED]')
        .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, '[REDACTED]')
        .replace(/1\/\/[A-Za-z0-9_-]{12,}/g, '[REDACTED]')
        .replace(/ya29\.[A-Za-z0-9._-]{12,}/g, '[REDACTED]')
        .replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, '[REDACTED]')
        .replace(/otpauth:\/\/[^\s"'`]+/gi, '[REDACTED]')
        .replace(/((?:socks5h?|https?):\/\/[^:\s"'`/@]+:)([^@\s"'`]+)(@)/gi, '$1[REDACTED]$3')
        .replace(
            /(\b(?:SID|HSID|SSID|APISID|SAPISID|LSID|SIDCC|__Secure-[13]P(?:SID|APISID|SIDTS|SIDCC))\s*=\s*)([^\s"';,&}\]]+)/g,
            '$1[REDACTED]'
        )
        .replace(
            /(["']?(?:password|passwd|totpSecret|totp_secret|totp_code|otpauthUri|otpauth_uri|refresh_token|refreshToken|access_token|accessToken|id_token|idToken|leaseToken|lease_token|secret|apiKey|api_key)["']?\s*[:=]\s*["'])([^"']*)(["'])/gi,
            '$1[REDACTED]$3'
        )
        .replace(
            /(\b(?:password|passwd|totpSecret|totp_secret|totp_code|otpauthUri|otpauth_uri|refresh_token|refreshToken|access_token|accessToken|id_token|idToken|leaseToken|lease_token|secret|apiKey|api_key)\s*[:=]\s*)(?!["']|\[REDACTED\])([^\s"',;}\]]+)/gi,
            '$1[REDACTED]'
        );
}

export function sanitizeDeviceId(deviceId) {
    const safeId = String(deviceId || '').replace(/[^A-Za-z0-9._-]/g, '');
    if (!safeId) {
        throw Object.assign(new Error('无效的设备 ID'), {
            status: 400,
            code: 'INVALID_DEVICE_ID'
        });
    }
    return safeId;
}

export function resolveHoldQuitPath(deviceId, quitDir = '/tmp') {
    const safeId = sanitizeDeviceId(deviceId);
    return path.join(quitDir, `hold_quit_${safeId}`);
}

export function resolveAccountJobsDir({ stateDir = null, profilesDir = null } = {}) {
    const baseStateDir =
        (stateDir && String(stateDir).trim()) ||
        (profilesDir ? path.dirname(path.resolve(String(profilesDir))) : null) ||
        (process.env.GMAIL_CREATOR_STATE_DIR && String(process.env.GMAIL_CREATOR_STATE_DIR).trim()) ||
        path.join(os.homedir(), '.local', 'state', 'gmail-account-creator');
    return path.join(path.resolve(baseStateDir), 'account-jobs');
}

export function resolveDeviceLogPath(deviceId, jobsDir) {
    const safeId = sanitizeDeviceId(deviceId);
    return path.join(jobsDir, `${safeId}.log`);
}

/**
 * Rotate & prune logs under <stateDir>/account-jobs/:
 * - Keep at most `maxFilesPerDevice` files per device (<id>.log, <id>.1.log, <id>.2.log)
 * - Prune any log files older than `maxAgeMs` (default 7 days)
 * - Open <id>.log in append mode with 0600 permissions
 */
export function prepareDeviceLogFile(
    deviceId,
    jobsDir,
    {
        maxFilesPerDevice = MAX_LOG_FILES_PER_DEVICE,
        maxAgeMs = MAX_LOG_AGE_MS,
        nowMs = Date.now()
    } = {}
) {
    const safeId = sanitizeDeviceId(deviceId);
    fs.mkdirSync(jobsDir, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(jobsDir, 0o700); } catch { /* ignore */ }

    // Prune stale log files older than maxAgeMs
    try {
        for (const name of fs.readdirSync(jobsDir)) {
            if (!name.endsWith('.log')) continue;
            const full = path.join(jobsDir, name);
            try {
                const st = fs.statSync(full);
                if (st.isFile() && nowMs - st.mtimeMs > maxAgeMs) {
                    fs.rmSync(full, { force: true });
                }
            } catch { /* ignore */ }
        }
    } catch { /* ignore */ }

    const activePath = path.join(jobsDir, `${safeId}.log`);
    const keepSlots = Math.max(1, Number(maxFilesPerDevice) || MAX_LOG_FILES_PER_DEVICE);

    // Rotate previous <id>.log before starting a new run (active lease check already passed)
    try {
        if (fs.existsSync(activePath) && fs.statSync(activePath).size > 0) {
            const oldestIdx = keepSlots - 1;
            const oldestPath = path.join(jobsDir, `${safeId}.${oldestIdx}.log`);
            try { fs.rmSync(oldestPath, { force: true }); } catch { /* ignore */ }

            for (let i = oldestIdx - 1; i >= 1; i -= 1) {
                const src = path.join(jobsDir, `${safeId}.${i}.log`);
                const dst = path.join(jobsDir, `${safeId}.${i + 1}.log`);
                if (fs.existsSync(src)) {
                    try { fs.renameSync(src, dst); } catch { /* ignore */ }
                }
            }
            if (keepSlots > 1) {
                try { fs.renameSync(activePath, path.join(jobsDir, `${safeId}.1.log`)); } catch { /* ignore */ }
            } else {
                try { fs.rmSync(activePath, { force: true }); } catch { /* ignore */ }
            }
        }
    } catch { /* ignore */ }

    // Clean any surplus rotated files beyond retention cap
    try {
        const prefix = `${safeId}.`;
        for (const name of fs.readdirSync(jobsDir)) {
            if (!name.startsWith(prefix) || !name.endsWith('.log')) continue;
            const mid = name.slice(prefix.length, -4);
            const idx = Number(mid);
            if (Number.isInteger(idx) && idx >= keepSlots) {
                try { fs.rmSync(path.join(jobsDir, name), { force: true }); } catch { /* ignore */ }
            }
        }
    } catch { /* ignore */ }

    const fd = fs.openSync(activePath, 'a', 0o600);
    try { fs.chmodSync(activePath, 0o600); } catch { /* ignore */ }
    return { logFile: activePath, fd };
}

/**
 * Read the tail of a device log file from disk and redact every line.
 */
export function readSanitizedLogTail(logFile, maxLines = MAX_LOG_TAIL_LINES) {
    if (!logFile || !fs.existsSync(logFile)) return [];
    let fd = null;
    try {
        fd = fs.openSync(logFile, 'r');
        const st = fs.fstatSync(fd);
        if (!st.isFile() || st.size === 0) return [];
        const readSize = Math.min(st.size, LOG_TAIL_READ_BYTES);
        const startOffset = st.size - readSize;
        const buf = Buffer.allocUnsafe(readSize);
        const bytesRead = fs.readSync(fd, buf, 0, readSize, startOffset);
        const raw = buf.subarray(0, bytesRead).toString('utf8');
        let lines = raw.split(/\r?\n/);
        if (startOffset > 0 && lines.length > 1) {
            lines = lines.slice(1);
        }
        const nonEmpty = lines.map((l) => l.trimEnd()).filter(Boolean);
        return nonEmpty.slice(-maxLines).map((l) => redactLogLine(l));
    } catch {
        return [];
    } finally {
        if (fd !== null) {
            try { fs.closeSync(fd); } catch { /* ignore */ }
        }
    }
}

export function buildWhitelistedPath(rawPath, execPath = process.execPath) {
    const sep = path.delimiter || ':';
    const nodeDir = execPath ? path.dirname(String(execPath)) : '';
    const candidates = [
        nodeDir,
        ...String(rawPath || '').split(sep),
        '/usr/bin',
        '/bin'
    ].filter(Boolean);
    const seen = new Set();
    const out = [];
    for (const dir of candidates) {
        if (seen.has(dir)) continue;
        seen.add(dir);
        out.push(dir);
    }
    return out.join(sep);
}

/**
 * Build strictly whitelisted child process environment for open-account.mjs.
 * - Keeps ONLY: HOME, TMPDIR, USER, LOGNAME, LANG, SHELL, no_proxy, NO_PROXY
 * - PATH = <dirname(execPath)> + <original PATH> + /usr/bin:/bin
 * - Explicitly sets V_EMAIL, optional NATIVE_PROFILE_ID, optional CAMOUFOX_PROFILES_DIR
 * - Drops everything else (CAMOUFOX_EDITION, CAMOUFOX_UI_*, DSH_*, mise, headless, V_ALLOW_IP_CHANGE, secrets)
 */
export function buildAccountBrowserEnv({
    baseEnv = process.env,
    email,
    nativeProfileId = null,
    profilesDir = null,
    leaseGuardFile = null,
    vaultAccountMeta = null,
    execPath = process.execPath
} = {}) {
    const env = {};
    for (const key of ENV_WHITELIST) {
        if (baseEnv && Object.prototype.hasOwnProperty.call(baseEnv, key) && baseEnv[key] !== undefined) {
            env[key] = String(baseEnv[key]);
        }
    }
    env.PATH = buildWhitelistedPath(baseEnv?.PATH, execPath);
    env.V_EMAIL = normalizeEmail(email);
    if (nativeProfileId) {
        env.NATIVE_PROFILE_ID = String(nativeProfileId).trim();
    }
    if (profilesDir) {
        env.CAMOUFOX_PROFILES_DIR = String(profilesDir);
    }
    if (leaseGuardFile) {
        env.CAMOUFOX_VAULT_LEASE_GUARD_FILE = String(leaseGuardFile);
    }
    const safeVaultMeta = buildSafeVaultAccountMeta(vaultAccountMeta);
    if (safeVaultMeta) {
        env.CAMOUFOX_VAULT_ACCOUNT_JSON = JSON.stringify(safeVaultMeta);
    }
    return env;
}

/**
 * Synchronously remove stale /tmp/hold_quit_<deviceId> before spawning open-account.mjs.
 * Refuses launch if the file still exists or cannot be removed (prevents 1s auto-close bug).
 */
export function cleanHoldQuitFileOrThrow(deviceId, quitDir = '/tmp') {
    const quitFile = resolveHoldQuitPath(deviceId, quitDir);
    if (!fs.existsSync(quitFile)) {
        return { quitFile, removed: false };
    }
    try {
        fs.rmSync(quitFile, { force: false });
    } catch (err) {
        throw Object.assign(
            new Error(`无法清理残留退出文件 ${quitFile}（${err?.code || err?.message || '权限不足'}），已拒绝启动以防浏览器 1 秒自动退出`),
            { status: 409, code: 'HOLD_QUIT_FILE_LOCKED', quitFile }
        );
    }
    if (fs.existsSync(quitFile)) {
        throw Object.assign(
            new Error(`残留退出文件 ${quitFile} 删除后仍然存在，已拒绝启动以防浏览器 1 秒自动退出`),
            { status: 409, code: 'HOLD_QUIT_FILE_LOCKED', quitFile }
        );
    }
    return { quitFile, removed: true };
}

function waitForJobExit(job, timeoutMs) {
    if (job.status !== 'running') return Promise.resolve(true);
    return new Promise((resolve) => {
        let done = false;
        const finish = (exited) => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            const idx = job.exitWaiters.indexOf(onExit);
            if (idx >= 0) job.exitWaiters.splice(idx, 1);
            resolve(exited);
        };
        const onExit = () => finish(true);
        job.exitWaiters.push(onExit);
        const timer = setTimeout(() => finish(false), Math.max(0, timeoutMs));
    });
}

async function waitForExternalLeaseExit({ pid, profileId, profilesDir, timeoutMs, pollMs = 100 }) {
    const deadline = Date.now() + Math.max(0, timeoutMs);
    while (true) {
        const pidAlive = pid ? isProcessAlive(pid) : false;
        const leaseActive = profilesDir
            ? inspectProfileLease(profileId, profilesDir).status === 'active'
            : false;
        if (!pidAlive && !leaseActive) return true;
        const remaining = deadline - Date.now();
        if (remaining <= 0) return false;
        await new Promise((r) => setTimeout(r, Math.min(pollMs, remaining)));
    }
}

function readLogMtimeIso(logFile) {
    try {
        if (!logFile || !fs.existsSync(logFile)) return null;
        return new Date(fs.statSync(logFile).mtimeMs).toISOString();
    } catch {
        return null;
    }
}

function serializeJob(job) {
    return {
        jobId: job.jobId,
        email: job.email,
        action: job.action,
        nativeProfileId: job.nativeProfileId,
        quitFile: job.quitFile,
        logFile: job.logFile,
        pid: job.pid,
        status: job.status,
        adoptedExternal: false,
        statusLabel: null,
        exitCode: job.exitCode,
        signal: job.signal,
        startedAt: job.startedAt,
        finishedAt: job.finishedAt,
        stopMethod: job.stopMethod,
        logTail: readSanitizedLogTail(job.logFile)
    };
}

function buildExternalLeaseJob({ email, nativeProfileId, pid, quitDir, jobsDir }) {
    const logFile = resolveDeviceLogPath(nativeProfileId, jobsDir);
    return {
        jobId: `external:${nativeProfileId}`,
        email: email || '',
        action: 'open_browser',
        nativeProfileId,
        quitFile: resolveHoldQuitPath(nativeProfileId, quitDir),
        logFile,
        pid: pid || null,
        status: 'running',
        adoptedExternal: true,
        statusLabel: PRE_RESTART_STATUS_LABEL,
        exitCode: null,
        signal: null,
        startedAt: readLogMtimeIso(logFile) || new Date().toISOString(),
        finishedAt: null,
        stopMethod: null,
        logTail: readSanitizedLogTail(logFile)
    };
}

export function createAccountOpsRunner({
    spawnImpl = defaultSpawn,
    quitDir = '/tmp',
    stopWaitMs = DEFAULT_STOP_WAIT_MS,
    sigtermWaitMs = DEFAULT_SIGTERM_WAIT_MS,
    maxHistory = 100,
    maxLogFilesPerDevice = MAX_LOG_FILES_PER_DEVICE,
    maxLogAgeMs = MAX_LOG_AGE_MS,
    getStateDir = null,
    getProfilesDir = null,
    getMode = null,
    getVaultClient = null,
    getVaultTransportConfig = null,
    keeperScriptPath = path.join(HERE, 'account-session-keeper.mjs'),
    heartbeatMs = DEFAULT_LEASE_HEARTBEAT_MS,
    leaseTtlSec = DEFAULT_LEASE_TTL_SEC,
    resolveAccountDevice = null,
    listActiveLeasedAccounts = null,
    onJobFinished = null
} = {}) {
    const jobsById = new Map();
    const activeJobByEmail = new Map();
    const pendingEmails = new Set();

    function trimHistory() {
        if (jobsById.size <= maxHistory) return;
        for (const [id, job] of jobsById) {
            if (jobsById.size <= maxHistory) break;
            if (job.status !== 'running') {
                jobsById.delete(id);
            }
        }
    }

    function resolveEffectiveProfilesDir(explicitProfilesDir = null) {
        if (explicitProfilesDir) return String(explicitProfilesDir);
        if (typeof getProfilesDir === 'function') return getProfilesDir() || null;
        return null;
    }

    function resolveEffectiveJobsDir({ stateDir = null, profilesDir = null } = {}) {
        const effStateDir = stateDir || (typeof getStateDir === 'function' ? getStateDir() : null);
        const effProfilesDir = resolveEffectiveProfilesDir(profilesDir);
        return resolveAccountJobsDir({ stateDir: effStateDir, profilesDir: effProfilesDir });
    }

    function getActiveJobsMap() {
        const out = new Map();
        for (const [email, job] of activeJobByEmail.entries()) {
            if (job.status === 'running') {
                out.set(email, job.jobId);
            }
        }
        return out;
    }

    async function findActiveLeaseForAccount({ email = null, nativeProfileId = null, jobId = null, profilesDir = null }) {
        const effProfilesDir = resolveEffectiveProfilesDir(profilesDir);
        if (!effProfilesDir) return null;

        const candidates = [];
        const addCandidate = (id) => {
            const clean = String(id || '').trim();
            if (clean && !candidates.includes(clean)) candidates.push(clean);
        };

        if (jobId && String(jobId).startsWith('external:')) {
            addCandidate(String(jobId).slice('external:'.length));
        }
        addCandidate(nativeProfileId);

        const wantEmail = normalizeEmail(email);
        if (wantEmail) {
            if (typeof resolveAccountDevice === 'function') {
                try {
                    const dev = await resolveAccountDevice(wantEmail);
                    addCandidate(dev?.primaryNativeProfileId || dev?.nativeProfileId || null);
                } catch { /* ignore */ }
            }
            addCandidate(profileIdForAccount(wantEmail));
        }

        for (const id of candidates) {
            const lease = inspectProfileLease(id, effProfilesDir);
            if (lease.status === 'active') {
                return { profileId: id, pid: lease.pid, profilesDir: effProfilesDir };
            }
        }
        return null;
    }

    function writeOfflineDirtyMarker(deviceDir, { email, deviceId }) {
        if (!deviceDir) return;
        fs.mkdirSync(deviceDir, { recursive: true, mode: 0o700 });
        const markerPath = path.join(deviceDir, '.offline-dirty.json');
        const statePath = path.join(deviceDir, 'storage-state.json');
        const doc = {
            email,
            deviceId,
            markedAt: new Date().toISOString(),
            reason: 'offline_emergency_launch',
            localLoginCookieCount: fs.existsSync(statePath) ? countLoginCookies(statePath) : 0
        };
        const tmpPath = path.join(
            deviceDir,
            `.offline-dirty.json.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`
        );
        try {
            fs.writeFileSync(tmpPath, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 });
            try { fs.chmodSync(tmpPath, 0o600); } catch { /* ignore */ }
            fs.renameSync(tmpPath, markerPath);
            try { fs.chmodSync(markerPath, 0o600); } catch { /* ignore */ }
        } finally {
            if (fs.existsSync(tmpPath)) {
                try { fs.rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
            }
        }
    }

    function resolveEffectiveMode(explicitMode = null) {
        if (explicitMode) {
            const m = String(explicitMode).trim().toLowerCase();
            if (m === 'server' || m === 'local') return m;
        }
        if (typeof getMode === 'function') {
            const m = String(getMode() || '').trim().toLowerCase();
            if (m === 'server' || m === 'local') return m;
        }
        return 'local';
    }

    async function runAction({
        email,
        action = 'open_browser',
        nativeProfileId = null,
        accountId = null,
        profilesDir = null,
        stateDir = null,
        repoRoot = null,
        scriptPath = null,
        baseEnv = process.env,
        mode = null,
        offlineEmergencyConfirm = false,
        vaultAccount = null,
        installedCamoufoxVersion = null,
        allowVersionMinorDrift = false
    } = {}) {
        const wantEmail = normalizeEmail(email);
        if (!wantEmail) {
            throw Object.assign(new Error('缺少账号邮箱'), { status: 400, code: 'INVALID_EMAIL' });
        }
        const wantAction = String(action || '').trim();
        if (!SUPPORTED_ACTIONS.has(wantAction)) {
            throw Object.assign(
                new Error(`当前阶段仅支持 open_browser 动作，不支持: ${wantAction}`),
                { status: 400, code: 'UNSUPPORTED_ACTION' }
            );
        }

        // 1) Synchronous per-account mutex (prevents concurrent async double-click races)
        if (pendingEmails.has(wantEmail)) {
            throw Object.assign(
                new Error('该账号正在启动中，请勿重复点击'),
                { status: 409, code: 'ACCOUNT_ACTION_ALREADY_RUNNING' }
            );
        }
        const existingJob = activeJobByEmail.get(wantEmail);
        if (existingJob && existingJob.status === 'running') {
            throw Object.assign(
                new Error(`该账号已有正在执行的任务（jobId=${existingJob.jobId}，请先停止后再启动）`),
                { status: 409, code: 'ACCOUNT_ACTION_ALREADY_RUNNING', jobId: existingJob.jobId }
            );
        }
        pendingEmails.add(wantEmail);

        try {
        const effProfilesDir = resolveEffectiveProfilesDir(profilesDir);
        const effStateDir = stateDir || (typeof getStateDir === 'function' ? getStateDir() : null);
        const acctId = profileIdForAccount(wantEmail);
        let targetProfileId = String(nativeProfileId || '').trim() || acctId;

        // 2) Pre-spawn active lease check (guards against farm/core/account-profile.mjs:723 double-launch bug)
        if (effProfilesDir) {
            const checkIds = targetProfileId === acctId ? [targetProfileId] : [targetProfileId, acctId];
            for (const checkId of checkIds) {
                const lease = inspectProfileLease(checkId, effProfilesDir);
                if (lease.status === 'active') {
                    throw Object.assign(
                        new Error(`该账号浏览器已在运行中（设备 ${checkId} 存在活跃租约，PID=${lease.pid}），请勿重复打开`),
                        {
                            status: 409,
                            code: 'ACCOUNT_BROWSER_ALREADY_RUNNING',
                            profileId: checkId,
                            pid: lease.pid
                        }
                    );
                }
            }
        }

        // 3) Resolve open-account.mjs script path
        const resolvedScript = scriptPath
            || (repoRoot ? path.join(repoRoot, 'ops', 'scripts', 'open-account.mjs') : null);
        if (!resolvedScript || !fs.existsSync(resolvedScript)) {
            throw Object.assign(
                new Error('未找到 ops/scripts/open-account.mjs，请先配置正确的 farm/仓库路径'),
                { status: 400, code: 'OPEN_ACCOUNT_SCRIPT_NOT_FOUND' }
            );
        }

        // 4) Pre-spawn /tmp/hold_quit_<deviceId> cleanup (fail closed if unremovable)
        const effectiveMode = resolveEffectiveMode(mode);
        let remoteLease = null;
        let pulledMeta = null;
        let resolvedVaultAccount = vaultAccount && typeof vaultAccount === 'object' ? vaultAccount : null;
        let offlineEmergencyUsed = false;
        let uncleanExitWarning = null;
        const vaultClient = effectiveMode === 'server' && typeof getVaultClient === 'function'
            ? getVaultClient()
            : null;

        if (effectiveMode === 'server') {
            if (!vaultClient || !vaultClient.isConfigured()) {
                throw Object.assign(
                    new Error('当前处于服务端模式，但尚未配置 Account Vault 服务端地址与令牌'),
                    { status: 400, code: VAULT_ERROR_CODES.NOT_CONFIGURED }
                );
            }
            if (!effProfilesDir) {
                throw Object.assign(new Error('缺少 profilesDir，无法同步设备快照'), {
                    status: 500,
                    code: 'PROFILES_DIR_MISSING'
                });
            }
            // Pre-check offline-dirty / pending-upload before acquiring remote lease to avoid unnecessary lease churn
            if (targetProfileId) {
                const preLocalDevDir = path.join(effProfilesDir, targetProfileId);
                const preDirtyMarker = readOfflineDirtyMarker(preLocalDevDir);
                const prePending = typeof vaultClient.listPendingUploads === 'function'
                    ? vaultClient.listPendingUploads().find((u) => u?.deviceId === targetProfileId)
                    : null;
                if (preDirtyMarker || prePending) {
                    throw Object.assign(
                        new Error(
                            preDirtyMarker
                                ? `设备 ${targetProfileId} 存在未同步的离线应急修改（.offline-dirty.json），请先在「同步队列」选择覆盖服务端或放弃本地修改后再启动`
                                : `设备 ${targetProfileId} 存在待上传/冲突快照队列，请先完成同步队列处理后再启动`
                        ),
                        {
                            status: 409,
                            code: 'vault_offline_dirty_conflict',
                            deviceId: targetProfileId,
                            dirtyOffline: preDirtyMarker || null,
                            pendingUpload: prePending || null
                        }
                    );
                }
            }

            const candidateLeaseToken = crypto.randomBytes(24).toString('hex');
            let acquired = null;
            try {
                acquired = await vaultClient.acquireLease({
                    accountIdOrEmail: accountId || wantEmail,
                    deviceId: targetProfileId,
                    machineId: vaultClient.machineId,
                    hostname: os.hostname(),
                    pid: process.pid,
                    ttlSec: leaseTtlSec,
                    leaseToken: candidateLeaseToken
                });
            } catch (err) {
                const isOffline = typeof vaultClient.isNetworkFailureError === 'function'
                    ? vaultClient.isNetworkFailureError(err)
                    : false;
                const isUnavailable = isOffline || (err?.status === 503 && err?.code !== VAULT_ERROR_CODES.NOT_CONFIGURED);
                if (isUnavailable) {
                    if (!offlineEmergencyConfirm) {
                        throw Object.assign(
                            new Error('当前无法连接服务端 Account Vault，为防止双机并发损坏登录态已禁止启动。若确认单机应急启动，请二次确认。'),
                            {
                                status: 503,
                                code: VAULT_ERROR_CODES.OFFLINE_BLOCKED,
                                requiresEmergencyConfirm: true
                            }
                        );
                    }
                    const localDeviceDir = path.join(effProfilesDir, targetProfileId);
                    const hasLocalCache = fs.existsSync(path.join(localDeviceDir, 'profile.json'))
                        || fs.existsSync(path.join(localDeviceDir, 'storage-state.json'));
                    if (!hasLocalCache) {
                        throw Object.assign(
                            new Error(`离线应急启动失败：本机不存在设备 ${targetProfileId} 的本地缓存`),
                            { status: 404, code: 'OFFLINE_DEVICE_CACHE_MISSING' }
                        );
                    }
                    writeOfflineDirtyMarker(localDeviceDir, { email: wantEmail, deviceId: targetProfileId });
                    offlineEmergencyUsed = true;
                } else {
                    if (err?.status === 409 || err?.code === VAULT_ERROR_CODES.LEASE_CONFLICT) {
                        const rawHolder = err?.holder && typeof err.holder === 'object' ? err.holder : null;
                        const normalizedHolder = rawHolder
                            ? {
                                status: rawHolder.status || 'active',
                                holderMachineId: rawHolder.holderMachineId ?? rawHolder.machineId ?? null,
                                holderHostname: rawHolder.holderHostname ?? rawHolder.hostname ?? null,
                                holderPid: rawHolder.holderPid ?? rawHolder.pid ?? null,
                                holderActor: rawHolder.holderActor ?? rawHolder.actor ?? null,
                                acquiredAt: rawHolder.acquiredAt ?? null,
                                lastHeartbeatAt: rawHolder.lastHeartbeatAt ?? null,
                                expiresAt: rawHolder.expiresAt ?? null,
                                fencingToken: rawHolder.fencingToken ?? null,
                                uncleanExitFlag: Boolean(rawHolder.uncleanExitFlag)
                            }
                            : null;
                        throw Object.assign(
                            new Error(err?.message || '该账号当前正由其他机器持有活跃租约'),
                            {
                                status: 409,
                                code: VAULT_ERROR_CODES.LEASE_CONFLICT,
                                holder: normalizedHolder
                            }
                        );
                    }
                    throw err;
                }
            }

            if (acquired) {
                const resolvedAccountId = acquired.accountId || accountId || wantEmail;
                const resolvedDeviceId = acquired.deviceId || targetProfileId;
                targetProfileId = resolvedDeviceId;
                remoteLease = {
                    accountId: resolvedAccountId,
                    deviceId: resolvedDeviceId,
                    leaseToken: acquired.leaseToken || candidateLeaseToken,
                    fencingToken: acquired.fencingToken,
                    expiresAt: acquired.expiresAt || null,
                    previousLeaseExpiredUncleanly: Boolean(acquired.previousLeaseExpiredUncleanly)
                };
                if (remoteLease.previousLeaseExpiredUncleanly) {
                    uncleanExitWarning = '上次租约异常过期未优雅释放，请留意登录态与最近快照时间';
                }

                try {
                    const localDevDir = path.join(effProfilesDir, resolvedDeviceId);
                    // D3: Refuse to silently overwrite unsynced offline-emergency or pending-upload local state
                    const dirtyMarker = readOfflineDirtyMarker(localDevDir);
                    const pendingForDevice = typeof vaultClient.listPendingUploads === 'function'
                        ? vaultClient.listPendingUploads().find((u) => u?.deviceId === resolvedDeviceId)
                        : null;
                    if (dirtyMarker || pendingForDevice) {
                        const conflictErr = Object.assign(
                            new Error(
                                dirtyMarker
                                    ? `设备 ${resolvedDeviceId} 存在未同步的离线应急修改（.offline-dirty.json），请先在「同步队列」选择覆盖服务端或放弃本地修改后再启动`
                                    : `设备 ${resolvedDeviceId} 存在待上传/冲突快照队列，请先完成同步队列处理后再启动`
                            ),
                            {
                                status: 409,
                                code: 'vault_offline_dirty_conflict',
                                deviceId: resolvedDeviceId,
                                dirtyOffline: dirtyMarker || null,
                                pendingUpload: pendingForDevice || null
                            }
                        );
                        throw conflictErr;
                    }
                    const localMeta = readLocalDeviceVaultMeta(localDevDir);
                    const bundle = await vaultClient.pullDeviceBundle(resolvedDeviceId, {
                        ifNoneMatch: localMeta?.etag || null,
                        accountIdOrEmail: resolvedAccountId
                    });
                    let materializedSpec = null;
                    let effectiveIdentitySha = bundle?.identitySha256 ?? localMeta?.identitySha256 ?? null;
                    let effectiveCamoufoxVer = bundle?.camoufoxVersion ?? localMeta?.camoufoxVersion ?? null;
                    if (!bundle.notModified) {
                        const mat = materializeDeviceBundle({
                            profilesDir: effProfilesDir,
                            deviceId: resolvedDeviceId,
                            bundle
                        });
                        materializedSpec = bundle.profileSpec || mat?.profileSpec || null;
                        effectiveIdentitySha = mat?.identitySha256 ?? effectiveIdentitySha;
                        effectiveCamoufoxVer = mat?.camoufoxVersion ?? effectiveCamoufoxVer;
                    } else {
                        materializedSpec = readJsonFileIfExists(path.join(localDevDir, 'profile.json'));
                    }
                    if (materializedSpec) {
                        validatePulledProfileSpecOrThrow({
                            profileSpec: materializedSpec,
                            expectedIdentitySha256: effectiveIdentitySha,
                            expectedCamoufoxVersion: effectiveCamoufoxVer,
                            installedCamoufoxVersion,
                            allowVersionMinorDrift
                        });
                    }
                    pulledMeta = {
                        revision: bundle?.revision ?? localMeta?.revision ?? null,
                        etag: bundle?.etag ?? localMeta?.etag ?? null,
                        identitySha256: effectiveIdentitySha,
                        camoufoxVersion: effectiveCamoufoxVer,
                        notModified: Boolean(bundle?.notModified)
                    };
                } catch (pullErr) {
                    if (pullErr?.status === 404 || pullErr?.code === VAULT_ERROR_CODES.NOT_FOUND) {
                        pulledMeta = {
                            revision: 0,
                            etag: null,
                            identitySha256: null,
                            camoufoxVersion: null,
                            notModified: false,
                            missingOnServer: true
                        };
                    } else {
                        await vaultClient.releaseLease(remoteLease.accountId, {
                            leaseToken: remoteLease.leaseToken,
                            fencingToken: remoteLease.fencingToken,
                            machineId: vaultClient.machineId
                        }).catch(() => {});
                        throw pullErr;
                    }
                }

                // Best-effort fetch of non-secret Vault account exit metadata for open-account.mjs SSOT
                if (!resolvedVaultAccount && typeof vaultClient.getAccount === 'function') {
                    try {
                        const acctRes = await vaultClient.getAccount(remoteLease.accountId || wantEmail);
                        if (acctRes?.account && typeof acctRes.account === 'object') {
                            resolvedVaultAccount = acctRes.account;
                        } else if (acctRes && (acctRes.email || acctRes.id)) {
                            resolvedVaultAccount = acctRes;
                        }
                    } catch {
                        // Non-fatal: proceed with pulledMeta / lease device metadata
                    }
                }
            }
        }

        const releaseRemoteLeaseOnAbort = async () => {
            if (!remoteLease || !vaultClient) return;
            await vaultClient.releaseLease(remoteLease.accountId, {
                leaseToken: remoteLease.leaseToken,
                fencingToken: remoteLease.fencingToken,
                machineId: vaultClient.machineId
            }).catch(() => {});
        };

        let quitFile;
        try {
            ({ quitFile } = cleanHoldQuitFileOrThrow(targetProfileId, quitDir));
            if (acctId !== targetProfileId) {
                cleanHoldQuitFileOrThrow(acctId, quitDir);
            }
        } catch (err) {
            await releaseRemoteLeaseOnAbort();
            throw err;
        }

        // 5) Prepare 0600 log file under <stateDir>/account-jobs/<deviceId>.log (NO pipes -> zero EPIPE on parent exit)
        const jobsDir = resolveEffectiveJobsDir({ stateDir: effStateDir, profilesDir: effProfilesDir });
        const { logFile, fd } = prepareDeviceLogFile(targetProfileId, jobsDir, {
            maxFilesPerDevice: maxLogFilesPerDevice,
            maxAgeMs: maxLogAgeMs
        });

        // D1: Prepare lease-guard file before browser spawn so browser self-terminates if keeper dies or TTL expires
        let leaseGuardFile = null;
        if (remoteLease) {
            fs.mkdirSync(jobsDir, { recursive: true, mode: 0o700 });
            leaseGuardFile = path.join(
                jobsDir,
                `lease-guard-${sanitizeDeviceId(targetProfileId)}-${crypto.randomBytes(4).toString('hex')}.json`
            );
            const parsedExp = remoteLease.expiresAt ? Date.parse(remoteLease.expiresAt) : NaN;
            const initialExpiresAtMs = Number.isFinite(parsedExp) ? parsedExp : (Date.now() + leaseTtlSec * 1000);
            try {
                fs.writeFileSync(
                    leaseGuardFile,
                    `${JSON.stringify({
                        keeperPid: null,
                        deviceId: targetProfileId,
                        fencingToken: remoteLease.fencingToken,
                        expiresAtMs: initialExpiresAtMs,
                        status: 'starting',
                        updatedAt: new Date().toISOString()
                    })}\n`,
                    { mode: 0o600 }
                );
            } catch {
                leaseGuardFile = null;
            }
        }

        const vaultAccountMeta = effectiveMode === 'server' && (remoteLease || resolvedVaultAccount || pulledMeta)
            ? {
                email: wantEmail,
                accountId: remoteLease?.accountId || accountId || resolvedVaultAccount?.id || null,
                exit_sn: resolvedVaultAccount?.exit?.sn ?? resolvedVaultAccount?.exit_sn ?? null,
                exit_ip: resolvedVaultAccount?.exit?.ip ?? resolvedVaultAccount?.exit_ip ?? null,
                exit_org: resolvedVaultAccount?.exit?.org ?? resolvedVaultAccount?.exit_org ?? null,
                exit_city: resolvedVaultAccount?.exit?.city ?? resolvedVaultAccount?.exit_city ?? null,
                exit_country: resolvedVaultAccount?.exit?.country ?? resolvedVaultAccount?.exit_country ?? null,
                primary_device_id: targetProfileId
                    || resolvedVaultAccount?.device?.primaryNativeProfileId
                    || resolvedVaultAccount?.primary_device_id
                    || null,
                identitySha256: pulledMeta?.identitySha256 ?? null,
                camoufoxVersion: pulledMeta?.camoufoxVersion ?? null
            }
            : null;

        const env = buildAccountBrowserEnv({
            baseEnv,
            email: wantEmail,
            nativeProfileId: (nativeProfileId || remoteLease) ? targetProfileId : null,
            profilesDir: effProfilesDir,
            leaseGuardFile,
            vaultAccountMeta
        });

        const cwd = repoRoot && fs.existsSync(repoRoot) ? repoRoot : path.dirname(resolvedScript);
        let child;
        try {
            child = spawnImpl(process.execPath, [resolvedScript], {
                cwd,
                env,
                detached: true,
                stdio: ['ignore', fd, fd]
            });
        } catch (spawnErr) {
            try { fs.closeSync(fd); } catch { /* ignore */ }
            if (leaseGuardFile) { try { fs.rmSync(leaseGuardFile, { force: true }); } catch { /* ignore */ } }
            await releaseRemoteLeaseOnAbort();
            throw spawnErr;
        }
        try { fs.closeSync(fd); } catch { /* ignore */ }

        if (typeof child.unref === 'function') {
            child.unref();
        }

        // Spawn detached session keeper in server mode when remote lease was acquired (fail-closed if keeper fails!)
        let keeperPid = null;
        if (remoteLease) {
            if (!child.pid || !keeperScriptPath || !fs.existsSync(keeperScriptPath)) {
                try { fs.writeFileSync(quitFile, `keeper-missing:${targetProfileId}:${new Date().toISOString()}\n`, { mode: 0o600 }); } catch { /* ignore */ }
                if (child.pid && isProcessAlive(child.pid)) {
                    try { process.kill(child.pid, 'SIGTERM'); } catch { /* ignore */ }
                }
                if (leaseGuardFile) { try { fs.rmSync(leaseGuardFile, { force: true }); } catch { /* ignore */ } }
                await releaseRemoteLeaseOnAbort();
                throw Object.assign(
                    new Error('服务端模式缺少保活守护脚本，为防止跨机双开已中止启动浏览器'),
                    { status: 500, code: 'VAULT_KEEPER_SPAWN_FAILED' }
                );
            }
            const rawCfg = typeof getVaultTransportConfig === 'function'
                ? getVaultTransportConfig()
                : (effStateDir ? loadVaultClientConfig(effStateDir) : {});
            const keeperJobFile = path.join(
                jobsDir,
                `keeper-${sanitizeDeviceId(targetProfileId)}-${crypto.randomBytes(4).toString('hex')}.json`
            );
            const keeperPayload = {
                accountId: remoteLease.accountId,
                email: wantEmail,
                deviceId: targetProfileId,
                profileDir: path.join(effProfilesDir, targetProfileId),
                browserPid: child.pid,
                leaseToken: remoteLease.leaseToken,
                fencingToken: remoteLease.fencingToken,
                expiresAt: remoteLease.expiresAt || null,
                ttlSec: leaseTtlSec,
                heartbeatMs,
                stopWaitMs,
                baseRevision: pulledMeta?.revision ?? null,
                quitDir,
                logFile,
                leaseGuardFile,
                vault: {
                    stateDir: effStateDir,
                    serverUrl: rawCfg?.serverUrl || vaultClient?.serverUrl || '',
                    knockToken: rawCfg?._knockToken || rawCfg?.knockToken || '',
                    tlsFingerprintSha256: rawCfg?.tlsFingerprintSha256 || '',
                    machineToken: rawCfg?._machineToken || rawCfg?.machineToken || '',
                    sessionCookie: rawCfg?.sessionCookie || '',
                    machineId: rawCfg?.machineId || vaultClient?.machineId || '',
                    allowInsecureTls: Boolean(rawCfg?.allowInsecureTls)
                }
            };
            try {
                fs.writeFileSync(keeperJobFile, `${JSON.stringify(keeperPayload)}\n`, { mode: 0o600 });
                try { fs.chmodSync(keeperJobFile, 0o600); } catch { /* ignore */ }
                const keeperEnv = {
                    PATH: env.PATH,
                    HOME: env.HOME,
                    TMPDIR: env.TMPDIR,
                    CAMOUFOX_VAULT_KEEPER_JOB: keeperJobFile
                };
                const keeperChild = spawnImpl(process.execPath, [keeperScriptPath], {
                    cwd,
                    env: keeperEnv,
                    detached: true,
                    stdio: ['ignore', 'ignore', 'ignore']
                });
                if (!keeperChild || typeof keeperChild.pid !== 'number' || keeperChild.pid <= 0) {
                    throw new Error('keeper process returned invalid pid');
                }
                if (typeof keeperChild?.unref === 'function') {
                    keeperChild.unref();
                }
                keeperPid = keeperChild.pid;
                // Update lease-guard file immediately with keeperPid so browser watchdog knows the exact PID
                if (leaseGuardFile) {
                    const parsedExp = remoteLease.expiresAt ? Date.parse(remoteLease.expiresAt) : NaN;
                    try {
                        fs.writeFileSync(
                            leaseGuardFile,
                            `${JSON.stringify({
                                keeperPid,
                                browserPid: child.pid,
                                deviceId: targetProfileId,
                                fencingToken: remoteLease.fencingToken,
                                expiresAtMs: Number.isFinite(parsedExp) ? parsedExp : (Date.now() + leaseTtlSec * 1000),
                                status: 'active',
                                updatedAt: new Date().toISOString()
                            })}\n`,
                            { mode: 0o600 }
                        );
                    } catch { /* ignore */ }
                }
                if (typeof keeperChild.on === 'function') {
                    keeperChild.on('error', () => {
                        try { fs.writeFileSync(quitFile, `keeper-error:${targetProfileId}:${new Date().toISOString()}\n`, { mode: 0o600 }); } catch { /* ignore */ }
                    });
                }
            } catch (keeperErr) {
                try { if (fs.existsSync(keeperJobFile)) fs.rmSync(keeperJobFile, { force: true }); } catch { /* ignore */ }
                try {
                    fs.appendFileSync(
                        logFile,
                        `${redactLogLine(`[vault-keeper] spawn failed (aborting browser to prevent split-brain): ${keeperErr?.message || keeperErr}`)}\n`,
                        { mode: 0o600 }
                    );
                } catch { /* ignore */ }
                // Abort browser cleanly and release remote lease instead of leaving an unmonitored browser running!
                try { fs.writeFileSync(quitFile, `keeper-spawn-failed:${targetProfileId}:${new Date().toISOString()}\n`, { mode: 0o600 }); } catch { /* ignore */ }
                if (child.pid && isProcessAlive(child.pid)) {
                    try { process.kill(child.pid, 'SIGTERM'); } catch { /* ignore */ }
                }
                if (leaseGuardFile) { try { fs.rmSync(leaseGuardFile, { force: true }); } catch { /* ignore */ } }
                await releaseRemoteLeaseOnAbort();
                throw Object.assign(
                    new Error(`启动远端租约保活进程失败，已中止浏览器以防跨机双开: ${redactLogLine(keeperErr?.message || keeperErr)}`),
                    { status: 500, code: 'VAULT_KEEPER_SPAWN_FAILED' }
                );
            }
        }

        const jobId = `acctjob-${Date.now().toString(36)}-${crypto.randomBytes(4).toString('hex')}`;
        const job = {
            jobId,
            email: wantEmail,
            action: wantAction,
            nativeProfileId: targetProfileId,
            quitFile,
            logFile,
            pid: typeof child.pid === 'number' ? child.pid : null,
            keeperPid,
            status: 'running',
            exitCode: null,
            signal: null,
            startedAt: new Date().toISOString(),
            finishedAt: null,
            stopRequested: false,
            stopMethod: null,
            child,
            exitWaiters: []
        };

        jobsById.set(jobId, job);
        activeJobByEmail.set(wantEmail, job);
        trimHistory();

        const finalize = (code, signal, err) => {
            if (job.status !== 'running') return;
            if (err) {
                try {
                    fs.appendFileSync(job.logFile, `${redactLogLine(`spawn error: ${err.message || err}`)}\n`, { mode: 0o600 });
                } catch { /* ignore */ }
            }
            job.exitCode = typeof code === 'number' ? code : null;
            job.signal = signal || null;
            job.finishedAt = new Date().toISOString();
            if (job.stopRequested) {
                job.status = 'stopped';
            } else if (code === 0 && !err) {
                job.status = 'succeeded';
            } else {
                job.status = 'failed';
            }
            if (activeJobByEmail.get(wantEmail) === job) {
                activeJobByEmail.delete(wantEmail);
            }
            try {
                if (fs.existsSync(job.quitFile)) fs.rmSync(job.quitFile, { force: true });
            } catch {
                // ignore cleanup failure after exit
            }
            const waiters = job.exitWaiters.splice(0, job.exitWaiters.length);
            for (const fn of waiters) {
                try { fn(); } catch { /* ignore */ }
            }
            if (typeof onJobFinished === 'function') {
                try { onJobFinished(serializeJob(job)); } catch { /* ignore */ }
            }
        };

        child.on('error', (err) => finalize(null, null, err));
        child.on('exit', (code, signal) => finalize(code, signal, null));

        return {
            jobId: job.jobId,
            email: job.email,
            action: job.action,
            nativeProfileId: job.nativeProfileId,
            logFile: job.logFile,
            pid: job.pid,
            keeperPid,
            mode: effectiveMode,
            offlineEmergency: offlineEmergencyUsed,
            uncleanExitWarning,
            status: job.status,
            startedAt: job.startedAt
        };
        } finally {
            pendingEmails.delete(wantEmail);
        }
    }

    async function getStatus({ jobId = null, email = null, profilesDir = null, stateDir = null } = {}) {
        const wantJobId = String(jobId || '').trim();
        const wantEmail = normalizeEmail(email);
        const effProfilesDir = resolveEffectiveProfilesDir(profilesDir);
        const jobsDir = resolveEffectiveJobsDir({ stateDir, profilesDir: effProfilesDir });

        const list = [];
        const runningEmails = new Set();

        if (wantJobId) {
            if (wantJobId.startsWith('external:')) {
                const extId = wantJobId.slice('external:'.length);
                const lease = effProfilesDir ? inspectProfileLease(extId, effProfilesDir) : { status: 'idle', pid: null };
                if (lease.status === 'active') {
                    list.push(buildExternalLeaseJob({
                        email: wantEmail,
                        nativeProfileId: extId,
                        pid: lease.pid,
                        quitDir,
                        jobsDir
                    }));
                } else {
                    const logFile = resolveDeviceLogPath(extId, jobsDir);
                    if (fs.existsSync(logFile)) {
                        list.push({
                            ...buildExternalLeaseJob({
                                email: wantEmail,
                                nativeProfileId: extId,
                                pid: null,
                                quitDir,
                                jobsDir
                            }),
                            status: 'stopped',
                            statusLabel: null
                        });
                    }
                }
                return { jobs: list };
            }
            const job = jobsById.get(wantJobId);
            if (job) list.push(serializeJob(job));
            return { jobs: list };
        }

        for (const job of jobsById.values()) {
            if (wantEmail && job.email !== wantEmail) continue;
            const serialized = serializeJob(job);
            list.push(serialized);
            if (job.status === 'running') runningEmails.add(job.email);
        }

        // Synthesize pre-restart running jobs from live leases + persisted device log file
        if (wantEmail) {
            if (!runningEmails.has(wantEmail)) {
                const active = await findActiveLeaseForAccount({ email: wantEmail, profilesDir: effProfilesDir });
                if (active) {
                    list.unshift(buildExternalLeaseJob({
                        email: wantEmail,
                        nativeProfileId: active.profileId,
                        pid: active.pid,
                        quitDir,
                        jobsDir
                    }));
                }
            }
        } else if (typeof listActiveLeasedAccounts === 'function') {
            try {
                const leased = await listActiveLeasedAccounts();
                for (const item of leased || []) {
                    const e = normalizeEmail(item?.email);
                    const devId = String(item?.nativeProfileId || '').trim();
                    if (!e || !devId || runningEmails.has(e)) continue;
                    list.unshift(buildExternalLeaseJob({
                        email: e,
                        nativeProfileId: devId,
                        pid: item?.leasePid || null,
                        quitDir,
                        jobsDir
                    }));
                }
            } catch { /* ignore */ }
        }

        list.sort((a, b) => {
            if (a.status === 'running' && b.status !== 'running') return -1;
            if (a.status !== 'running' && b.status === 'running') return 1;
            return (b.startedAt || '').localeCompare(a.startedAt || '');
        });
        return { jobs: list };
    }

    /**
     * Graceful stop order:
     * 1. Write /tmp/hold_quit_<deviceId>
     * 2. Wait at least stopWaitMs (default 15s) for graceful saveLoginState + stop
     * 3. If still running, send SIGTERM ONLY (NEVER SIGKILL)
     *
     * App restart fallback: if no in-memory job exists, stop by email/device live lease.
     */
    async function stopAction({
        jobId = null,
        email = null,
        nativeProfileId = null,
        profilesDir = null
    } = {}) {
        const wantJobId = String(jobId || '').trim();
        const wantEmail = normalizeEmail(email);

        let job = null;
        if (wantJobId && !wantJobId.startsWith('external:')) {
            job = jobsById.get(wantJobId) || null;
        } else if (wantEmail) {
            job = activeJobByEmail.get(wantEmail) || null;
        }

        if (job) {
            if (job.status !== 'running') {
                return {
                    ok: true,
                    jobId: job.jobId,
                    alreadyStopped: true,
                    method: job.stopMethod || 'none',
                    steps: []
                };
            }

            job.stopRequested = true;
            const steps = [];
            const startedWait = Date.now();

            // Step 1: Write hold_quit file
            try {
                fs.writeFileSync(job.quitFile, `stop:${job.jobId}:${new Date().toISOString()}\n`, { mode: 0o600 });
                steps.push('hold_quit_file');
            } catch (err) {
                try {
                    fs.appendFileSync(job.logFile, `${redactLogLine(`写入退出指令文件失败: ${err?.message || err}`)}\n`, { mode: 0o600 });
                } catch { /* ignore */ }
            }

            // Step 2: Wait at least stopWaitMs (default 15_000ms) for clean saveLoginState + stop
            const exitedAfterQuitFile = await waitForJobExit(job, stopWaitMs);
            if (exitedAfterQuitFile) {
                job.stopMethod = 'hold_quit_file';
                return {
                    ok: true,
                    jobId: job.jobId,
                    method: 'hold_quit_file',
                    waitedMs: Date.now() - startedWait,
                    steps
                };
            }

            // Step 3: Send SIGTERM only — NEVER SIGKILL
            steps.push('sigterm');
            job.stopMethod = 'sigterm';
            try {
                if (job.child && typeof job.child.kill === 'function') {
                    job.child.kill('SIGTERM');
                } else if (job.pid && isProcessAlive(job.pid)) {
                    process.kill(job.pid, 'SIGTERM');
                }
            } catch {
                // process may have exited in the race window
            }

            const exitedAfterSigterm = await waitForJobExit(job, sigtermWaitMs);
            return {
                ok: true,
                jobId: job.jobId,
                method: 'sigterm',
                waitedMs: Date.now() - startedWait,
                stillRunning: !exitedAfterSigterm && job.status === 'running',
                steps
            };
        }

        // Fallback for pre-restart live lease (no in-memory job after App restart)
        const activeLease = await findActiveLeaseForAccount({
            email: wantEmail,
            nativeProfileId,
            jobId: wantJobId,
            profilesDir
        });
        if (!activeLease) {
            throw Object.assign(new Error('未找到对应的运行中任务或活跃设备租约'), {
                status: 404,
                code: 'JOB_NOT_FOUND'
            });
        }

        const quitFile = resolveHoldQuitPath(activeLease.profileId, quitDir);
        const steps = [];
        const startedWait = Date.now();

        // Step 1: Write hold_quit file for the active device
        fs.writeFileSync(quitFile, `stop:external:${activeLease.profileId}:${new Date().toISOString()}\n`, { mode: 0o600 });
        steps.push('hold_quit_file');

        // Step 2: Wait at least stopWaitMs for graceful exit
        const exitedAfterQuitFile = await waitForExternalLeaseExit({
            pid: activeLease.pid,
            profileId: activeLease.profileId,
            profilesDir: activeLease.profilesDir,
            timeoutMs: stopWaitMs
        });
        if (exitedAfterQuitFile) {
            try { if (fs.existsSync(quitFile)) fs.rmSync(quitFile, { force: true }); } catch { /* ignore */ }
            return {
                ok: true,
                jobId: `external:${activeLease.profileId}`,
                email: wantEmail || null,
                nativeProfileId: activeLease.profileId,
                pid: activeLease.pid,
                adoptedExternal: true,
                method: 'hold_quit_file',
                waitedMs: Date.now() - startedWait,
                steps
            };
        }

        // Step 3: Send SIGTERM only — NEVER SIGKILL
        steps.push('sigterm');
        try {
            if (activeLease.pid && isProcessAlive(activeLease.pid)) {
                process.kill(activeLease.pid, 'SIGTERM');
            }
        } catch {
            // process may have exited in the race window
        }

        const exitedAfterSigterm = await waitForExternalLeaseExit({
            pid: activeLease.pid,
            profileId: activeLease.profileId,
            profilesDir: activeLease.profilesDir,
            timeoutMs: sigtermWaitMs
        });
        if (exitedAfterSigterm) {
            try { if (fs.existsSync(quitFile)) fs.rmSync(quitFile, { force: true }); } catch { /* ignore */ }
        }
        return {
            ok: true,
            jobId: `external:${activeLease.profileId}`,
            email: wantEmail || null,
            nativeProfileId: activeLease.profileId,
            pid: activeLease.pid,
            adoptedExternal: true,
            method: 'sigterm',
            waitedMs: Date.now() - startedWait,
            stillRunning: !exitedAfterSigterm,
            steps
        };
    }

    return {
        runAction,
        getStatus,
        stopAction,
        getActiveJobsMap
    };
}
