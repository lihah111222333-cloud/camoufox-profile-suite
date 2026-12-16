// SPDX-License-Identifier: AGPL-3.0-or-later
// Detached Session Keeper for Server-Mode Account Browsers:
// - Reads job payload strictly via 0600 temp job file (CAMOUFOX_VAULT_KEEPER_JOB) or stdin (NEVER CLI argv)
// - Unlinks the 0600 temp job file immediately upon load
// - Sends 30s lease heartbeats while browserPid is alive
// - On 409 vault_lease_revoked: writes /tmp/hold_quit_<deviceId> and stops pushing
// - After browserPid exits: waits for Firefox profile lock release, packs device (excluding traffic/),
//   pushes device bundle (enqueuing to account-upload-queue on transient failure), and releases remote lease.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
    createAccountVaultClient,
    packLocalDeviceForUpload,
    readLocalDeviceVaultMeta
} from './account-vault-client.mjs';
import { hasFirefoxProfileLockAsync } from './local-cloud-sync.mjs';
import {
    DEFAULT_LEASE_HEARTBEAT_MS,
    DEFAULT_LEASE_TTL_SEC,
    VAULT_ERROR_CODES
} from './account-vault-contract.mjs';

function isProcessAlive(pid) {
    const num = Number(pid);
    if (!Number.isInteger(num) || num <= 0) return false;
    try {
        process.kill(num, 0);
        return true;
    } catch (err) {
        return err?.code === 'EPERM';
    }
}

function redactMessage(msg) {
    return String(msg || '')
        .replace(/cfx_m_[A-Za-z0-9_-]+/gi, '[REDACTED_TOKEN]')
        .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]')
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
            /(\b(?:password|passwd|totpSecret|totp_secret|totp_code|otpauthUri|otpauth_uri|refresh_token|refreshToken|access_token|accessToken|id_token|idToken|leaseToken|lease_token|secret|apiKey|api_key)\s*[:=]\s*)(?!["']|\[REDACTED)([^\s"',;}\]]+)/gi,
            '$1[REDACTED]'
        );
}

function writeLeaseGuardFile(guardFile, payload) {
    if (!guardFile) return;
    try {
        const dir = path.dirname(guardFile);
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        const tmp = `${guardFile}.tmp-${process.pid}`;
        fs.writeFileSync(tmp, `${JSON.stringify(payload)}\n`, { mode: 0o600 });
        try { fs.chmodSync(tmp, 0o600); } catch { /* ignore */ }
        fs.renameSync(tmp, guardFile);
        try { fs.chmodSync(guardFile, 0o600); } catch { /* ignore */ }
    } catch {
        // best-effort guard file write
    }
}

async function stopBrowserGracefully(browserPid, holdQuitPath, deviceId, logFile, { waitMs = 15_000, reason = 'revoked' } = {}) {
    try {
        fs.writeFileSync(
            holdQuitPath,
            `${reason}:${deviceId}:${new Date().toISOString()}\n`,
            { mode: 0o600 }
        );
    } catch (writeErr) {
        appendKeeperLog(logFile, 'error', `写入退出通知文件失败: ${writeErr?.message || writeErr}`);
    }
    const deadline = Date.now() + Math.max(200, Number(waitMs) || 15_000);
    while (isProcessAlive(browserPid)) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) break;
        await sleepMs(Math.min(200, remaining));
    }
    if (isProcessAlive(browserPid)) {
        appendKeeperLog(logFile, 'warn', `浏览器进程 PID=${browserPid} 在等待优雅退出超时后仍存活，发送 SIGTERM`);
        try {
            process.kill(browserPid, 'SIGTERM');
        } catch (sigErr) {
            if (sigErr?.code !== 'ESRCH') {
                appendKeeperLog(logFile, 'error', `发送 SIGTERM 失败: ${sigErr?.message || sigErr}`);
            }
        }
        const termDeadline = Date.now() + 3_000;
        while (isProcessAlive(browserPid) && Date.now() < termDeadline) {
            await sleepMs(150);
        }
    }
}

function appendKeeperLog(logFile, level, message) {
    const line = `[${new Date().toISOString()}] [vault-keeper] [${level}] ${redactMessage(message)}\n`;
    if (logFile) {
        try {
            fs.mkdirSync(path.dirname(logFile), { recursive: true, mode: 0o700 });
            fs.appendFileSync(logFile, line, { mode: 0o600 });
            return;
        } catch {
            // fall through to stderr
        }
    }
    try {
        process.stderr.write(line);
    } catch { /* ignore */ }
}

async function sleepMs(ms) {
    await new Promise((resolve) => setTimeout(resolve, Math.max(0, Number(ms) || 0)));
}

async function waitForFirefoxLockRelease(profileDir, { timeoutMs = 20_000, pollMs = 250 } = {}) {
    if (!profileDir || !fs.existsSync(profileDir)) return true;
    const deadline = Date.now() + Math.max(0, Number(timeoutMs) || 20_000);
    while (true) {
        let locked = false;
        try {
            locked = await hasFirefoxProfileLockAsync(profileDir);
        } catch {
            locked = false;
        }
        if (!locked) return true;
        const remaining = deadline - Date.now();
        if (remaining <= 0) return false;
        await sleepMs(Math.min(pollMs, remaining));
    }
}

function writeVaultMetaAfterPush(profileDir, deviceId, res) {
    if (!profileDir || !fs.existsSync(profileDir)) return;
    const metaPath = path.join(profileDir, '.vault-meta.json');
    const prev = readLocalDeviceVaultMeta(profileDir) || {};
    const next = {
        ...prev,
        deviceId,
        revision: res?.revision ?? prev.revision ?? null,
        specSha256: res?.specSha256 ?? prev.specSha256 ?? null,
        snapshotSha256: res?.snapshotSha256 ?? prev.snapshotSha256 ?? null,
        syncedAt: new Date().toISOString()
    };
    const tmpPath = path.join(profileDir, `.vault-meta.json.tmp-${process.pid}`);
    try {
        fs.writeFileSync(tmpPath, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
        try { fs.chmodSync(tmpPath, 0o600); } catch { /* ignore */ }
        fs.renameSync(tmpPath, metaPath);
        try { fs.chmodSync(metaPath, 0o600); } catch { /* ignore */ }
    } finally {
        if (fs.existsSync(tmpPath)) {
            try { fs.rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
        }
    }
}

export async function runSessionKeeper(jobConfig, { vaultClient = null } = {}) {
    const cfg = jobConfig && typeof jobConfig === 'object' ? jobConfig : {};
    const deviceId = String(cfg.deviceId || '').trim();
    const email = String(cfg.email || '').trim().toLowerCase();
    const accountId = String(cfg.accountId || email || '').trim();
    const browserPid = Number(cfg.browserPid);
    const profileDir = String(cfg.profileDir || '').trim();
    const leaseToken = String(cfg.leaseToken || '').trim();
    const fencingToken = Number(cfg.fencingToken);
    const ttlSec = Number(cfg.ttlSec) > 0 ? Number(cfg.ttlSec) : DEFAULT_LEASE_TTL_SEC;
    const heartbeatMs = Number(cfg.heartbeatMs) > 0 ? Number(cfg.heartbeatMs) : DEFAULT_LEASE_HEARTBEAT_MS;
    const quitDir = String(cfg.quitDir || '/tmp').trim() || '/tmp';
    const logFile = cfg.logFile ? String(cfg.logFile) : null;
    const lockWaitTimeoutMs = Number(cfg.lockWaitTimeoutMs) > 0 ? Number(cfg.lockWaitTimeoutMs) : 20_000;
    const stopWaitMs = Number(cfg.stopWaitMs) > 0 ? Number(cfg.stopWaitMs) : 15_000;
    const baseRevision = cfg.baseRevision ?? null;
    const leaseGuardFile = cfg.leaseGuardFile ? String(cfg.leaseGuardFile).trim() : null;

    if (!deviceId || !accountId || !Number.isInteger(browserPid) || browserPid <= 0 || !leaseToken) {
        throw new Error('Session keeper config missing required fields');
    }

    const client = vaultClient || createAccountVaultClient(cfg.vault || {});
    const safeQuitId = deviceId.replace(/[^A-Za-z0-9._-]/g, '');
    const holdQuitPath = path.join(quitDir, `hold_quit_${safeQuitId}`);

    let leaseRevoked = false;
    let leaseExpired = false;
    let consecutiveHeartbeatErrors = 0;
    const parsedInitialExp = cfg.expiresAt ? Date.parse(cfg.expiresAt) : NaN;
    let leaseExpiresAtMs = Number.isFinite(parsedInitialExp)
        ? parsedInitialExp
        : (Date.now() + ttlSec * 1000);
    const expirySafetyMarginMs = Math.min(5_000, Math.max(500, Math.floor((ttlSec * 1000) / 5)));

    writeLeaseGuardFile(leaseGuardFile, {
        keeperPid: process.pid,
        browserPid,
        deviceId,
        fencingToken,
        expiresAtMs: leaseExpiresAtMs,
        status: 'active',
        updatedAt: new Date().toISOString()
    });

    appendKeeperLog(logFile, 'info', `started keeper for device=${deviceId} pid=${browserPid} fencing=${fencingToken}`);

    try {
        // Poll pid + send immediate first heartbeat (to bind real browserPid) and every heartbeatMs while alive
        let lastBeatAt = 0;
        const pollStepMs = Math.min(1000, Math.max(50, Math.floor(heartbeatMs / 4)));

        while (isProcessAlive(browserPid)) {
            const now = Date.now();
            if (lastBeatAt > 0 && now - lastBeatAt < heartbeatMs) {
                if (consecutiveHeartbeatErrors > 0 && now >= leaseExpiresAtMs - expirySafetyMarginMs) {
                    leaseExpired = true;
                    appendKeeperLog(
                        logFile,
                        'warn',
                        `租约心跳连续失败且已逼近本地 TTL 到期 (${new Date(leaseExpiresAtMs).toISOString()})，正在通知浏览器优雅退出防跨机双开`
                    );
                    writeLeaseGuardFile(leaseGuardFile, {
                        keeperPid: process.pid,
                        browserPid,
                        deviceId,
                        fencingToken,
                        expiresAtMs: leaseExpiresAtMs,
                        status: 'expired',
                        updatedAt: new Date().toISOString()
                    });
                    await stopBrowserGracefully(browserPid, holdQuitPath, deviceId, logFile, {
                        waitMs: stopWaitMs,
                        reason: 'lease_expired'
                    });
                    break;
                }
                await sleepMs(pollStepMs);
                continue;
            }
            if (!isProcessAlive(browserPid)) break;
            lastBeatAt = now;

            try {
                const hbRes = await client.heartbeatLease(accountId, {
                    leaseToken,
                    fencingToken,
                    pid: browserPid,
                    machineId: client.machineId,
                    ttlSec
                });
                consecutiveHeartbeatErrors = 0;
                const nextExpMs = hbRes?.expiresAt ? Date.parse(hbRes.expiresAt) : NaN;
                leaseExpiresAtMs = Number.isFinite(nextExpMs)
                    ? nextExpMs
                    : (Date.now() + ttlSec * 1000);
                writeLeaseGuardFile(leaseGuardFile, {
                    keeperPid: process.pid,
                    browserPid,
                    deviceId,
                    fencingToken,
                    expiresAtMs: leaseExpiresAtMs,
                    status: 'active',
                    updatedAt: new Date().toISOString()
                });
            } catch (err) {
                const isRevoked =
                    err?.code === VAULT_ERROR_CODES.LEASE_REVOKED ||
                    err?.code === 'lease_revoked' ||
                    err?.code === VAULT_ERROR_CODES.TOKEN_REVOKED ||
                    err?.code === VAULT_ERROR_CODES.FORBIDDEN_SCOPE ||
                    err?.code === VAULT_ERROR_CODES.FORBIDDEN_EDITION ||
                    err?.status === 401 ||
                    err?.status === 403 ||
                    err?.status === 404 ||
                    err?.status === 410 ||
                    (err?.status === 409 && /revoked|fencing/i.test(String(err?.code || err?.message || '')));
                if (isRevoked) {
                    leaseRevoked = true;
                    appendKeeperLog(
                        logFile,
                        'warn',
                        `租约或机器令牌已被远端回收/吊销 (${err?.status || err?.code || 'revoked'})，正在通知浏览器优雅退出: ${holdQuitPath}`
                    );
                    writeLeaseGuardFile(leaseGuardFile, {
                        keeperPid: process.pid,
                        browserPid,
                        deviceId,
                        fencingToken,
                        expiresAtMs: leaseExpiresAtMs,
                        status: 'revoked',
                        updatedAt: new Date().toISOString()
                    });
                    await stopBrowserGracefully(browserPid, holdQuitPath, deviceId, logFile, {
                        waitMs: stopWaitMs,
                        reason: 'revoked'
                    });
                    break;
                }
                consecutiveHeartbeatErrors += 1;
                appendKeeperLog(
                    logFile,
                    'warn',
                    `租约心跳失败 (第 ${consecutiveHeartbeatErrors} 次，将在 TTL 到期前持续重试): ${err?.message || err}`
                );
                if (Date.now() >= leaseExpiresAtMs - expirySafetyMarginMs) {
                    leaseExpired = true;
                    appendKeeperLog(
                        logFile,
                        'warn',
                        `租约心跳持续失败并已到达本地 TTL 上限，主动优雅退出浏览器防跨机双开`
                    );
                    writeLeaseGuardFile(leaseGuardFile, {
                        keeperPid: process.pid,
                        browserPid,
                        deviceId,
                        fencingToken,
                        expiresAtMs: leaseExpiresAtMs,
                        status: 'expired',
                        updatedAt: new Date().toISOString()
                    });
                    await stopBrowserGracefully(browserPid, holdQuitPath, deviceId, logFile, {
                        waitMs: stopWaitMs,
                        reason: 'lease_expired'
                    });
                    break;
                }
            }
            if (isProcessAlive(browserPid)) {
                await sleepMs(pollStepMs);
            }
        }

        // If lease was revoked or expired mid-flight, never push back over remote state
        if (leaseRevoked || leaseExpired) {
            appendKeeperLog(
                logFile,
                'warn',
                `因租约已${leaseRevoked ? '被回收' : '到期失效'}，跳过关闭回传与远端覆盖 (device=${deviceId})`
            );
            return { ok: false, leaseRevoked, leaseExpired, pushed: false };
        }

        // Wait for Firefox profile lock release after browser process exits
        if (profileDir && fs.existsSync(profileDir)) {
            const lockReleased = await waitForFirefoxLockRelease(profileDir, { timeoutMs: lockWaitTimeoutMs });
            if (!lockReleased) {
                appendKeeperLog(logFile, 'warn', `等待 Firefox 锁释放超时，继续尝试打包上传 (${deviceId})`);
            }
        }

        let pushed = false;
        let queued = false;

        if (profileDir && fs.existsSync(profileDir)) {
            let packed;
            try {
                packed = packLocalDeviceForUpload(profileDir);
            } catch (packErr) {
                appendKeeperLog(logFile, 'error', `打包设备快照失败 (${deviceId}): ${packErr?.message || packErr}`);
                packed = null;
            }

            if (packed) {
                const meta = readLocalDeviceVaultMeta(profileDir);
                const effectiveBaseRevision = baseRevision ?? meta?.revision ?? null;
                const pushPayload = {
                    accountIdOrEmail: accountId,
                    profileSpec: packed.profileSpec,
                    storageState: packed.storageState,
                    goodStorageState: packed.goodStorageState,
                    storageMode: 'snapshot',
                    leaseToken,
                    fencingToken,
                    baseRevision: effectiveBaseRevision,
                    machineId: client.machineId
                };
                try {
                    const pushRes = await client.pushDeviceBundle(deviceId, pushPayload);
                    pushed = true;
                    writeVaultMetaAfterPush(profileDir, deviceId, pushRes);
                    if (pushRes?.warning) {
                        appendKeeperLog(logFile, 'warn', `设备快照已上传但触发护栏告警: ${pushRes.warning}`);
                    } else {
                        appendKeeperLog(
                            logFile,
                            'info',
                            `设备快照已上传 (device=${deviceId}, rev=${pushRes?.revision ?? 'n/a'}, cookies=${pushRes?.loginCookieCount ?? 'n/a'})`
                        );
                    }
                } catch (pushErr) {
                    const isConflict =
                        pushErr?.status === 409 ||
                        pushErr?.code === VAULT_ERROR_CODES.LEASE_REVOKED ||
                        pushErr?.code === VAULT_ERROR_CODES.VERSION_CONFLICT;
                    if (isConflict) {
                        appendKeeperLog(logFile, 'warn', `上传设备快照冲突 (${pushErr?.code || 409})，已入本地冲突队列保留现场`);
                    } else {
                        appendKeeperLog(logFile, 'warn', `上传设备快照网络异常，已写入本地重试队列: ${pushErr?.message || pushErr}`);
                    }
                    try {
                        client.enqueuePendingUpload({
                            deviceId,
                            accountIdOrEmail: accountId,
                            payload: pushPayload,
                            error: pushErr
                        });
                        queued = true;
                    } catch (queueErr) {
                        appendKeeperLog(logFile, 'error', `写入上传重试队列失败: ${queueErr?.message || queueErr}`);
                    }
                }
            }
        }

        try {
            await client.releaseLease(accountId, {
                leaseToken,
                fencingToken,
                machineId: client.machineId
            });
            appendKeeperLog(logFile, 'info', `已释放远端租约 (device=${deviceId})`);
        } catch (relErr) {
            appendKeeperLog(logFile, 'warn', `释放远端租约失败（将随 TTL 自动过期）: ${relErr?.message || relErr}`);
        }

        return { ok: true, leaseRevoked: false, leaseExpired: false, pushed, queued };
    } finally {
        if (leaseGuardFile && fs.existsSync(leaseGuardFile)) {
            try { fs.rmSync(leaseGuardFile, { force: true }); } catch { /* ignore */ }
        }
    }
}

function readJobFromEnvOrStdin() {
    const jobFile = String(process.env.CAMOUFOX_VAULT_KEEPER_JOB || '').trim();
    if (jobFile) {
        try {
            const raw = fs.readFileSync(jobFile, 'utf8');
            return JSON.parse(raw);
        } finally {
            try { fs.rmSync(jobFile, { force: true }); } catch { /* ignore */ }
        }
    }
    if (!process.stdin.isTTY) {
        const raw = fs.readFileSync(0, 'utf8');
        if (raw && raw.trim()) {
            return JSON.parse(raw);
        }
    }
    throw new Error('Missing CAMOUFOX_VAULT_KEEPER_JOB or stdin config');
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
    (async () => {
        try {
            const cfg = readJobFromEnvOrStdin();
            await runSessionKeeper(cfg);
            process.exit(0);
        } catch (err) {
            try {
                process.stderr.write(`[vault-keeper] fatal: ${redactMessage(err?.message || err)}\n`);
            } catch { /* ignore */ }
            process.exit(1);
        }
    })();
}
