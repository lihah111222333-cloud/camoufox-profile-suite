// SPDX-License-Identifier: AGPL-3.0-or-later
// Business extension: Account Manager & Vault Desktop Bridge RPC Plugin.
// Registers all `accounts_*` and `account_grants_*` RPC endpoints against services injected
// via BridgeRuntimeContext. When disabled via product manifest or CAMOUFOX_DISABLED_EXTENSIONS,
// none of these RPC methods are exposed.
//
// Zero depth-sensitive relative imports (only Node built-ins + ctx injection) so this plugin
// runs identically in source repo, desktop staging, and flat cloud deployments.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const ACCOUNT_VAULT_PLUGIN_ID = 'account-vault';

export const ACCOUNT_VAULT_RPC_METHODS = Object.freeze([
    'accounts_list',
    'accounts_profile_proxy',
    'accounts_refresh',
    'accounts_secret_reveal',
    'accounts_set_used',
    'accounts_action_run',
    'accounts_action_status',
    'accounts_action_stop',
    'accounts_vault_config',
    'accounts_lease_force_release',
    'accounts_sync_flush',
    'account_grants_members',
    'account_grants_list',
    'account_grants_assign',
    'account_grants_revoke',
    'account_grants_clear_proxy',
    'account_grants_rotate_proxy'
]);

function createPluginError(ctx, status, message, code = null, body = null) {
    if (ctx && typeof ctx.createRpcError === 'function') {
        return ctx.createRpcError(status, message, code, body);
    }
    if (ctx && typeof ctx.RpcError === 'function') {
        return new ctx.RpcError(status, message, code, body);
    }
    const err = new Error(message);
    err.status = status;
    err.code = code;
    err.body = body;
    return err;
}

function isRpcErrorInstance(ctx, err) {
    if (!err) return false;
    if (typeof ctx?.RpcError === 'function' && err instanceof ctx.RpcError) return true;
    return typeof err.status === 'number' && typeof err.code === 'string';
}

function safeRedact(ctx, text) {
    if (typeof ctx?.redactLogLine === 'function') {
        return ctx.redactLogLine(text);
    }
    return String(text || '');
}

export function createAccountVaultBridgePlugin(options = {}) {
    const requiredFeatures = Array.isArray(options.requiredFeatures)
        ? [...options.requiredFeatures]
        : ['accountVaultAdmin'];

    return {
        id: ACCOUNT_VAULT_PLUGIN_ID,
        requiredFeatures,
        clientAllowedMethods: [],
        adminGateLockedAllowedMethods: [],
        hudActions: [],
        register(ctx, registry) {
            const resolveState = (reqCtx) => reqCtx?.state || ctx.loadState?.() || {};
            const resolveStateDir = (reqCtx) => reqCtx?.stateDir || ctx.getStateDir?.() || '';
            const resolveProfilesDir = (reqCtx) => reqCtx?.profilesDir || ctx.getProfilesDir?.() || '';
            const assertAdmin = (method) => {
                if (typeof ctx.assertAdminEdition === 'function') {
                    ctx.assertAdminEdition(method);
                }
            };

            registry.register('accounts_list', async (params = {}) => {
                const store = ctx.getAccountManagerStore();
                const runner = ctx.getAccountOpsRunner();
                return await store.listAccounts({
                    query: params?.query || '',
                    filter: params?.filter || 'all',
                    forceRefresh: Boolean(params?.forceRefresh),
                    activeJobsByEmail: runner.getActiveJobsMap()
                });
            });

            registry.register('accounts_profile_proxy', async (params = {}, reqCtx = {}) => {
                const email = String(params?.email || '').trim().toLowerCase();
                if (!email) throw createPluginError(ctx, 400, 'email required');
                const profilesDir = resolveProfilesDir(reqCtx);
                const store = ctx.getAccountManagerStore();
                const listed = await store.listAccounts({ query: '', filter: 'all', forceRefresh: false });
                const items = Array.isArray(listed?.items) ? listed.items : [];
                const hit = items.find((it) => String(it.email || '').toLowerCase() === email);
                const pid = hit?.device?.primaryNativeProfileId || '';
                if (!pid) return { ok: false, error: '未找到该账号的本地档案（profile）' };
                let prof = null;
                try {
                    prof = JSON.parse(fs.readFileSync(path.join(profilesDir, pid, 'profile.json'), 'utf8'));
                } catch { /* ignore */ }
                const px = prof?.proxy;
                if (!px || !px.server) return { ok: false, error: '该账号档案里没有代理配置' };
                const m = /^([a-z0-9+.-]+):\/\/(?:[^@/]*@)?(\[[^\]]+\]|[^:/]+)(?::(\d+))?/i.exec(String(px.server));
                if (!m) return { ok: false, error: '代理地址格式无法解析' };
                return {
                    ok: true,
                    proxy: {
                        kind: String(m[1] || 'socks5').toLowerCase(),
                        host: String(m[2] || '').replace(/^\[|\]$/g, ''),
                        port: Number(m[3] || 1080),
                        username: String(px.username || ''),
                        password: String(px.password || '')
                    }
                };
            });

            registry.register('accounts_refresh', async () => {
                const store = ctx.getAccountManagerStore();
                store.invalidateCache();
                const refreshed = await store.listAccounts({
                    forceRefresh: true,
                    activeJobsByEmail: ctx.getAccountOpsRunner().getActiveJobsMap()
                });
                return {
                    ok: true,
                    mode: refreshed.mode || 'local',
                    offline: Boolean(refreshed.offline),
                    cachedAt: refreshed.cachedAt || null,
                    configured: refreshed.configured,
                    refreshedAt: refreshed.generatedAt,
                    summary: refreshed.summary
                };
            });

            registry.register('accounts_secret_reveal', async (params = {}) => {
                const store = ctx.getAccountManagerStore();
                try {
                    return await store.revealSecret({
                        email: params?.email,
                        field: params?.field,
                        confirm: params?.confirm === true
                    });
                } catch (err) {
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 400,
                        err?.message || '读取敏感字段失败',
                        err?.code || 'ACCOUNT_SECRET_REVEAL_FAILED'
                    );
                }
            });

            registry.register('accounts_set_used', async (params = {}) => {
                const store = ctx.getAccountManagerStore();
                const rawUsed = params?.used;
                const normalizedUsed = typeof rawUsed === 'boolean'
                    ? rawUsed
                    : typeof rawUsed === 'number'
                        ? (Number.isFinite(rawUsed) && rawUsed !== 0)
                        : typeof rawUsed === 'string'
                            ? /^(1|true|yes|on)$/i.test(rawUsed.trim())
                            : false;
                try {
                    return await store.setUsed({
                        email: params?.email,
                        used: normalizedUsed
                    });
                } catch (err) {
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 400,
                        err?.message || '设置账号已使用标记失败',
                        err?.code || 'ACCOUNT_SET_USED_FAILED'
                    );
                }
            });

            registry.register('accounts_action_run', async (params = {}, reqCtx = {}) => {
                const store = ctx.getAccountManagerStore();
                const runner = ctx.getAccountOpsRunner();
                const stateDir = resolveStateDir(reqCtx);
                const profilesDir = resolveProfilesDir(reqCtx);
                const storeMode = typeof store.getMode === 'function' ? store.getMode() : 'local';
                const paths = store.getResolvedPaths();
                if (storeMode !== 'server' && !paths.configured) {
                    throw createPluginError(ctx, 400, paths.guide || '尚未配置 farm 数据目录', 'FARM_STATE_DIR_NOT_FOUND');
                }
                const wantEmail = String(params?.email || '').trim().toLowerCase();
                let resolvedNativeId = params?.nativeProfileId ? String(params.nativeProfileId).trim() : null;
                let resolvedAccountId = params?.accountId ? String(params.accountId).trim() : null;
                if ((!resolvedNativeId || !resolvedAccountId) && wantEmail) {
                    try {
                        const snap = await store.listAccounts({ forceRefresh: false, activeJobsByEmail: runner.getActiveJobsMap() });
                        const found = snap.items.find((x) => x.email === wantEmail);
                        if (!resolvedNativeId && found?.device?.primaryNativeProfileId) {
                            resolvedNativeId = found.device.primaryNativeProfileId;
                        }
                        if (!resolvedAccountId && found?.id) {
                            resolvedAccountId = found.id;
                        }
                    } catch {
                        // Proceed with email fallback if list lookup fails
                    }
                }
                try {
                    const result = await runner.runAction({
                        email: wantEmail,
                        accountId: resolvedAccountId,
                        action: params?.action || 'open_browser',
                        nativeProfileId: resolvedNativeId,
                        profilesDir,
                        stateDir,
                        repoRoot: paths.repoRoot,
                        scriptPath: paths.openAccountScriptPath,
                        offlineEmergencyConfirm: Boolean(params?.offlineEmergencyConfirm)
                    });
                    store.invalidateCache();
                    return result;
                } catch (err) {
                    const errBody = {};
                    if (err?.holder !== undefined) errBody.holder = err.holder;
                    if (err?.requiresEmergencyConfirm !== undefined) {
                        errBody.requiresEmergencyConfirm = Boolean(err.requiresEmergencyConfirm);
                    }
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 500,
                        err?.message || '启动账号动作失败',
                        err?.code || 'ACCOUNT_ACTION_FAILED',
                        Object.keys(errBody).length > 0 ? errBody : null
                    );
                }
            });

            registry.register('accounts_action_status', async (params = {}, reqCtx = {}) => {
                const runner = ctx.getAccountOpsRunner();
                return await runner.getStatus({
                    jobId: params?.jobId || null,
                    email: params?.email || null,
                    profilesDir: resolveProfilesDir(reqCtx),
                    stateDir: resolveStateDir(reqCtx)
                });
            });

            registry.register('accounts_action_stop', async (params = {}, reqCtx = {}) => {
                const store = ctx.getAccountManagerStore();
                const runner = ctx.getAccountOpsRunner();
                try {
                    const res = await runner.stopAction({
                        jobId: params?.jobId || null,
                        email: params?.email || null,
                        nativeProfileId: params?.nativeProfileId || null,
                        profilesDir: resolveProfilesDir(reqCtx)
                    });
                    store.invalidateCache();
                    return res;
                } catch (err) {
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 500,
                        err?.message || '停止账号动作失败',
                        err?.code || 'ACCOUNT_ACTION_STOP_FAILED'
                    );
                }
            });

            registry.register('accounts_vault_config', async (params = {}, reqCtx = {}) => {
                const store = ctx.getAccountManagerStore();
                const state = resolveState(reqCtx);
                const stateDir = resolveStateDir(reqCtx);
                const env = reqCtx?.env || ctx.env || process.env;
                const hasMutation = Boolean(
                    params && (
                        params.save === true
                        || params.mode !== undefined
                        || params.serverUrl !== undefined
                        || params.machineToken !== undefined
                        || params.knockToken !== undefined
                        || params.tlsFingerprintSha256 !== undefined
                        || params.allowInsecureTls !== undefined
                        || params.clearMachineToken === true
                        || params.clearKnockToken === true
                    )
                );
                if (hasMutation) {
                    const requestedMode = params?.mode === 'server' || params?.mode === 'local' ? params.mode : null;
                    const currentMode = ctx.getAccountStoreMode();
                    if (requestedMode && requestedMode !== currentMode) {
                        const envModeOverride = String(env.CAMOUFOX_ACCOUNT_STORE_MODE || '').trim().toLowerCase();
                        if (envModeOverride === 'server' || envModeOverride === 'local') {
                            throw createPluginError(
                                ctx,
                                409,
                                `账号存储模式已被环境变量 CAMOUFOX_ACCOUNT_STORE_MODE=${envModeOverride} 锁定，无法通过界面切换`,
                                'VAULT_MODE_ENV_LOCKED'
                            );
                        }
                        const runner = ctx.getAccountOpsRunner();
                        const activeJobs = runner.getActiveJobsMap();
                        const runningLocalCount = activeJobs ? activeJobs.size : 0;
                        const snap = await store.listAccounts({ forceRefresh: false, activeJobsByEmail: activeJobs });
                        const activeLocalLeases = (snap?.items || []).filter((item) => (
                            item.device?.localLeaseStatus !== undefined
                                ? item.device.localLeaseStatus === 'active'
                                : item.device?.leaseStatus === 'active'
                        ));
                        if (runningLocalCount > 0 || activeLocalLeases.length > 0) {
                            throw createPluginError(
                                ctx,
                                409,
                                `当前本机仍有 ${Math.max(runningLocalCount, activeLocalLeases.length)} 个账号浏览器正在运行，请先优雅停止后再切换 local/server 模式`,
                                'ACCOUNT_BROWSER_ALREADY_RUNNING'
                            );
                        }
                    }
                    ctx.saveVaultClientConfig(stateDir, {
                        mode: params?.mode,
                        serverUrl: params?.serverUrl,
                        machineToken: params?.machineToken,
                        knockToken: params?.knockToken,
                        tlsFingerprintSha256: params?.tlsFingerprintSha256,
                        allowInsecureTls: params?.allowInsecureTls,
                        clearMachineToken: params?.clearMachineToken === true,
                        clearKnockToken: params?.clearKnockToken === true
                    });
                    if (requestedMode) {
                        state.uiPrefs = {
                            ...(state.uiPrefs && typeof state.uiPrefs === 'object' ? state.uiPrefs : {}),
                            accountStoreMode: requestedMode
                        };
                        ctx.saveState(state);
                    }
                    store.invalidateCache();
                }
                const safeCfg = ctx.redactVaultConfig(ctx.loadVaultClientConfig(stateDir));
                const client = ctx.getAccountVaultClient();
                const pendingUploads = client.listPendingUploads();
                const out = {
                    ...safeCfg,
                    mode: ctx.getAccountStoreMode(),
                    pendingUploadsCount: pendingUploads.length,
                    pendingUploads
                };
                if (params?.probe === true && client.isConfigured()) {
                    try {
                        const who = await client.whoami();
                        out.connected = true;
                        out.actor = who?.actor || null;
                        out.actorType = who?.actorType || null;
                        out.scopes = Array.isArray(who?.scopes) ? who.scopes : [];
                    } catch (err) {
                        out.connected = false;
                        out.probeError = safeRedact(ctx, err?.message || '连接 Account Vault 失败');
                    }
                }
                return out;
            });

            registry.register('accounts_lease_force_release', async (params = {}) => {
                const store = ctx.getAccountManagerStore();
                const client = ctx.getAccountVaultClient();
                if (!client.isConfigured()) {
                    throw createPluginError(ctx, 400, '尚未配置 Account Vault 服务端', 'vault_not_configured');
                }
                const targetAccount = String(params?.accountId || params?.accountIdOrEmail || params?.email || '').trim();
                const reason = String(params?.reason || '').trim();
                if (!targetAccount) {
                    throw createPluginError(ctx, 400, '缺少目标账号 ID 或邮箱', 'vault_invalid_input');
                }
                if (!reason) {
                    throw createPluginError(ctx, 400, '强制释放租约必须填写操作原因', 'vault_invalid_input');
                }
                try {
                    const res = await client.forceReleaseLease(targetAccount, { reason });
                    store.invalidateCache();
                    return {
                        ok: true,
                        accountId: res?.accountId || targetAccount,
                        fencingToken: res?.fencingToken ?? null
                    };
                } catch (err) {
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 500,
                        safeRedact(ctx, err?.message || '强制释放租约失败'),
                        err?.code || 'vault_force_release_failed'
                    );
                }
            });

            registry.register('accounts_sync_flush', async (params = {}, reqCtx = {}) => {
                const store = ctx.getAccountManagerStore();
                const client = ctx.getAccountVaultClient();
                const profilesDir = resolveProfilesDir(reqCtx);
                if (!client.isConfigured()) {
                    throw createPluginError(ctx, 400, '尚未配置 Account Vault 服务端', 'vault_not_configured');
                }
                try {
                    if (params?.resolveDirty && typeof params.resolveDirty === 'object') {
                        let dirtyDevId;
                        try {
                            dirtyDevId = ctx.sanitizeDeviceIdOrThrow(params.resolveDirty.deviceId);
                        } catch {
                            throw createPluginError(ctx, 400, '无效的离线冲突设备 ID', 'vault_invalid_input');
                        }
                        const decision = String(params.resolveDirty.decision || '').trim();
                        const acctOrEmail = String(params.resolveDirty.accountIdOrEmail || '').trim();
                        if (!dirtyDevId || !['discard', 'overwrite_server'].includes(decision)) {
                            throw createPluginError(ctx, 400, '无效的离线冲突处理参数', 'vault_invalid_input');
                        }
                        const devDir = path.join(profilesDir, dirtyDevId);
                        const markerPath = path.join(devDir, '.offline-dirty.json');
                        if (decision === 'discard') {
                            const bundle = await client.pullDeviceBundle(dirtyDevId, { accountIdOrEmail: acctOrEmail || undefined });
                            if (!bundle.notModified) {
                                ctx.materializeDeviceBundle({ profilesDir, deviceId: dirtyDevId, bundle, forceOverwriteLocal: true });
                            }
                            try { if (fs.existsSync(markerPath)) fs.rmSync(markerPath, { force: true }); } catch { /* ignore */ }
                        } else if (decision === 'overwrite_server') {
                            if (!acctOrEmail) {
                                throw createPluginError(ctx, 400, '覆盖服务端时必须提供 accountIdOrEmail', 'vault_invalid_input');
                            }
                            const leaseToken = crypto.randomBytes(24).toString('hex');
                            const acquired = await client.acquireLease({
                                accountIdOrEmail: acctOrEmail,
                                deviceId: dirtyDevId,
                                machineId: client.machineId,
                                hostname: os.hostname(),
                                pid: process.pid,
                                leaseToken
                            });
                            try {
                                const packed = ctx.packLocalDeviceForUpload(devDir);
                                await client.pushDeviceBundle(dirtyDevId, {
                                    accountIdOrEmail: acquired?.accountId || acctOrEmail,
                                    profileSpec: packed.profileSpec,
                                    storageState: packed.storageState,
                                    goodStorageState: packed.goodStorageState,
                                    storageMode: 'snapshot',
                                    leaseToken: acquired?.leaseToken || leaseToken,
                                    fencingToken: acquired?.fencingToken,
                                    forceOverwrite: true,
                                    machineId: client.machineId
                                });
                                try { if (fs.existsSync(markerPath)) fs.rmSync(markerPath, { force: true }); } catch { /* ignore */ }
                            } finally {
                                await client.releaseLease(acquired?.accountId || acctOrEmail, {
                                    leaseToken: acquired?.leaseToken || leaseToken,
                                    fencingToken: acquired?.fencingToken,
                                    machineId: client.machineId
                                }).catch(() => {});
                            }
                        }
                    }

                    if (params?.resolvePendingUpload && typeof params.resolvePendingUpload === 'object') {
                        let pendingDevId;
                        try {
                            pendingDevId = ctx.sanitizeDeviceIdOrThrow(params.resolvePendingUpload.deviceId);
                        } catch {
                            throw createPluginError(ctx, 400, '无效的上传冲突设备 ID', 'vault_invalid_input');
                        }
                        const pendingDecision = String(params.resolvePendingUpload.decision || '').trim();
                        await client.resolvePendingUpload(pendingDevId, {
                            decision: pendingDecision,
                            profilesDir
                        });
                    }

                    const flushRes = await client.flushPendingUploads({ profilesDir });
                    const dirtyDevices = [];
                    try {
                        if (profilesDir && fs.existsSync(profilesDir)) {
                            for (const name of fs.readdirSync(profilesDir)) {
                                if (!name || name.startsWith('.')) continue;
                                const marker = ctx.readOfflineDirtyMarker(path.join(profilesDir, name));
                                if (marker) {
                                    dirtyDevices.push({ deviceId: name, ...marker });
                                }
                            }
                        }
                    } catch { /* ignore */ }
                    store.invalidateCache();
                    return {
                        ...flushRes,
                        dirtyDevices
                    };
                } catch (err) {
                    if (isRpcErrorInstance(ctx, err)) throw err;
                    const errBody = err?.holder !== undefined ? { holder: err.holder } : null;
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 500,
                        safeRedact(ctx, err?.message || '刷新同步队列失败'),
                        err?.code || 'vault_sync_flush_failed',
                        errBody
                    );
                }
            });

            registry.register('account_grants_members', async () => {
                assertAdmin('account_grants_members');
                const client = ctx.getAccountVaultClient();
                if (!client.isConfigured()) {
                    throw createPluginError(ctx, 400, '尚未配置 Account Vault 服务端地址', 'vault_not_configured');
                }
                try {
                    const res = await client.listCloudMembers();
                    return {
                        ok: true,
                        users: Array.isArray(res?.users) ? res.users : []
                    };
                } catch (err) {
                    if (isRpcErrorInstance(ctx, err)) throw err;
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 500,
                        safeRedact(ctx, err?.message || '获取云端成员列表失败'),
                        err?.code || 'account_grants_members_failed'
                    );
                }
            });

            registry.register('account_grants_list', async (params = {}) => {
                assertAdmin('account_grants_list');
                const client = ctx.getAccountVaultClient();
                if (!client.isConfigured()) {
                    throw createPluginError(ctx, 400, '尚未配置 Account Vault 服务端地址', 'vault_not_configured');
                }
                try {
                    const res = await client.listAccountGrants({
                        userId: params?.userId ? String(params.userId).trim() : '',
                        accountId: params?.accountId ? String(params.accountId).trim() : '',
                        includeRevoked: Boolean(params?.includeRevoked)
                    });
                    return {
                        ok: true,
                        grants: Array.isArray(res?.grants) ? res.grants : []
                    };
                } catch (err) {
                    if (isRpcErrorInstance(ctx, err)) throw err;
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 500,
                        safeRedact(ctx, err?.message || '获取账号授权列表失败'),
                        err?.code || 'account_grants_list_failed'
                    );
                }
            });

            registry.register('account_grants_assign', async (params = {}) => {
                assertAdmin('account_grants_assign');
                const client = ctx.getAccountVaultClient();
                if (!client.isConfigured()) {
                    throw createPluginError(ctx, 400, '尚未配置 Account Vault 服务端地址', 'vault_not_configured');
                }
                try {
                    const res = await client.grantAccounts({
                        userId: params?.userId,
                        accountIds: params?.accountIds,
                        perms: Array.isArray(params?.perms) && params.perms.length > 0
                            ? params.perms
                            : ['view', 'launch_cloud', 'reveal_credentials'],
                        maxSessionMinutes: params?.maxSessionMinutes,
                        expiresAt: params?.expiresAt ?? null,
                        note: params?.note ?? null,
                        ...(params?.allowProxyGeoMismatch !== undefined
                            ? { allowProxyGeoMismatch: Boolean(params.allowProxyGeoMismatch) }
                            : {})
                    });
                    return {
                        ok: true,
                        grants: Array.isArray(res?.grants) ? res.grants : []
                    };
                } catch (err) {
                    if (isRpcErrorInstance(ctx, err)) throw err;
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 500,
                        safeRedact(ctx, err?.message || '分配账号授权失败'),
                        err?.code || 'account_grants_assign_failed'
                    );
                }
            });

            registry.register('account_grants_revoke', async (params = {}) => {
                assertAdmin('account_grants_revoke');
                const client = ctx.getAccountVaultClient();
                if (!client.isConfigured()) {
                    throw createPluginError(ctx, 400, '尚未配置 Account Vault 服务端地址', 'vault_not_configured');
                }
                try {
                    const res = await client.revokeAccountGrant(params?.grantId);
                    return {
                        ok: true,
                        revoked: res?.revoked ?? []
                    };
                } catch (err) {
                    if (isRpcErrorInstance(ctx, err)) throw err;
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 500,
                        safeRedact(ctx, err?.message || '回收账号授权失败'),
                        err?.code || 'account_grants_revoke_failed'
                    );
                }
            });

            registry.register('account_grants_clear_proxy', async (params = {}) => {
                assertAdmin('account_grants_clear_proxy');
                const client = ctx.getAccountVaultClient();
                if (!client.isConfigured()) {
                    throw createPluginError(ctx, 400, '尚未配置 Account Vault 服务端地址', 'vault_not_configured');
                }
                const grantId = String(params?.grantId || '').trim();
                if (!grantId) {
                    throw createPluginError(ctx, 400, '缺少授权记录 ID (grantId)', 'vault_invalid_input');
                }
                try {
                    const res = await client.clearAccountGrantProxy(grantId);
                    return {
                        ok: true,
                        cleared: res?.cleared !== false,
                        grantId
                    };
                } catch (err) {
                    if (isRpcErrorInstance(ctx, err)) throw err;
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 500,
                        safeRedact(ctx, err?.message || '清除账号授权代理覆写失败'),
                        err?.code || 'account_grants_clear_proxy_failed'
                    );
                }
            });

            registry.register('account_grants_rotate_proxy', async (params = {}) => {
                assertAdmin('account_grants_rotate_proxy');
                const client = ctx.getAccountVaultClient();
                if (!client.isConfigured()) {
                    throw createPluginError(ctx, 400, '尚未配置 Account Vault 服务端地址', 'vault_not_configured');
                }
                const grantId = String(params?.grantId || '').trim();
                if (!grantId) {
                    throw createPluginError(ctx, 400, '缺少授权记录 ID (grantId)', 'vault_invalid_input');
                }
                try {
                    const res = await client.rotateAccountGrantProxy(grantId);
                    return {
                        ok: true,
                        grantId,
                        ...(res && typeof res === 'object' ? res : {})
                    };
                } catch (err) {
                    if (isRpcErrorInstance(ctx, err)) throw err;
                    throw createPluginError(
                        ctx,
                        typeof err?.status === 'number' ? err.status : 500,
                        safeRedact(ctx, err?.message || '轮换账号授权代理 IP 失败'),
                        err?.code || 'account_grants_rotate_proxy_failed'
                    );
                }
            });
        }
    };
}

export const accountVaultBridgePlugin = createAccountVaultBridgePlugin();
export default accountVaultBridgePlugin;
