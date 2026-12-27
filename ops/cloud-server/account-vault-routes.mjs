// SPDX-License-Identifier: AGPL-3.0-or-later
// HTTP routes and RBAC enforcement for the Account Vault API (/api/v1/*).

import {
    ALL_VAULT_SCOPES,
    MACHINE_TOKEN_PREFIX,
    VAULT_API_PREFIX,
    VAULT_ERROR_CODES,
    VAULT_SCOPES,
    normalizeAndValidateProxyOverride
} from './account-vault-contract.mjs';
import { redactText } from './account-vault-crypto.mjs';

const API_V1_SLASH = `${VAULT_API_PREFIX}/`;

function safeRedact(value) {
    const text = value === undefined || value === null ? '' : String(value);
    if (!text) return '';
    try {
        return redactText(text);
    } catch {
        return text;
    }
}

function safeDecodeParam(raw) {
    try {
        return decodeURIComponent(String(raw || ''));
    } catch {
        const err = new Error('无效的路径参数编码');
        err.statusCode = 400;
        err.code = VAULT_ERROR_CODES.INVALID_INPUT;
        throw err;
    }
}

function hasScope(actor, scope) {
    return Boolean(actor && Array.isArray(actor.scopes) && actor.scopes.includes(scope));
}

function hasAnyScope(actor, scopes) {
    return Boolean(actor && Array.isArray(actor.scopes) && scopes.some((s) => actor.scopes.includes(s)));
}

function resolveMachineId(actor, bodyMachineId) {
    const cleanBody = typeof bodyMachineId === 'string' ? bodyMachineId.trim() : '';
    if (actor.actorType === 'machine') {
        return actor.machineId || cleanBody;
    }
    return cleanBody || actor.machineId || 'cloud-admin';
}

function safeAudit(auditLog, entry) {
    if (typeof auditLog !== 'function') return;
    try {
        auditLog(entry);
    } catch {
        // Audit failure must never break request handling
    }
}

export function createAccountVaultRouteHandler({
    vaultStore = null,
    cloudDb = null,
    sendJson,
    readJsonBody,
    extractSessionToken,
    auditLog = null
}) {
    if (typeof sendJson !== 'function') {
        throw new Error('createAccountVaultRouteHandler requires sendJson');
    }
    if (typeof readJsonBody !== 'function') {
        throw new Error('createAccountVaultRouteHandler requires readJsonBody');
    }
    if (typeof extractSessionToken !== 'function') {
        throw new Error('createAccountVaultRouteHandler requires extractSessionToken');
    }

    function sendVaultError(res, err) {
        const status = Number.isInteger(err?.statusCode)
            ? err.statusCode
            : (Number.isInteger(err?.status) ? err.status : 500);
        const isServerErr = status >= 500;
        const rawMessage = !isServerErr && err?.message ? String(err.message) : 'Account Vault 内部错误';
        const message = isServerErr ? 'Account Vault 内部错误' : (safeRedact(rawMessage) || 'Account Vault 内部错误');
        const payload = {
            error: message,
            code: isServerErr
                ? 'vault_internal_error'
                : (err?.code || (status === 400 ? VAULT_ERROR_CODES.INVALID_INPUT : 'vault_internal_error'))
        };
        if (err?.holder !== undefined) {
            payload.holder = err.holder;
        }
        if (err?.warning !== undefined) {
            payload.warning = typeof err.warning === 'string' ? safeRedact(err.warning) : err.warning;
        }
        if (err?.expectedRevision !== undefined) {
            payload.expectedRevision = err.expectedRevision;
        }
        if (err?.actualRevision !== undefined) {
            payload.actualRevision = err.actualRevision;
        }
        if (err?.conflictKey !== undefined) {
            payload.conflictKey = err.conflictKey;
        }
        if (err?.expectedIdentitySha256 !== undefined) {
            payload.expectedIdentitySha256 = err.expectedIdentitySha256;
        }
        if (err?.incomingIdentitySha256 !== undefined) {
            payload.incomingIdentitySha256 = err.incomingIdentitySha256;
        }
        if (err?.existingGoodCookieCount !== undefined) {
            payload.existingGoodCookieCount = err.existingGoodCookieCount;
        }
        if (err?.incomingCookieCount !== undefined) {
            payload.incomingCookieCount = err.incomingCookieCount;
        }
        sendJson(res, status, payload);
    }

    function sendForbiddenScope(req, res, ip, actor, pathname, requiredDesc) {
        req.resume?.();
        safeAudit(auditLog, {
            userId: actor?.userId || null,
            username: actor?.actor || null,
            ip,
            action: 'vault.forbidden_scope',
            target: pathname,
            detail: { actorType: actor?.actorType || null, required: requiredDesc }
        });
        sendJson(res, 403, {
            error: `权限不足：缺少访问范围 (${requiredDesc})`,
            code: VAULT_ERROR_CODES.FORBIDDEN_SCOPE
        });
        return true;
    }

    async function authenticateRequest(req, res, ip, pathname) {
        const safeTarget = pathname || VAULT_API_PREFIX;
        const authHeader = String(req.headers.authorization || '').trim();
        const bearerMatch = /^Bearer\s+(.+)$/i.exec(authHeader);
        const bearerToken = bearerMatch ? bearerMatch[1].trim() : '';

        if (bearerToken && bearerToken.startsWith(MACHINE_TOKEN_PREFIX)) {
            const tokenInfo = await vaultStore.verifyMachineToken(bearerToken, { ip });
            if (!tokenInfo) {
                req.resume?.();
                safeAudit(auditLog, {
                    ip,
                    action: 'vault.machine_auth_failed',
                    target: safeTarget
                });
                sendJson(res, 401, {
                    error: '机器令牌无效、已过期或已被吊销',
                    code: VAULT_ERROR_CODES.UNAUTHORIZED
                });
                return null;
            }
            return {
                actorType: 'machine',
                tokenId: tokenInfo.id,
                machineId: tokenInfo.machineId,
                actor: tokenInfo.name,
                ownerUserId: tokenInfo.ownerUserId || null,
                userId: null,
                scopes: Array.isArray(tokenInfo.scopes) ? [...tokenInfo.scopes] : []
            };
        }

        const sessionToken = extractSessionToken(req);
        const session = sessionToken && cloudDb ? cloudDb.verifySessionToken(sessionToken) : null;
        if (!session || !session.user) {
            req.resume?.();
            sendJson(res, 401, {
                error: '未登录或会话已失效，请重新登录',
                code: VAULT_ERROR_CODES.UNAUTHORIZED
            });
            return null;
        }

        const user = session.user;
        if (user.role !== 'owner' && user.role !== 'admin') {
            req.resume?.();
            safeAudit(auditLog, {
                userId: user.id,
                username: user.username,
                ip,
                action: 'vault.forbidden_role',
                target: safeTarget,
                detail: { role: user.role }
            });
            sendJson(res, 403, {
                error: '仅主管理员或管理员可访问 Account Vault',
                code: VAULT_ERROR_CODES.FORBIDDEN_SCOPE
            });
            return null;
        }

        const headerMachineId = String(req.headers['x-camoufox-machine-id'] || '').trim();
        return {
            actorType: 'human',
            tokenId: null,
            userId: user.id,
            machineId: headerMachineId || 'cloud-admin',
            actor: user.username || user.id,
            role: user.role,
            scopes: [...ALL_VAULT_SCOPES]
        };
    }

    return async function handleAccountVaultRequest(req, res, pathname, ip) {
        if (!pathname || !pathname.startsWith(API_V1_SLASH)) {
            return false;
        }

        if (!vaultStore) {
            req.resume?.();
            sendJson(res, 503, {
                error: 'Account Vault 未配置',
                code: VAULT_ERROR_CODES.NOT_CONFIGURED
            });
            return true;
        }

        try {
            const actor = await authenticateRequest(req, res, ip, pathname);
            if (!actor) {
                return true;
            }

            const method = String(req.method || 'GET').toUpperCase();
            const reqUrl = new URL(req.url || pathname, 'http://localhost');

            // 1. GET /api/v1/auth/whoami
            if (pathname === '/api/v1/auth/whoami' && method === 'GET') {
                sendJson(res, 200, {
                    ok: true,
                    actorType: actor.actorType,
                    actor: actor.actor,
                    machineId: actor.machineId,
                    scopes: actor.scopes
                });
                return true;
            }

            // 2. GET /api/v1/accounts
            if (pathname === '/api/v1/accounts' && method === 'GET') {
                if (!hasScope(actor, VAULT_SCOPES.ACCOUNTS_READ)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.ACCOUNTS_READ);
                }
                const stage = reqUrl.searchParams.get('stage') || '';
                const search = reqUrl.searchParams.get('search') || reqUrl.searchParams.get('q') || '';
                const filter = reqUrl.searchParams.get('filter') || '';
                const productId = reqUrl.searchParams.get('productId') || '';
                const tenantId = reqUrl.searchParams.get('tenantId') || '';
                const operator = reqUrl.searchParams.get('operator') || '';
                const result = await vaultStore.listAccounts({
                    stage,
                    search,
                    filter,
                    productId,
                    tenantId,
                    operator
                });
                sendJson(res, 200, { ok: true, ...result });
                return true;
            }

            // 3. GET /api/v1/accounts/reconcile-digest
            if (pathname === '/api/v1/accounts/reconcile-digest' && method === 'GET') {
                if (!hasScope(actor, VAULT_SCOPES.ACCOUNTS_READ)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.ACCOUNTS_READ);
                }
                const result = await vaultStore.reconcileDigest();
                sendJson(res, 200, { ok: true, ...result });
                return true;
            }

            // 3b. GET /api/v1/phone-usage (for rollback export / reconciliation)
            if (pathname === '/api/v1/phone-usage' && method === 'GET' && typeof vaultStore.listPhoneUsage === 'function') {
                if (!hasScope(actor, VAULT_SCOPES.ACCOUNTS_READ)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.ACCOUNTS_READ);
                }
                const result = await vaultStore.listPhoneUsage();
                sendJson(res, 200, { ok: true, items: Array.isArray(result) ? result : (result?.items || []) });
                return true;
            }

            // 4. POST /api/v1/accounts/ingest
            if (pathname === '/api/v1/accounts/ingest' && method === 'POST') {
                if (!hasScope(actor, VAULT_SCOPES.ACCOUNTS_WRITE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.ACCOUNTS_WRITE);
                }
                const body = await readJsonBody(req);
                if ((body?.credentials || body?.oauthToken) && !hasScope(actor, VAULT_SCOPES.CREDENTIALS_WRITE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.CREDENTIALS_WRITE);
                }
                const allowOriginReassign = actor.actorType === 'human' && body?.allowOriginReassign === true;
                const result = await vaultStore.ingestAccount({
                    email: body?.email,
                    acctId: body?.acctId,
                    tenantId: body?.tenantId,
                    productId: body?.productId,
                    platformType: body?.platformType,
                    payload: body?.payload,
                    expectedSourceOperator: body?.expectedSourceOperator,
                    expectedPromoUserId: body?.expectedPromoUserId,
                    allowOriginReassign,
                    credentials: body?.credentials,
                    oauthToken: body?.oauthToken,
                    event: body?.event,
                    accountPatch: body?.accountPatch,
                    phoneUsage: body?.phoneUsage,
                    historicalEventOnly: Boolean(body?.historicalEventOnly),
                    rotate: Boolean(body?.rotate),
                    machineId: resolveMachineId(actor, body?.machineId),
                    actor: actor.actor,
                    ip
                });
                // 机器令牌（ownerUserId）导入的账号：自动授权给令牌所有者，并确保分配确定性浏览器指纹设备
                let autoGrant = null;
                if (actor.actorType === 'machine' && actor.ownerUserId) {
                    try {
                        const uid = String(actor.ownerUserId);
                        const chk = typeof vaultStore.checkUserAccountGrant === 'function'
                            ? await vaultStore.checkUserAccountGrant({ userId: uid, accountId: result.accountId, requiredPerm: 'launch_cloud' })
                            : null;
                        if ((!chk || !chk.allowed) && typeof vaultStore.grantAccounts === 'function') {
                            let uname = '';
                            try { uname = cloudDb?.getUserById?.(uid)?.username || ''; } catch { /* ignore */ }
                            autoGrant = await vaultStore.grantAccounts({
                                userId: uid,
                                usernameSnapshot: uname,
                                accountIds: [result.accountId],
                                perms: ['view', 'launch_cloud', 'reveal_credentials'],
                                executionMode: 'cloud_stream',
                                actor: actor.actor,
                                ip
                            });
                        }
                    } catch (grantErr) {
                        try { console.log('[vault-ingest] auto-grant failed: ' + String((grantErr && grantErr.message) || grantErr).slice(0, 200)); } catch { /* ignore */ }
                    }
                }
                // 可选：脚本随 ingest 带上本次实际使用的代理 → 写入该 grant 的自定义代理覆盖
                let proxyOverrideSaved = null;
                if (body?.proxyOverride && actor.actorType === 'machine' && actor.ownerUserId) {
                    try {
                        const uid = String(actor.ownerUserId);
                        const chk2 = typeof vaultStore.checkUserAccountGrant === 'function'
                            ? await vaultStore.checkUserAccountGrant({ userId: uid, accountId: result.accountId, requiredPerm: 'launch_cloud' })
                            : null;
                        const grantId = autoGrant?.grants?.[0]?.id || chk2?.grant?.id || null;
                        if (grantId && typeof vaultStore.setGrantProxyOverride === 'function') {
                            const normalizedProxy = normalizeAndValidateProxyOverride(body.proxyOverride, { allowPrivateHosts: true });
                            proxyOverrideSaved = await vaultStore.setGrantProxyOverride({
                                userId: uid,
                                accountId: result.accountId,
                                grantId,
                                proxyConfig: normalizedProxy,
                                allowPrivateHosts: true,
                                actor: actor.actor,
                                ip,
                                isAdmin: false
                            });
                        } else {
                            console.log('[vault-ingest] proxyOverride skipped: no grant id or setter');
                        }
                    } catch (pxErr) {
                        try { console.log('[vault-ingest] proxyOverride failed: ' + String((pxErr && pxErr.message) || pxErr).slice(0, 200)); } catch { /* ignore */ }
                    }
                }
                if (actor.actorType === 'machine' && actor.ownerUserId && typeof vaultStore.ensureAccountDevice === 'function') {
                    try {
                        await vaultStore.ensureAccountDevice({
                            accountIdOrEmail: result.accountId,
                            proxyGeoHint: body?.proxyOverride && typeof body.proxyOverride === 'object'
                                ? { username: body.proxyOverride.username || null, country: body.proxyOverride.country || null }
                                : null,
                            actor: actor.actor,
                            ip
                        });
                    } catch { /* best-effort device provisioning */ }
                }
                sendJson(res, 200, { ok: true, ...result, autoGrant, proxyOverrideSaved });
                return true;
            }

            // 5. POST /api/v1/accounts/:id/reveal
            const revealMatch = pathname.match(/^\/api\/v1\/accounts\/([^/]+)\/reveal$/);
            if (revealMatch && method === 'POST') {
                if (!hasScope(actor, VAULT_SCOPES.CREDENTIALS_REVEAL)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.CREDENTIALS_REVEAL);
                }
                const accountIdOrEmail = safeDecodeParam(revealMatch[1]);
                const body = await readJsonBody(req);
                const result = await vaultStore.revealSecret({
                    accountIdOrEmail,
                    field: body?.field,
                    actor: actor.actor,
                    actorType: actor.actorType,
                    tokenId: actor.tokenId,
                    machineId: resolveMachineId(actor, body?.machineId),
                    ip
                });
                safeAudit(auditLog, {
                    userId: actor.userId || null,
                    username: actor.actor,
                    ip,
                    action: 'vault.cred_reveal',
                    target: accountIdOrEmail,
                    detail: {
                        field: body?.field ? String(body.field) : null,
                        actorType: actor.actorType,
                        machineId: actor.machineId
                    }
                });
                sendJson(res, 200, { ok: true, ...result }, {
                    'Cache-Control': 'no-store',
                    'Pragma': 'no-cache'
                });
                return true;
            }

            // Optional convenience: GET /api/v1/accounts/:id
            const getAccountMatch = pathname.match(/^\/api\/v1\/accounts\/([^/]+)$/);
            if (getAccountMatch && method === 'GET' && typeof vaultStore.getAccount === 'function') {
                if (!hasScope(actor, VAULT_SCOPES.ACCOUNTS_READ)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.ACCOUNTS_READ);
                }
                const accountIdOrEmail = safeDecodeParam(getAccountMatch[1]);
                const account = await vaultStore.getAccount(accountIdOrEmail);
                if (!account) {
                    sendJson(res, 404, {
                        error: '账号不存在',
                        code: VAULT_ERROR_CODES.NOT_FOUND
                    });
                    return true;
                }
                sendJson(res, 200, { ok: true, account });
                return true;
            }

            // 6. POST /api/v1/leases/acquire
            if (pathname === '/api/v1/leases/acquire' && method === 'POST') {
                if (!hasScope(actor, VAULT_SCOPES.LEASES_ACQUIRE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.LEASES_ACQUIRE);
                }
                const body = await readJsonBody(req);
                const result = await vaultStore.acquireLease({
                    accountIdOrEmail: body?.accountIdOrEmail ?? body?.accountId ?? body?.email,
                    deviceId: body?.deviceId,
                    machineId: resolveMachineId(actor, body?.machineId),
                    hostname: body?.hostname,
                    pid: body?.pid,
                    actor: actor.actor,
                    ttlSec: body?.ttlSec,
                    leaseToken: body?.leaseToken
                });
                sendJson(res, 200, { ok: true, ...result });
                return true;
            }

            // 7. POST /api/v1/leases/:accountId/heartbeat
            const heartbeatMatch = pathname.match(/^\/api\/v1\/leases\/([^/]+)\/heartbeat$/);
            if (heartbeatMatch && method === 'POST') {
                if (!hasScope(actor, VAULT_SCOPES.LEASES_ACQUIRE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.LEASES_ACQUIRE);
                }
                const accountIdOrEmail = safeDecodeParam(heartbeatMatch[1]);
                const body = await readJsonBody(req);
                const result = await vaultStore.heartbeatLease({
                    accountIdOrEmail,
                    leaseToken: body?.leaseToken,
                    fencingToken: body?.fencingToken,
                    pid: body?.pid,
                    machineId: resolveMachineId(actor, body?.machineId),
                    ttlSec: body?.ttlSec
                });
                sendJson(res, 200, { ok: true, ...result });
                return true;
            }

            // 8. POST /api/v1/leases/:accountId/release
            const releaseMatch = pathname.match(/^\/api\/v1\/leases\/([^/]+)\/release$/);
            if (releaseMatch && method === 'POST') {
                if (!hasScope(actor, VAULT_SCOPES.LEASES_ACQUIRE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.LEASES_ACQUIRE);
                }
                const accountIdOrEmail = safeDecodeParam(releaseMatch[1]);
                const body = await readJsonBody(req);
                const result = await vaultStore.releaseLease({
                    accountIdOrEmail,
                    leaseToken: body?.leaseToken,
                    fencingToken: body?.fencingToken,
                    machineId: resolveMachineId(actor, body?.machineId),
                    actor: actor.actor,
                    ip
                });
                sendJson(res, 200, { ok: true, ...result });
                return true;
            }

            // 9. POST /api/v1/leases/:accountId/force-release
            const forceReleaseMatch = pathname.match(/^\/api\/v1\/leases\/([^/]+)\/force-release$/);
            if (forceReleaseMatch && method === 'POST') {
                if (!hasScope(actor, VAULT_SCOPES.LEASES_FORCE_RELEASE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.LEASES_FORCE_RELEASE);
                }
                const accountIdOrEmail = safeDecodeParam(forceReleaseMatch[1]);
                const body = await readJsonBody(req);
                const result = await vaultStore.forceReleaseLease({
                    accountIdOrEmail,
                    reason: body?.reason,
                    actor: actor.actor,
                    ip
                });
                safeAudit(auditLog, {
                    userId: actor.userId || null,
                    username: actor.actor,
                    ip,
                    action: 'vault.lease_force_release',
                    target: accountIdOrEmail,
                    detail: {
                        reason: body?.reason ? safeRedact(String(body.reason).slice(0, 200)) : null,
                        fencingToken: result?.fencingToken ?? null
                    }
                });
                sendJson(res, 200, { ok: true, ...result });
                return true;
            }

            // 9b. POST /api/v1/resources/acquire
            if (pathname === '/api/v1/resources/acquire' && method === 'POST') {
                if (!hasScope(actor, VAULT_SCOPES.LEASES_ACQUIRE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.LEASES_ACQUIRE);
                }
                const body = await readJsonBody(req);
                const result = await vaultStore.acquireResourceLeases({
                    keys: body?.keys,
                    ttlSec: body?.ttlSec,
                    holderMachineId: resolveMachineId(actor, body?.holderMachineId ?? body?.machineId),
                    holderHostname: body?.holderHostname ?? body?.hostname,
                    holderPid: body?.holderPid ?? body?.pid,
                    holderActor: body?.holderActor ?? actor.actor,
                    meta: body?.meta,
                    ip
                });
                sendJson(res, 200, { ok: true, ...result });
                return true;
            }

            // 9c. POST /api/v1/resources/heartbeat
            if (pathname === '/api/v1/resources/heartbeat' && method === 'POST') {
                if (!hasScope(actor, VAULT_SCOPES.LEASES_ACQUIRE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.LEASES_ACQUIRE);
                }
                const body = await readJsonBody(req);
                const result = await vaultStore.heartbeatResourceLeases({
                    leases: body?.leases,
                    ttlSec: body?.ttlSec,
                    holderMachineId: resolveMachineId(actor, body?.holderMachineId ?? body?.machineId)
                });
                sendJson(res, 200, { ok: true, ...result });
                return true;
            }

            // 9d. POST /api/v1/resources/release
            if (pathname === '/api/v1/resources/release' && method === 'POST') {
                if (!hasScope(actor, VAULT_SCOPES.LEASES_ACQUIRE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.LEASES_ACQUIRE);
                }
                const body = await readJsonBody(req);
                const result = await vaultStore.releaseResourceLeases({
                    leases: body?.leases,
                    holderMachineId: resolveMachineId(actor, body?.holderMachineId ?? body?.machineId),
                    holderActor: actor.actor,
                    ip
                });
                sendJson(res, 200, { ok: true, ...result });
                return true;
            }

            // 10 & 11. GET/POST/PUT /api/v1/devices/:deviceId/bundle
            const deviceBundleMatch = pathname.match(/^\/api\/v1\/devices\/([^/]+)\/bundle$/);
            if (deviceBundleMatch && method === 'GET') {
                if (!hasScope(actor, VAULT_SCOPES.DEVICES_PULL)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.DEVICES_PULL);
                }
                const deviceId = safeDecodeParam(deviceBundleMatch[1]);
                const accountIdOrEmail = reqUrl.searchParams.get('accountIdOrEmail')
                    || reqUrl.searchParams.get('accountId')
                    || reqUrl.searchParams.get('email')
                    || undefined;
                const rawIfNoneMatch = String(req.headers['if-none-match'] || '').trim() || undefined;
                const result = await vaultStore.pullDeviceBundle({
                    accountIdOrEmail,
                    deviceId,
                    ifNoneMatch: rawIfNoneMatch,
                    machineId: actor.machineId,
                    actor: actor.actor,
                    ip
                });
                if (result?.notModified === true) {
                    const headers = {
                        'Cache-Control': 'no-store',
                        'X-Content-Type-Options': 'nosniff',
                        'X-Frame-Options': 'SAMEORIGIN',
                        'Referrer-Policy': 'no-referrer'
                    };
                    if (result.etag) {
                        headers.ETag = result.etag;
                    }
                    res.writeHead(304, headers);
                    res.end();
                    return true;
                }
                const extraHeaders = {
                    'Cache-Control': 'no-store'
                };
                if (result?.etag) {
                    extraHeaders.ETag = result.etag;
                }
                sendJson(res, 200, { ok: true, ...result }, extraHeaders);
                return true;
            }

            if (deviceBundleMatch && (method === 'POST' || method === 'PUT')) {
                if (!hasScope(actor, VAULT_SCOPES.DEVICES_PUSH)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.DEVICES_PUSH);
                }
                const deviceId = safeDecodeParam(deviceBundleMatch[1]);
                const body = await readJsonBody(req, 16 * 1024 * 1024);
                const wantForceOverwrite = Boolean(body?.forceOverwrite);
                if (wantForceOverwrite && !hasAnyScope(actor, [VAULT_SCOPES.LEASES_FORCE_RELEASE, VAULT_SCOPES.TOKENS_MANAGE])) {
                    return sendForbiddenScope(
                        req,
                        res,
                        ip,
                        actor,
                        pathname,
                        `${VAULT_SCOPES.LEASES_FORCE_RELEASE} or ${VAULT_SCOPES.TOKENS_MANAGE}`
                    );
                }
                const result = await vaultStore.pushDeviceBundle({
                    accountIdOrEmail: body?.accountIdOrEmail ?? body?.accountId ?? body?.email,
                    deviceId,
                    profileSpec: body?.profileSpec,
                    storageState: body?.storageState,
                    goodStorageState: body?.goodStorageState,
                    storageMode: body?.storageMode,
                    leaseToken: body?.leaseToken,
                    fencingToken: body?.fencingToken,
                    baseRevision: body?.baseRevision,
                    forceOverwrite: wantForceOverwrite,
                    allowIdentityMigration: Boolean(body?.allowIdentityMigration),
                    identitySha256: body?.identitySha256,
                    camoufoxVersion: body?.camoufoxVersion,
                    rejectOnGoodDowngrade: Boolean(body?.rejectOnGoodDowngrade),
                    machineId: resolveMachineId(actor, body?.machineId),
                    actor: actor.actor,
                    ip
                });
                sendJson(res, 200, { ok: true, ...result });
                return true;
            }

            // 12. GET /api/v1/admin/machine-tokens
            if (pathname === '/api/v1/admin/machine-tokens' && method === 'GET') {
                if (!hasScope(actor, VAULT_SCOPES.TOKENS_MANAGE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.TOKENS_MANAGE);
                }
                const result = await vaultStore.listMachineTokens();
                if (Array.isArray(result)) {
                    sendJson(res, 200, { ok: true, tokens: result });
                } else {
                    sendJson(res, 200, { ok: true, ...(result || {}) });
                }
                return true;
            }

            // 13. POST /api/v1/admin/machine-tokens
            if (pathname === '/api/v1/admin/machine-tokens' && method === 'POST') {
                if (!hasScope(actor, VAULT_SCOPES.TOKENS_MANAGE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.TOKENS_MANAGE);
                }
                const body = await readJsonBody(req);
                const result = await vaultStore.createMachineToken({
                    name: body?.name,
                    machineId: body?.machineId,
                    scopes: body?.scopes,
                    ownerUserId: body?.ownerUserId ?? actor.userId ?? actor.ownerUserId ?? null,
                    allowedCidrs: body?.allowedCidrs,
                    expiresAt: body?.expiresAt,
                    actor: actor.actor,
                    ip
                });
                safeAudit(auditLog, {
                    userId: actor.userId || null,
                    username: actor.actor,
                    ip,
                    action: 'vault.machine_token_create',
                    target: result?.record?.id || body?.name || null,
                    detail: {
                        name: result?.record?.name || body?.name || null,
                        machineId: result?.record?.machineId || body?.machineId || null,
                        scopes: result?.record?.scopes || body?.scopes || []
                    }
                });
                sendJson(res, 201, { ok: true, ...result }, {
                    'Cache-Control': 'no-store',
                    'Pragma': 'no-cache'
                });
                return true;
            }

            // 14. DELETE /api/v1/admin/machine-tokens/:id
            const revokeTokenMatch = pathname.match(/^\/api\/v1\/admin\/machine-tokens\/([^/]+)$/);
            if (revokeTokenMatch && method === 'DELETE') {
                if (!hasScope(actor, VAULT_SCOPES.TOKENS_MANAGE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.TOKENS_MANAGE);
                }
                const id = safeDecodeParam(revokeTokenMatch[1]);
                const result = await vaultStore.revokeMachineToken(id, {
                    actor: actor.actor,
                    ip
                });
                safeAudit(auditLog, {
                    userId: actor.userId || null,
                    username: actor.actor,
                    ip,
                    action: 'vault.machine_token_revoke',
                    target: id
                });
                if (result && typeof result === 'object') {
                    sendJson(res, 200, { ok: true, ...result });
                } else {
                    sendJson(res, 200, { ok: true, revoked: Boolean(result) });
                }
                return true;
            }

            // 15. GET /api/v1/admin/vault-audit
            if (pathname === '/api/v1/admin/vault-audit' && method === 'GET') {
                if (!hasScope(actor, VAULT_SCOPES.TOKENS_MANAGE)) {
                    return sendForbiddenScope(
                        req,
                        res,
                        ip,
                        actor,
                        pathname,
                        VAULT_SCOPES.TOKENS_MANAGE
                    );
                }
                const rawLimit = reqUrl.searchParams.get('limit');
                const limit = rawLimit ? Number(rawLimit) : 100;
                const action = reqUrl.searchParams.get('action') || undefined;
                const accountId = reqUrl.searchParams.get('accountId') || undefined;
                const result = await vaultStore.listAuditLogs({ limit, action, accountId });
                if (Array.isArray(result)) {
                    sendJson(res, 200, { ok: true, logs: result });
                } else {
                    sendJson(res, 200, { ok: true, ...(result || {}) });
                }
                return true;
            }

            // 16. POST /api/v1/admin/vault-rotate-kek
            if (pathname === '/api/v1/admin/vault-rotate-kek' && method === 'POST') {
                if (!hasScope(actor, VAULT_SCOPES.TOKENS_MANAGE)) {
                    return sendForbiddenScope(req, res, ip, actor, pathname, VAULT_SCOPES.TOKENS_MANAGE);
                }
                const body = await readJsonBody(req);
                const result = await vaultStore.rotateKek({
                    targetKekVersion: body?.targetKekVersion,
                    actor: actor.actor,
                    ip
                });
                safeAudit(auditLog, {
                    userId: actor.userId || null,
                    username: actor.actor,
                    ip,
                    action: 'vault.rotate_kek',
                    target: result?.targetKekVersion !== undefined ? String(result.targetKekVersion) : null,
                    detail: {
                        rewrappedCount: result?.rewrappedCount ?? null,
                        targetKekVersion: result?.targetKekVersion ?? null
                    }
                });
                sendJson(res, 200, { ok: true, ...result });
                return true;
            }

            sendJson(res, 404, {
                error: `Unknown vault endpoint: ${method} ${pathname}`,
                code: VAULT_ERROR_CODES.NOT_FOUND
            });
            return true;
        } catch (err) {
            sendVaultError(res, err);
            return true;
        }
    };
}
