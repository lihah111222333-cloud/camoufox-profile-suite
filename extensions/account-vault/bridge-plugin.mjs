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
    'accounts_set_proxy',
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

const SUPPORTED_ACCOUNT_PROXY_KINDS = new Set(['socks5', 'http', 'https']);

function writeFileAtomic0600(filePath, content) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    try {
        fs.writeFileSync(tmp, content, { mode: 0o600 });
        try { fs.chmodSync(tmp, 0o600); } catch { /* ignore */ }
        fs.renameSync(tmp, filePath);
        try { fs.chmodSync(filePath, 0o600); } catch { /* ignore */ }
    } finally {
        if (fs.existsSync(tmp)) {
            try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
        }
    }
}

function stableAcctIdForEmail(email) {
    const h = crypto.createHash('sha1').update(String(email || '').trim().toLowerCase()).digest('hex').slice(0, 12);
    return `acct-${h}`;
}

function normalizeAccountProxyKind(rawKind) {
    const k = String(rawKind || 'socks5').trim().toLowerCase();
    if (k === 'socks5h' || k === 'socks') return 'socks5';
    return k;
}

function normalizeOptionalHttpUrl(raw, fieldLabel = 'URL') {
    const s = String(raw ?? '').trim();
    if (!s) return '';
    if (/[\r\n\0]/.test(s) || s.length > 2048) {
        const err = new Error(`${fieldLabel} 格式无效`);
        err.status = 400;
        err.code = 'INVALID_PROXY_URL';
        throw err;
    }
    let parsed;
    try {
        parsed = new URL(s);
    } catch {
        const err = new Error(`${fieldLabel} 必须以 http:// 或 https:// 开头`);
        err.status = 400;
        err.code = 'INVALID_PROXY_URL';
        throw err;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        const err = new Error(`${fieldLabel} 必须以 http:// 或 https:// 开头`);
        err.status = 400;
        err.code = 'INVALID_PROXY_URL';
        throw err;
    }
    return s;
}

function cleanExitPlaceholder(val) {
    if (val === null || val === undefined) return null;
    const s = String(val).trim();
    return (!s || s === '-') ? null : s;
}

function classifyPluginExitKind({ sn, ip, existingKind, manual } = {}) {
    if (existingKind === 'phone_tunnel' || existingKind === 'custom_proxy') {
        return existingKind;
    }
    const cleanSn = sn ? String(sn).trim() : '';
    const cleanIp = ip ? String(ip).trim() : '';
    if (!cleanSn && !cleanIp && manual !== true) {
        return 'unbound';
    }
    if (manual === true) {
        return 'custom_proxy';
    }
    if (/scanner\+([A-Z0-9]+)/i.test(cleanSn) || /cnetios\.cc/i.test(cleanSn)) {
        return 'phone_tunnel';
    }
    if (
        /^(?:socks5?h?|https?|custom|manual|proxy)[-:]/i.test(cleanSn) ||
        cleanSn.includes(':') ||
        cleanSn.includes('.')
    ) {
        return 'custom_proxy';
    }
    if (/^[A-Z0-9]{8,20}$/.test(cleanSn)) {
        return 'phone_tunnel';
    }
    if (cleanSn) {
        return 'custom_proxy';
    }
    if (cleanIp) {
        return 'phone_tunnel';
    }
    return 'unbound';
}

function sanitizeAccountListPlaceholders(listed) {
    if (!listed || typeof listed !== 'object' || !Array.isArray(listed.items)) return listed;
    return {
        ...listed,
        items: listed.items.map((item) => {
            if (!item || typeof item !== 'object' || !item.exit || typeof item.exit !== 'object') {
                return item;
            }
            const sn = cleanExitPlaceholder(item.exit.sn);
            const ip = cleanExitPlaceholder(item.exit.ip);
            const org = cleanExitPlaceholder(item.exit.org);
            const city = cleanExitPlaceholder(item.exit.city);
            const country = cleanExitPlaceholder(item.exit.country);
            const kind = classifyPluginExitKind({
                sn,
                ip,
                existingKind: item.exit.kind,
                manual: item.exit.manual
            });
            const isPhoneTunnel = kind === 'phone_tunnel';
            const isCustomProxy = kind === 'custom_proxy';
            if (
                sn === item.exit.sn &&
                ip === item.exit.ip &&
                org === item.exit.org &&
                city === item.exit.city &&
                country === item.exit.country &&
                kind === item.exit.kind &&
                isPhoneTunnel === item.exit.isPhoneTunnel &&
                isCustomProxy === item.exit.isCustomProxy
            ) {
                return item;
            }
            return {
                ...item,
                exit: {
                    ...item.exit,
                    sn,
                    ip,
                    org,
                    city,
                    country,
                    kind,
                    isPhoneTunnel,
                    isCustomProxy
                }
            };
        })
    };
}

function parseProfileProxyObject(px) {
    if (!px || typeof px !== 'object') return null;
    const rotateUrl = String(px.rotateUrl ?? px.rotate_url ?? px.ipRotationUrl ?? '').trim();
    const checkerUrl = String(px.checkerUrl ?? px.checker_url ?? px.ipCheckUrl ?? '').trim();
    let kind = '';
    let host = '';
    let port = 0;
    if (px.server) {
        const m = /^([a-z0-9+.-]+):\/\/(?:([^@/]*?)@)?(\[[^\]]+\]|[^:/\s]+)(?::(\d+))?/i.exec(String(px.server).trim());
        if (!m) return null;
        kind = normalizeAccountProxyKind(m[1] || 'socks5');
        host = String(m[3] || '').replace(/^\[|\]$/g, '').trim();
        port = Number(m[4] || (kind === 'https' ? 443 : 1080));
        let urlUser = '';
        let urlPass = '';
        if (m[2]) {
            const colon = m[2].indexOf(':');
            if (colon >= 0) {
                try { urlUser = decodeURIComponent(m[2].slice(0, colon)); } catch { urlUser = m[2].slice(0, colon); }
                try { urlPass = decodeURIComponent(m[2].slice(colon + 1)); } catch { urlPass = m[2].slice(colon + 1); }
            } else {
                try { urlUser = decodeURIComponent(m[2]); } catch { urlUser = m[2]; }
            }
        }
        return {
            kind,
            host,
            port,
            username: String(px.username ?? urlUser ?? ''),
            password: String(px.password ?? urlPass ?? ''),
            manual: Boolean(px.manual),
            allowDynamicIp: Boolean(px.allowDynamicIp),
            label: px.label ? String(px.label) : '',
            exitSn: px.exitSn ? String(px.exitSn) : '',
            rotateUrl,
            checkerUrl
        };
    }
    if (px.host && px.port) {
        kind = normalizeAccountProxyKind(px.kind || px.type || 'socks5');
        host = String(px.host).replace(/^\[|\]$/g, '').trim();
        port = Number(px.port);
        if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
        return {
            kind,
            host,
            port,
            username: String(px.username || ''),
            password: String(px.password || ''),
            manual: Boolean(px.manual),
            allowDynamicIp: Boolean(px.allowDynamicIp),
            label: px.label ? String(px.label) : '',
            exitSn: px.exitSn ? String(px.exitSn) : '',
            rotateUrl,
            checkerUrl
        };
    }
    return null;
}

function parseProxyLineFallback(rawLine) {
    const line = String(rawLine || '').trim();
    if (!line) return null;
    if (/^[a-z0-9+.-]+:\/\//i.test(line)) {
        return parseProfileProxyObject({ server: line });
    }
    const atIdx = line.lastIndexOf('@');
    if (atIdx > 0) {
        const authPart = line.slice(0, atIdx);
        const hostPart = line.slice(atIdx + 1);
        const hm = /^(\[[^\]]+\]|[^:\s]+):(\d+)$/.exec(hostPart);
        if (hm) {
            const colon = authPart.indexOf(':');
            const username = colon >= 0 ? authPart.slice(0, colon) : authPart;
            const password = colon >= 0 ? authPart.slice(colon + 1) : '';
            return {
                kind: 'socks5',
                host: hm[1].replace(/^\[|\]$/g, ''),
                port: Number(hm[2]),
                username,
                password
            };
        }
    }
    const parts = line.split(':');
    if (parts.length === 2 && /^\d+$/.test(parts[1])) {
        return {
            kind: 'socks5',
            host: parts[0].trim(),
            port: Number(parts[1]),
            username: '',
            password: ''
        };
    }
    if (parts.length >= 4 && /^\d+$/.test(parts[1])) {
        return {
            kind: 'socks5',
            host: parts[0].trim(),
            port: Number(parts[1]),
            username: parts[2],
            password: parts.slice(3).join(':')
        };
    }
    return null;
}

function collectMatchingLocalProfileIds(profilesDir, primaryPid, acctId) {
    const ordered = [];
    const add = (rawId) => {
        const id = String(rawId || '').trim();
        if (!id || id.includes('/') || id.includes('\\') || id === '.' || id === '..') return;
        if (!ordered.includes(id)) ordered.push(id);
    };
    add(primaryPid);
    add(acctId);
    if (profilesDir && acctId) {
        try {
            if (fs.existsSync(profilesDir)) {
                for (const entryName of fs.readdirSync(profilesDir)) {
                    if (!entryName || entryName.startsWith('.')) continue;
                    const pJson = path.join(profilesDir, entryName, 'profile.json');
                    const mJson = path.join(profilesDir, entryName, '.manual-proxy.json');
                    if (entryName === acctId && (fs.existsSync(pJson) || fs.existsSync(mJson))) {
                        add(entryName);
                        continue;
                    }
                    if (!fs.existsSync(pJson)) continue;
                    try {
                        const meta = JSON.parse(fs.readFileSync(pJson, 'utf8'));
                        const title = String(meta?.title || '');
                        const name = String(meta?.name || '');
                        if (entryName === acctId || title === acctId || title.includes(acctId) || name.includes(acctId)) {
                            add(entryName);
                        }
                    } catch { /* ignore */ }
                }
            }
        } catch { /* ignore */ }
    }
    return ordered;
}

function readLocalAccountProxyCandidate(profilesDir, candidateIds) {
    if (!profilesDir) return null;
    for (const rawId of candidateIds) {
        const id = String(rawId || '').trim();
        if (!id || id.includes('/') || id.includes('\\') || id === '.' || id === '..') continue;
        const dir = path.join(profilesDir, id);
        const manualPath = path.join(dir, '.manual-proxy.json');
        const profilePath = path.join(dir, 'profile.json');
        let profParsed = null;
        let manualParsed = null;
        if (fs.existsSync(profilePath)) {
            try {
                const prof = JSON.parse(fs.readFileSync(profilePath, 'utf8'));
                const parsed = parseProfileProxyObject(prof?.proxy);
                if (parsed && parsed.host && parsed.port) {
                    profParsed = parsed;
                }
            } catch { /* ignore */ }
        }
        if (fs.existsSync(manualPath)) {
            try {
                const manualDoc = JSON.parse(fs.readFileSync(manualPath, 'utf8'));
                const parsed = parseProfileProxyObject(manualDoc?.proxy || manualDoc);
                if (parsed && parsed.host && parsed.port) {
                    manualParsed = parsed;
                }
            } catch { /* ignore */ }
        }
        if (profParsed) {
            if (
                manualParsed &&
                manualParsed.manual &&
                !profParsed.manual &&
                /scanner\+([A-Z0-9]+)/i.test(String(profParsed.username || ''))
            ) {
                return { source: 'local_manual', deviceId: id, proxy: manualParsed };
            }
            if (
                manualParsed &&
                profParsed.host === manualParsed.host &&
                Number(profParsed.port) === Number(manualParsed.port)
            ) {
                return {
                    source: 'local_profile',
                    deviceId: id,
                    proxy: {
                        ...manualParsed,
                        ...profParsed,
                        manual: Boolean(profParsed.manual || manualParsed.manual),
                        allowDynamicIp: Boolean(profParsed.allowDynamicIp || manualParsed.allowDynamicIp),
                        label: profParsed.label || manualParsed.label || '',
                        exitSn: profParsed.exitSn || manualParsed.exitSn || '',
                        rotateUrl: profParsed.rotateUrl || manualParsed.rotateUrl || '',
                        checkerUrl: profParsed.checkerUrl || manualParsed.checkerUrl || ''
                    }
                };
            }
            return { source: 'local_profile', deviceId: id, proxy: profParsed };
        }
        if (manualParsed) {
            return { source: 'local_manual', deviceId: id, proxy: manualParsed };
        }
    }
    return null;
}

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
                const listed = await store.listAccounts({
                    query: params?.query || '',
                    filter: params?.filter || 'all',
                    forceRefresh: Boolean(params?.forceRefresh),
                    activeJobsByEmail: runner.getActiveJobsMap()
                });
                return sanitizeAccountListPlaceholders(listed);
            });

            registry.register('accounts_profile_proxy', async (params = {}, reqCtx = {}) => {
                const email = String(params?.email || '').trim().toLowerCase();
                if (!email) throw createPluginError(ctx, 400, 'email required');
                const profilesDir = resolveProfilesDir(reqCtx);
                const store = ctx.getAccountManagerStore();
                const storeMode = typeof store?.getMode === 'function'
                    ? store.getMode()
                    : (typeof ctx.getAccountStoreMode === 'function' ? ctx.getAccountStoreMode() : 'local');
                const listed = await store.listAccounts({ query: '', filter: 'all', forceRefresh: false });
                const items = Array.isArray(listed?.items) ? listed.items : [];
                const hit = items.find((it) => String(it.email || '').toLowerCase() === email);
                if (!hit) return { ok: false, error: '未找到该账号记录' };
                const pid = hit?.device?.primaryNativeProfileId || '';
                const acctId = hit?.acctId || stableAcctIdForEmail(email);
                const candidateIds = collectMatchingLocalProfileIds(profilesDir, pid, acctId);
                const localHit = readLocalAccountProxyCandidate(profilesDir, candidateIds);
                let resolved = localHit?.proxy || null;
                let source = localHit?.source || null;

                if (!resolved && storeMode === 'server') {
                    const client = typeof ctx.getAccountVaultClient === 'function' ? ctx.getAccountVaultClient() : null;
                    if (client && typeof client.isConfigured === 'function' && client.isConfigured() && typeof client.pullDeviceBundle === 'function') {
                        const vaultIds = [...new Set([pid, acctId].filter(Boolean))];
                        for (const vaultDeviceId of vaultIds) {
                            try {
                                const bundle = await client.pullDeviceBundle(vaultDeviceId, { accountIdOrEmail: hit.id || email });
                                const vaultParsed = parseProfileProxyObject(bundle?.profileSpec?.proxy);
                                if (vaultParsed && vaultParsed.host && vaultParsed.port) {
                                    resolved = vaultParsed;
                                    source = 'vault_device';
                                    break;
                                }
                            } catch { /* fall through */ }
                        }
                    }
                }

                if (!resolved) {
                    if (!pid) return { ok: false, error: '未找到该账号的本地档案（profile）' };
                    return { ok: false, error: '该账号档案里没有代理配置' };
                }
                const isPhoneTunnel = Boolean(
                    !resolved.manual &&
                    (/scanner\+([A-Z0-9]+)/i.test(String(resolved.username || '')) ||
                        /cnetios\.cc/i.test(String(resolved.host || '')))
                );
                return {
                    ok: true,
                    source,
                    proxy: {
                        kind: resolved.kind || 'socks5',
                        host: resolved.host,
                        port: Number(resolved.port || 1080),
                        username: String(resolved.username || ''),
                        password: String(resolved.password || ''),
                        isPhoneTunnel,
                        ...(resolved.manual ? { manual: true } : {}),
                        ...(resolved.allowDynamicIp ? { allowDynamicIp: true } : {}),
                        ...(resolved.label ? { label: resolved.label } : {}),
                        ...(resolved.rotateUrl ? { rotateUrl: resolved.rotateUrl } : {}),
                        ...(resolved.checkerUrl ? { checkerUrl: resolved.checkerUrl } : {})
                    }
                };
            });

            registry.register('accounts_set_proxy', async (params = {}, reqCtx = {}) => {
                assertAdmin('accounts_set_proxy');
                const email = String(params?.email || '').trim().toLowerCase();
                if (!email || !email.includes('@')) {
                    throw createPluginError(ctx, 400, '缺少有效的账号邮箱', 'INVALID_EMAIL');
                }

                const store = ctx.getAccountManagerStore();
                const runner = ctx.getAccountOpsRunner();
                const profilesDir = resolveProfilesDir(reqCtx);
                const storeMode = typeof store.getMode === 'function'
                    ? store.getMode()
                    : (typeof ctx.getAccountStoreMode === 'function' ? ctx.getAccountStoreMode() : 'local');
                const paths = typeof store.getResolvedPaths === 'function' ? store.getResolvedPaths() : { configured: false };

                if (storeMode !== 'server' && !paths?.configured) {
                    throw createPluginError(ctx, 400, paths?.guide || '尚未配置 farm 数据目录', 'FARM_STATE_DIR_NOT_FOUND');
                }

                const isClearManualMode = String(params?.mode || '').trim().toLowerCase() === 'clear_manual';
                const hasProxyInput = Boolean(
                    (params?.proxyLine && String(params.proxyLine).trim()) ||
                    (params?.proxy && typeof params.proxy === 'object' && (params.proxy.host || params.proxy.server)) ||
                    params?.host
                );

                // Parse proxy from structured object or pasted proxyLine (optional only when mode === 'clear_manual')
                let parsedInput = null;
                let kind = 'socks5';
                let host = '';
                let port = 0;
                let username = '';
                let password = '';
                let rotateUrl = '';
                let checkerUrl = '';
                const rawPx = (params?.proxy && typeof params.proxy === 'object') ? params.proxy : (params || {});
                const customLabel = String(params?.label ?? rawPx.label ?? '').trim().slice(0, 80);
                const allowDynamicIp = Boolean(params?.allowDynamicIp ?? rawPx.allowDynamicIp);
                const tunnelSnParam = String(params?.tunnelSn || '').trim().slice(0, 80);
                const requireReachable = isClearManualMode && !hasProxyInput
                    ? false
                    : (params?.requireReachable !== false);

                if (!isClearManualMode || hasProxyInput) {
                    if (params?.proxyLine && String(params.proxyLine).trim()) {
                        const rawLine = String(params.proxyLine).trim();
                        if (typeof ctx.parseSingleProxyLine === 'function') {
                            parsedInput = ctx.parseSingleProxyLine(rawLine);
                        }
                        if (!parsedInput) {
                            parsedInput = parseProxyLineFallback(rawLine);
                        }
                        if (!parsedInput) {
                            throw createPluginError(ctx, 400, '无法解析代理字符串，请使用 host:port:user:pass 或 socks5://user:pass@host:port 格式', 'INVALID_PROXY');
                        }
                    }
                    const effectivePx = (params?.proxy && typeof params.proxy === 'object') ? params.proxy : (parsedInput || params || {});
                    const fromServerObj = effectivePx.server && !effectivePx.host
                        ? parseProfileProxyObject(effectivePx)
                        : null;
                    kind = normalizeAccountProxyKind(effectivePx.kind || effectivePx.type || fromServerObj?.kind || parsedInput?.kind || 'socks5');
                    if (!SUPPORTED_ACCOUNT_PROXY_KINDS.has(kind)) {
                        throw createPluginError(ctx, 400, `账号代理仅支持 socks5 / http / https 协议（当前：${kind || '未知'}）`, 'INVALID_PROXY_KIND');
                    }
                    host = String(effectivePx.host ?? fromServerObj?.host ?? parsedInput?.host ?? '').trim().replace(/^\[|\]$/g, '');
                    port = Number(effectivePx.port ?? fromServerObj?.port ?? parsedInput?.port ?? 0);
                    if (!host || /[\s/@\\]/.test(host) || [...host].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f)) {
                        throw createPluginError(ctx, 400, '请填写有效的代理主机地址（Host / IP）', 'INVALID_PROXY_HOST');
                    }
                    if (!Number.isInteger(port) || port < 1 || port > 65535) {
                        throw createPluginError(ctx, 400, '请填写有效的代理端口（1 - 65535）', 'INVALID_PROXY_PORT');
                    }
                    username = String(effectivePx.username ?? fromServerObj?.username ?? parsedInput?.username ?? '').trim();
                    password = String(effectivePx.password ?? fromServerObj?.password ?? parsedInput?.password ?? '');
                    try {
                        rotateUrl = normalizeOptionalHttpUrl(
                            params?.rotateUrl ?? params?.rotate_url ?? effectivePx.rotateUrl ?? effectivePx.rotate_url ?? effectivePx.ipRotationUrl ?? '',
                            'IP 轮换链接'
                        );
                        checkerUrl = normalizeOptionalHttpUrl(
                            params?.checkerUrl ?? params?.checker_url ?? effectivePx.checkerUrl ?? effectivePx.checker_url ?? effectivePx.ipCheckUrl ?? '',
                            '检测接口 URL'
                        );
                    } catch (urlErr) {
                        throw createPluginError(ctx, urlErr.status || 400, urlErr.message, urlErr.code || 'INVALID_PROXY_URL');
                    }
                }

                const activeJobsMap = typeof runner?.getActiveJobsMap === 'function' ? runner.getActiveJobsMap() : new Map();
                if (activeJobsMap instanceof Map && activeJobsMap.has(email)) {
                    throw createPluginError(
                        ctx,
                        409,
                        '该账号当前正在运行浏览器任务，请先优雅停止浏览器并保存登录态后再修改代理',
                        'ACCOUNT_BROWSER_ALREADY_RUNNING'
                    );
                }

                const listed = await store.listAccounts({
                    query: '',
                    filter: 'all',
                    forceRefresh: true,
                    activeJobsByEmail: activeJobsMap
                });
                const items = Array.isArray(listed?.items) ? listed.items : [];
                const hit = items.find((it) => String(it.email || '').toLowerCase() === email);
                if (!hit) {
                    throw createPluginError(ctx, 404, `未找到账号记录：${email}`, 'ACCOUNT_NOT_FOUND');
                }
                if (storeMode === 'server' && listed?.offline) {
                    throw createPluginError(ctx, 503, '当前服务端 Vault 处于离线只读模式，无法修改账号代理', 'VAULT_OFFLINE_READONLY');
                }

                const isLocalActive = hit?.device?.localLeaseStatus !== undefined
                    ? hit.device.localLeaseStatus === 'active'
                    : hit?.device?.leaseStatus === 'active';
                const isRemoteActive = hit?.remoteLease?.status === 'active';
                if (isLocalActive || isRemoteActive) {
                    throw createPluginError(
                        ctx,
                        409,
                        isRemoteActive
                            ? `该账号当前正由 ${hit.remoteLease?.holderHostname || hit.remoteLease?.holderMachineId || '远端主机'} 持有活跃租约，请先停止或释放后再修改代理`
                            : '该账号本地浏览器正在运行中，请先优雅停止浏览器并保存登录态后再修改代理',
                        'ACCOUNT_BROWSER_ALREADY_RUNNING'
                    );
                }

                const acctId = hit.acctId || stableAcctIdForEmail(email);
                const primaryPid = hit?.device?.primaryNativeProfileId || '';
                const matchingLocalIds = collectMatchingLocalProfileIds(profilesDir, primaryPid, acctId);

                // Optionally preserve existing password if editing same host:port without re-typing password
                if (hasProxyInput && params?.keepExistingPassword === true && !password) {
                    const existingLocal = readLocalAccountProxyCandidate(profilesDir, matchingLocalIds);
                    if (existingLocal?.proxy && existingLocal.proxy.host === host && Number(existingLocal.proxy.port) === port) {
                        password = existingLocal.proxy.password || '';
                    }
                }

                // Determine exit geo via pre-probed UI payload and/or live backend probe
                const uiProbed = (params?.probed && typeof params.probed === 'object') ? params.probed : null;
                let probedGeo = uiProbed && uiProbed.ip
                    ? {
                        ip: String(uiProbed.ip).trim(),
                        country: uiProbed.country ? String(uiProbed.country).trim().toUpperCase() : '',
                        city: uiProbed.city ? String(uiProbed.city).trim() : '',
                        region: uiProbed.region ? String(uiProbed.region).trim() : '',
                        org: uiProbed.org ? String(uiProbed.org).trim() : '',
                        timezone: uiProbed.timezone ? String(uiProbed.timezone).trim() : ''
                    }
                    : null;

                const wantLiveProbe = hasProxyInput && params?.skipProbe !== true && (!probedGeo?.ip || params?.forceProbe === true);
                if (wantLiveProbe && typeof ctx.probeExitThroughProxy === 'function') {
                    try {
                        const live = checkerUrl
                            ? await ctx.probeExitThroughProxy(
                                { kind, host, port, username: username || null, password: password || null },
                                8,
                                { checkerUrl }
                            )
                            : await ctx.probeExitThroughProxy(
                                { kind, host, port, username: username || null, password: password || null },
                                8
                            );
                        if (live && live.ip) {
                            probedGeo = {
                                ip: String(live.ip).trim(),
                                country: String(live.country || probedGeo?.country || '').trim().toUpperCase(),
                                city: String(live.city || probedGeo?.city || '').trim(),
                                region: String(live.region || probedGeo?.region || '').trim(),
                                org: String(live.org || probedGeo?.org || '').trim(),
                                timezone: String(live.timezone || probedGeo?.timezone || '').trim()
                            };
                        }
                    } catch { /* handled by requireReachable check below */ }
                }

                if (requireReachable && !probedGeo?.ip) {
                    throw createPluginError(
                        ctx,
                        422,
                        '无法通过该代理连接公网获取出口 IP，请检查协议、地址端口与账密（如确认离线保存，可取消勾选「保存前验证代理连通性」）',
                        'PROXY_UNREACHABLE'
                    );
                }

                const scannerMatch = /scanner\+([A-Z0-9]+)/i.exec(username);
                const scannerSn = scannerMatch ? scannerMatch[1] : '';
                const isTunnel = Boolean(
                    isClearManualMode ||
                    params?.source === 'tunnel' ||
                    (params?.source !== 'manual' && !customLabel && scannerSn)
                );
                const isManualCustom = !isTunnel;

                // Ensure old phone-tunnel scanner+<SN> username never lingers when explicitly saving a manual proxy
                if (isManualCustom && scannerSn) {
                    username = '';
                }

                const exitIp = probedGeo?.ip || '';
                const exitCountry = probedGeo?.country || '';
                const exitCity = probedGeo?.city || '';
                const exitRegion = probedGeo?.region || '';
                const exitOrg = probedGeo?.org || '';
                const clearOnlyWithoutProxy = isClearManualMode && !hasProxyInput;
                const exitSn = clearOnlyWithoutProxy
                    ? (tunnelSnParam || hit?.exit?.sn || '')
                    : (isTunnel
                        ? (tunnelSnParam || scannerSn || `${kind}-${host}:${port}`)
                        : (customLabel || tunnelSnParam || (exitIp ? `${kind}-${exitIp}` : `${kind}-${host}:${port}`)));

                if (clearOnlyWithoutProxy && !exitSn) {
                    throw createPluginError(ctx, 400, '切换回手机隧道模式时请指定有效的隧道 SN 或代理入口', 'INVALID_TUNNEL_SN');
                }

                const hostPort = hasProxyInput
                    ? (host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`)
                    : '';
                const profileProxyPayload = clearOnlyWithoutProxy
                    ? null
                    : {
                        server: `${kind}://${hostPort}`,
                        ...(username ? { username } : {}),
                        ...(password ? { password } : {}),
                        ...(isManualCustom ? { manual: true } : {}),
                        ...(isManualCustom && allowDynamicIp ? { allowDynamicIp: true } : {}),
                        ...(isManualCustom && customLabel ? { label: customLabel } : {}),
                        ...(isManualCustom && rotateUrl ? { rotateUrl } : {}),
                        ...(isManualCustom && checkerUrl ? { checkerUrl } : {}),
                        exitSn
                    };

                const sanitizeClearedManualProxyObj = (existingPx) => {
                    if (!existingPx || typeof existingPx !== 'object') return undefined;
                    if (/scanner\+([A-Z0-9]+)/i.test(String(existingPx.username || ''))) {
                        const nextPx = { ...existingPx };
                        delete nextPx.manual;
                        delete nextPx.allowDynamicIp;
                        delete nextPx.label;
                        delete nextPx.rotateUrl;
                        delete nextPx.rotate_url;
                        delete nextPx.checkerUrl;
                        delete nextPx.checker_url;
                        if (exitSn) nextPx.exitSn = exitSn;
                        return nextPx;
                    }
                    return undefined;
                };

                const prevExitSn = String(hit?.exit?.sn || '').trim();
                const prevExitIp = cleanExitPlaceholder(hit?.exit?.ip) || '';
                const prevExitOrg = cleanExitPlaceholder(hit?.exit?.org) || '';
                const prevExitCity = cleanExitPlaceholder(hit?.exit?.city) || '';
                const prevExitCountry = cleanExitPlaceholder(hit?.exit?.country) || '';
                const isSameProbedExitIp = Boolean(exitIp && prevExitIp && exitIp === prevExitIp);

                const nowIso = new Date().toISOString();
                const noteText = String(params?.note || '').trim().slice(0, 200)
                    || (isTunnel
                        ? `账号管理手动切换出口隧道 → ${exitSn}`
                        : `账号管理手动设置自定义代理 (${kind}://${hostPort})`);

                let vaultDeviceUpdated = false;
                if (storeMode === 'server') {
                    const client = typeof ctx.getAccountVaultClient === 'function' ? ctx.getAccountVaultClient() : null;
                    if (!client || typeof client.isConfigured !== 'function' || !client.isConfigured()) {
                        throw createPluginError(ctx, 400, '尚未配置 Account Vault 服务端', 'vault_not_configured');
                    }
                    const accountRef = hit.id || email;
                    const candidateDeviceId = primaryPid || acctId;
                    const leaseToken = crypto.randomBytes(24).toString('hex');
                    let acquired = null;
                    try {
                        acquired = await client.acquireLease({
                            accountIdOrEmail: accountRef,
                            deviceId: candidateDeviceId,
                            machineId: client.machineId,
                            hostname: os.hostname(),
                            pid: process.pid,
                            ttlSec: 60,
                            leaseToken
                        });
                    } catch (leaseErr) {
                        const errBody = leaseErr?.holder !== undefined ? { holder: leaseErr.holder } : null;
                        throw createPluginError(
                            ctx,
                            typeof leaseErr?.status === 'number' ? leaseErr.status : 409,
                            safeRedact(ctx, leaseErr?.message || '获取账号修改锁失败，可能正被其他机器使用'),
                            leaseErr?.code || 'vault_lease_conflict',
                            errBody
                        );
                    }

                    const effectiveLeaseAccountId = acquired?.accountId || accountRef;
                    const effectiveDeviceId = acquired?.deviceId || candidateDeviceId;
                    try {
                        let pulledBundle = null;
                        try {
                            pulledBundle = await client.pullDeviceBundle(effectiveDeviceId, {
                                accountIdOrEmail: effectiveLeaseAccountId
                            });
                        } catch (pullErr) {
                            const status = Number(pullErr?.status ?? pullErr?.statusCode ?? 0);
                            if (status !== 404 && pullErr?.code !== 'vault_not_found') {
                                throw pullErr;
                            }
                            pulledBundle = null;
                        }

                        if (pulledBundle && pulledBundle.profileSpec && typeof pulledBundle.profileSpec === 'object') {
                            const updatedSpec = JSON.parse(JSON.stringify(pulledBundle.profileSpec));
                            if (clearOnlyWithoutProxy) {
                                const cleanedPx = sanitizeClearedManualProxyObj(updatedSpec.proxy);
                                if (cleanedPx) updatedSpec.proxy = cleanedPx;
                                else delete updatedSpec.proxy;
                            } else {
                                updatedSpec.proxy = profileProxyPayload;
                            }
                            const pushRes = await client.pushDeviceBundle(effectiveDeviceId, {
                                accountIdOrEmail: effectiveLeaseAccountId,
                                profileSpec: updatedSpec,
                                storageState: pulledBundle.storageState ?? null,
                                goodStorageState: pulledBundle.goodStorageState ?? null,
                                storageMode: 'snapshot',
                                baseRevision: pulledBundle.revision,
                                leaseToken: acquired?.leaseToken || leaseToken,
                                fencingToken: acquired?.fencingToken,
                                machineId: client.machineId
                            });
                            vaultDeviceUpdated = true;
                            if (profilesDir && typeof ctx.materializeDeviceBundle === 'function') {
                                try {
                                    ctx.materializeDeviceBundle({
                                        profilesDir,
                                        deviceId: effectiveDeviceId,
                                        bundle: {
                                            ...pulledBundle,
                                            profileSpec: updatedSpec,
                                            revision: pushRes?.revision ?? pulledBundle.revision,
                                            etag: pushRes?.etag ?? null,
                                            specSha256: pushRes?.specSha256 ?? null,
                                            identitySha256: pushRes?.identitySha256 ?? pulledBundle.identitySha256 ?? null
                                        },
                                        forceOverwriteLocal: true
                                    });
                                } catch { /* local cache materialization is best-effort */ }
                            }
                        } else if (profilesDir && fs.existsSync(path.join(profilesDir, effectiveDeviceId, 'profile.json')) && typeof ctx.packLocalDeviceForUpload === 'function') {
                            const localProfilePath = path.join(profilesDir, effectiveDeviceId, 'profile.json');
                            const localProf = JSON.parse(fs.readFileSync(localProfilePath, 'utf8'));
                            if (clearOnlyWithoutProxy) {
                                const cleanedPx = sanitizeClearedManualProxyObj(localProf.proxy);
                                if (cleanedPx) localProf.proxy = cleanedPx;
                                else delete localProf.proxy;
                            } else {
                                localProf.proxy = profileProxyPayload;
                            }
                            writeFileAtomic0600(localProfilePath, `${JSON.stringify(localProf, null, 2)}\n`);
                            const packed = ctx.packLocalDeviceForUpload(path.join(profilesDir, effectiveDeviceId));
                            if (packed?.profileSpec) {
                                await client.pushDeviceBundle(effectiveDeviceId, {
                                    accountIdOrEmail: effectiveLeaseAccountId,
                                    profileSpec: packed.profileSpec,
                                    storageState: packed.storageState ?? null,
                                    goodStorageState: packed.goodStorageState ?? null,
                                    storageMode: 'snapshot',
                                    leaseToken: acquired?.leaseToken || leaseToken,
                                    fencingToken: acquired?.fencingToken,
                                    machineId: client.machineId
                                });
                                vaultDeviceUpdated = true;
                            }
                        }

                        // vaultStore.ingestAccount uses pickNonEmptyString(patch.exitOrg, account.exit_org).
                        // When switching away from a previous exit (or offline save) without org/city/ip/country,
                        // pass '-' when a previous non-empty value existed so stale phone tunnel ISP/city never lingers!
                        const vaultPatchExitIp = exitIp || (!isSameProbedExitIp && prevExitIp ? '-' : undefined);
                        const vaultPatchExitOrg = exitOrg || (!isSameProbedExitIp && prevExitOrg ? '-' : undefined);
                        const vaultPatchExitCity = exitCity || (!isSameProbedExitIp && prevExitCity ? '-' : undefined);
                        const vaultPatchExitCountry = exitCountry || (!isSameProbedExitIp && prevExitCountry ? '-' : undefined);

                        await client.ingestAccount({
                            email,
                            acctId,
                            accountPatch: {
                                lastEvent: 'exit-rebind',
                                exitSn,
                                ...(vaultPatchExitIp ? { exitIp: vaultPatchExitIp } : {}),
                                ...(vaultPatchExitOrg ? { exitOrg: vaultPatchExitOrg } : {}),
                                ...(vaultPatchExitCity ? { exitCity: vaultPatchExitCity } : {}),
                                ...(vaultPatchExitCountry ? { exitCountry: vaultPatchExitCountry } : {}),
                                tunnelLost: false,
                                lastCheckedAt: nowIso
                            },
                            event: {
                                eventType: 'exit-rebind',
                                occurredAt: nowIso,
                                payload: {
                                    exit: exitSn,
                                    exitIp,
                                    exitOrg,
                                    exitCity,
                                    exitRegion,
                                    exitCountry,
                                    prevExit: prevExitSn,
                                    prevIp: prevExitIp,
                                    prevOrg: prevExitOrg,
                                    prevCity: prevExitCity,
                                    manual: isManualCustom,
                                    ...(hasProxyInput ? {
                                        proxyKind: kind,
                                        proxyHost: host,
                                        proxyPort: port
                                    } : {}),
                                    allowDynamicIp: isManualCustom ? allowDynamicIp : false,
                                    note: noteText
                                }
                            }
                        });
                    } finally {
                        if (acquired && typeof client.releaseLease === 'function') {
                            await client.releaseLease(effectiveLeaseAccountId, {
                                leaseToken: acquired.leaseToken || leaseToken,
                                fencingToken: acquired.fencingToken,
                                machineId: client.machineId
                            }).catch(() => {});
                        }
                    }
                }

                // Update local profile.json / .manual-proxy.json across ALL matching profile dirs so open-account.mjs & QR work immediately
                let localProfileUpdated = false;
                if (profilesDir) {
                    const targetIds = collectMatchingLocalProfileIds(profilesDir, primaryPid, acctId);
                    for (const id of targetIds) {
                        if (!id || id.includes('/') || id.includes('\\') || id === '.' || id === '..') continue;
                        const devDir = path.join(profilesDir, id);
                        const pJson = path.join(devDir, 'profile.json');
                        const manualPath = path.join(devDir, '.manual-proxy.json');
                        const hasPJson = fs.existsSync(pJson);
                        if (hasPJson) {
                            try {
                                const meta = JSON.parse(fs.readFileSync(pJson, 'utf8'));
                                if (clearOnlyWithoutProxy) {
                                    const cleanedPx = sanitizeClearedManualProxyObj(meta.proxy);
                                    if (cleanedPx) meta.proxy = cleanedPx;
                                    else delete meta.proxy;
                                } else {
                                    meta.proxy = profileProxyPayload;
                                }
                                writeFileAtomic0600(pJson, `${JSON.stringify(meta, null, 2)}\n`);
                                localProfileUpdated = true;
                            } catch { /* ignore */ }
                        }
                        if (isManualCustom && profileProxyPayload) {
                            try {
                                writeFileAtomic0600(
                                    manualPath,
                                    `${JSON.stringify({
                                        email,
                                        acctId,
                                        updatedAt: nowIso,
                                        proxy: profileProxyPayload,
                                        exit: {
                                            sn: exitSn,
                                            ip: exitIp || null,
                                            org: exitOrg || null,
                                            city: exitCity || null,
                                            region: exitRegion || null,
                                            country: exitCountry || null
                                        }
                                    }, null, 2)}\n`
                                );
                                localProfileUpdated = true;
                            } catch { /* ignore */ }
                        } else if (!isManualCustom && fs.existsSync(manualPath)) {
                            try {
                                fs.rmSync(manualPath, { force: true });
                                localProfileUpdated = true;
                            } catch { /* ignore */ }
                        }
                    }
                }

                // Update local farm state files when in local mode (or mirror best-effort if local state dir is configured)
                if (paths?.configured && paths?.farmStateDir) {
                    const ledgerFile = path.join(paths.farmStateDir, 'accounts-qr.jsonl');
                    const tokensFile = path.join(paths.farmStateDir, 'antigravity-tokens.jsonl');
                    const lostFile = path.join(paths.farmStateDir, 'tunnel-lost.json');
                    const shouldWriteLocalLedger = storeMode !== 'server' || fs.existsSync(ledgerFile);
                    if (shouldWriteLocalLedger) {
                        try {
                            fs.mkdirSync(paths.farmStateDir, { recursive: true, mode: 0o700 });
                            const ledgerRow = {
                                ts: nowIso,
                                email,
                                event: 'exit-rebind',
                                exit: exitSn,
                                exitIp,
                                exitOrg,
                                exitCity,
                                exitRegion,
                                exitCountry,
                                prevExit: prevExitSn,
                                prevIp: prevExitIp,
                                prevOrg: prevExitOrg,
                                prevCity: prevExitCity,
                                manual: isManualCustom,
                                allowDynamicIp: isManualCustom ? allowDynamicIp : false,
                                note: noteText
                            };
                            fs.appendFileSync(ledgerFile, `${JSON.stringify(ledgerRow)}\n`, { mode: 0o600 });
                            try { fs.chmodSync(ledgerFile, 0o600); } catch { /* ignore */ }
                        } catch (ledgerErr) {
                            if (storeMode !== 'server') {
                                throw createPluginError(ctx, 500, `写入本地账本失败：${ledgerErr?.message || ledgerErr}`, 'LEDGER_WRITE_FAILED');
                            }
                        }

                        // Sync latest Antigravity token exit field (AGENTS.md §9)
                        try {
                            if (fs.existsSync(tokensFile)) {
                                const lines = fs.readFileSync(tokensFile, 'utf8').split(/\r?\n/);
                                let lastIdx = -1;
                                for (let i = 0; i < lines.length; i += 1) {
                                    if (!lines[i].trim()) continue;
                                    try {
                                        const parsed = JSON.parse(lines[i]);
                                        if (parsed && String(parsed.email || '').trim().toLowerCase() === email) {
                                            lastIdx = i;
                                        }
                                    } catch { /* skip */ }
                                }
                                if (lastIdx >= 0) {
                                    const parsed = JSON.parse(lines[lastIdx]);
                                    parsed.exit = exitSn;
                                    lines[lastIdx] = JSON.stringify(parsed);
                                    writeFileAtomic0600(tokensFile, lines.join('\n'));
                                }
                            }
                        } catch { /* best-effort token exit sync */ }

                        // Clear tunnel-lost flag for this email
                        try {
                            if (fs.existsSync(lostFile)) {
                                const lostObj = JSON.parse(fs.readFileSync(lostFile, 'utf8'));
                                if (lostObj && typeof lostObj === 'object' && !Array.isArray(lostObj)) {
                                    let changed = false;
                                    for (const k of Object.keys(lostObj)) {
                                        if (String(k || '').trim().toLowerCase() === email) {
                                            delete lostObj[k];
                                            changed = true;
                                        }
                                    }
                                    if (changed) {
                                        writeFileAtomic0600(lostFile, `${JSON.stringify(lostObj, null, 2)}\n`);
                                    }
                                }
                            }
                        } catch { /* ignore */ }
                    }
                }

                store.invalidateCache();
                return {
                    ok: true,
                    email,
                    mode: storeMode,
                    vaultDeviceUpdated,
                    localProfileUpdated,
                    ...(clearOnlyWithoutProxy ? { clearedManual: true } : {}),
                    exit: {
                        sn: exitSn,
                        ip: exitIp || null,
                        org: exitOrg || null,
                        city: exitCity || null,
                        country: exitCountry || null,
                        tunnelLost: false,
                        kind: isTunnel ? 'phone_tunnel' : 'custom_proxy',
                        isPhoneTunnel: isTunnel,
                        isCustomProxy: isManualCustom
                    },
                    proxy: clearOnlyWithoutProxy
                        ? null
                        : {
                            kind,
                            host,
                            port,
                            username,
                            hasPassword: Boolean(password),
                            manual: isManualCustom,
                            allowDynamicIp: isManualCustom ? allowDynamicIp : false,
                            label: (isManualCustom && customLabel) ? customLabel : null,
                            rotateUrl: (isManualCustom && rotateUrl) ? rotateUrl : null,
                            checkerUrl: (isManualCustom && checkerUrl) ? checkerUrl : null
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
