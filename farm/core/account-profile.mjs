/**
 * account-profile.mjs —— 账号级持久化 profile（一个账号固定一个浏览器身份）
 *
 * 为什么需要：2026-12-09 对 vzf524371 的 30 分钟内登录了 7 次，
 * 每次都 createAndStartProfile('xxx'+Date.now()) —— 每次都是全新指纹，
 * Google 看到「同一账号、同一 IP、30 分钟内从 10 台完全不同的电脑登录」，
 * 直接把风控从 reCAPTCHA 升级到「确认账号绑定手机号」，号被自己试废。
 *
 * 所以：profileId 必须由账号稳定推导（同一个 key 永远同一个 id）。
 * camoufox 的 profile 目录会把指纹 + Firefox profile 数据（含 cookie）一起留在磁盘，
 * 复用同一个 profileId = 同一个设备 + 同一个登录态。
 */
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { isIP } from 'node:net';
import { COUNTRY_MATRIX, resolveDefaultHeadless } from './env-matrix.js';
import {
    detectInstalledCamoufoxVersion,
    validateSpecBeforeLaunch,
} from './profile-spec-v2.mjs';
import {
    COUNTRY_GEO_PROFILE_CATALOG,
    expandCompatibleLanguages,
    buildAcceptLanguageHeader,
} from '../../fingerprint/src/camoufox/device-presets.js';
const require = createRequire(import.meta.url);

const ROOT_IMPORT = '../../fingerprint/src/camoufox/profile.js';
const NETD_BRIDGE_IMPORT = '../../fingerprint/desktop/netd-bridge.mjs';

function isPlainObject(value) {
    return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

export function isSafeProfileId(profileId) {
    if (typeof profileId !== 'string') return false;
    if (!profileId || profileId.trim() !== profileId) return false;
    if (profileId === '.' || profileId === '..') return false;
    if (
        profileId.includes('/')
        || profileId.includes('\\')
        || profileId.includes('\0')
        || profileId.includes('..')
    ) {
        return false;
    }
    return true;
}

function resolveSafeChildPath(rootDir, childSegment) {
    if (!rootDir || typeof rootDir !== 'string' || !isSafeProfileId(childSegment)) return null;
    const fs = require('node:fs');
    const path = require('node:path');
    const resolvedRoot = path.resolve(rootDir);
    const resolvedTarget = path.resolve(resolvedRoot, childSegment);
    const rel = path.relative(resolvedRoot, resolvedTarget);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel) || rel.includes(path.sep)) {
        return null;
    }
    try {
        let probeAncestor = resolvedRoot;
        while (probeAncestor && !fs.existsSync(probeAncestor)) {
            const parent = path.dirname(probeAncestor);
            if (parent === probeAncestor) break;
            probeAncestor = parent;
        }
        const realRoot = fs.existsSync(resolvedRoot)
            ? fs.realpathSync(resolvedRoot)
            : (fs.existsSync(probeAncestor)
                ? path.resolve(fs.realpathSync(probeAncestor), path.relative(probeAncestor, resolvedRoot))
                : resolvedRoot);
        let st = null;
        try {
            st = fs.lstatSync(resolvedTarget);
        } catch (err) {
            if (err && err.code === 'ENOENT') return resolvedTarget;
            return null;
        }
        if (st) {
            const realTarget = fs.realpathSync(resolvedTarget);
            const relReal = path.relative(realRoot, realTarget);
            if (!relReal || relReal.startsWith('..') || path.isAbsolute(relReal) || relReal.includes(path.sep)) {
                return null;
            }
        }
    } catch {
        return null;
    }
    return resolvedTarget;
}

export function canonicalizeBcp47Tag(rawTag) {
    const tag = String(rawTag || '').trim().replace(/_/g, '-');
    if (!tag) return '';
    const parts = tag.split('-').filter(Boolean);
    if (parts.length === 0) return '';
    return parts.map((p, idx) => {
        if (idx === 0) return p.toLowerCase();
        if (/^[a-zA-Z]{4}$/.test(p)) return p[0].toUpperCase() + p.slice(1).toLowerCase();
        if (/^(?:[a-zA-Z]{2}|\d{3})$/.test(p)) return p.toUpperCase();
        return p.toLowerCase();
    }).join('-');
}

export function canonicalizeLocaleList(localeInput) {
    if (!localeInput) return [];
    const raw = Array.isArray(localeInput)
        ? localeInput
        : String(localeInput).split(',');
    const cleaned = [];
    for (const item of raw) {
        const norm = canonicalizeBcp47Tag(item);
        if (!norm) continue;
        if (!cleaned.includes(norm)) cleaned.push(norm);
    }
    if (cleaned.length === 1) {
        const first = cleaned[0];
        if (first.includes('-')) {
            const base = first.split('-')[0];
            if (base && !cleaned.includes(base)) cleaned.push(base);
        } else if (first === 'en') {
            return ['en-US', 'en'];
        }
    }
    return cleaned;
}

/**
 * POSIX `kill(pid, 0)` 存活判定：
 *   - 不抛异常 → 进程存活；
 *   - `EPERM` → 进程存活但属于其他 UID，严禁误判为死进程删租约；
 *   - `ESRCH` / 非法 PID → 进程不存在。
 */
export function isPidAlive(pid, killFn = process.kill) {
    const n = Number(pid);
    if (!Number.isInteger(n) || n <= 0) return false;
    try {
        killFn(n, 0);
        return true;
    } catch (err) {
        return Boolean(err && err.code === 'EPERM');
    }
}

let _atomicWriteSeq = 0;
function atomicWriteFileSync(targetPath, content, mode = 0o600) {
    const fs = require('node:fs');
    const path = require('node:path');
    const { threadId } = require('node:worker_threads');
    const { randomBytes } = require('node:crypto');
    fs.mkdirSync(path.dirname(targetPath), { recursive: true, mode: 0o700 });
    _atomicWriteSeq = (_atomicWriteSeq + 1) >>> 0;
    const tmpPath = `${targetPath}.tmp-${process.pid}-${threadId}-${Date.now()}-${_atomicWriteSeq}-${randomBytes(4).toString('hex')}`;
    try {
        fs.writeFileSync(tmpPath, content, { mode });
        fs.chmodSync(tmpPath, mode);
        fs.renameSync(tmpPath, targetPath);
    } catch (err) {
        try { fs.rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
        throw err;
    }
}

export const PROXY_HARDENING_PREFS = Object.freeze({
    'network.proxy.socks_remote_dns': true,
    'network.proxy.failover_direct': false,
    'network.trr.mode': 5,
});

function isLoopbackProxyHost(rawHost) {
    const h = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
    return h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h === '0.0.0.0' || /^127\./.test(h);
}

/**
 * 将字符串/Playwright 代理对象解析为 `netd-bridge.mjs` 需要的 `{ kind, host, port, username, password }`。
 * 已指向本机回环（127.0.0.1 / localhost / ::1）的代理返回 null，避免套娃。
 */
export function parseProxyForNetdBridge(rawProxy) {
    if (!rawProxy) return null;
    if (typeof rawProxy === 'string') {
        const trimmed = rawProxy.trim();
        if (!trimmed) return null;
        let parsed;
        try {
            parsed = new URL(trimmed);
        } catch {
            return null;
        }
        const rawScheme = parsed.protocol.replace(/:$/, '').toLowerCase();
        const kind = rawScheme === 'socks5h' ? 'socks5' : rawScheme;
        if (!['socks5', 'http', 'https'].includes(kind)) return null;
        const host = String(parsed.hostname || '').replace(/^\[|\]$/g, '');
        const port = parsed.port ? Number(parsed.port) : (kind === 'https' ? 443 : kind === 'http' ? 80 : 1080);
        if (!host || !Number.isInteger(port) || port < 1 || port > 65535 || isLoopbackProxyHost(host)) return null;
        let username = '';
        let password = '';
        try { username = parsed.username ? decodeURIComponent(parsed.username) : ''; } catch { username = parsed.username || ''; }
        try { password = parsed.password ? decodeURIComponent(parsed.password) : ''; } catch { password = parsed.password || ''; }
        return { kind, host, port, username, password };
    }
    if (typeof rawProxy === 'object') {
        if (typeof rawProxy.server === 'string' && rawProxy.server.trim()) {
            const fromServer = parseProxyForNetdBridge(rawProxy.server);
            if (!fromServer) return null;
            return {
                ...fromServer,
                username: rawProxy.username !== undefined && rawProxy.username !== null ? String(rawProxy.username) : fromServer.username,
                password: rawProxy.password !== undefined && rawProxy.password !== null ? String(rawProxy.password) : fromServer.password,
            };
        }
        const rawKind = String(rawProxy.kind || rawProxy.protocol || 'socks5').trim().toLowerCase();
        const kind = rawKind === 'socks5h' ? 'socks5' : rawKind;
        if (!['socks5', 'http', 'https'].includes(kind)) return null;
        const host = String(rawProxy.host || '').trim().replace(/^\[|\]$/g, '');
        const port = Number(rawProxy.port);
        if (!host || !Number.isInteger(port) || port < 1 || port > 65535 || isLoopbackProxyHost(host)) return null;
        return {
            kind,
            host,
            port,
            username: rawProxy.username ? String(rawProxy.username) : '',
            password: rawProxy.password ? String(rawProxy.password) : '',
        };
    }
    return null;
}

export function formatNetdEngineProxyUrl(engine) {
    if (!engine || !engine.host || !engine.port) return null;
    const host = String(engine.host).includes(':') ? `[${engine.host}]` : String(engine.host);
    const kind = String(engine.kind || 'socks5').toLowerCase() === 'http' ? 'http' : 'socks5';
    return `${kind}://${host}:${Number(engine.port)}`;
}

export function shouldUseNetdEncryptedDns(options = {}, env = process.env) {
    if (options && options.useNetdEncryptedDns === false) return false;
    const flag = String((env && env.FARM_NETD_ENCRYPTED_DNS) ?? '').trim().toLowerCase();
    if (flag === '0' || flag === 'false' || flag === 'off') return false;
    if (env && String(env.CAMOUFOX_MANAGED_EGRESS_ORIGIN || '').trim()) return false;
    return true;
}

function attachNetworkEngineLifecycle(session, networkEngine, log = () => {}) {
    if (!session || !networkEngine) return session;
    let engineClosed = false;
    const closeEngineOnce = async () => {
        if (engineClosed) return;
        engineClosed = true;
        try {
            await networkEngine.close?.();
        } catch (err) {
            log('关闭 netd 加密 DNS 引擎失败: ' + String(err?.message || err).slice(0, 80));
        }
    };
    session.networkEngine = networkEngine;
    if (typeof session.stop === 'function') {
        const origStop = session.stop.bind(session);
        session.stop = async (...args) => {
            try {
                return await origStop(...args);
            } finally {
                await closeEngineOnce();
            }
        };
    }
    if (typeof session.delete === 'function') {
        const origDelete = session.delete.bind(session);
        session.delete = async (...args) => {
            try {
                return await origDelete(...args);
            } finally {
                await closeEngineOnce();
            }
        };
    }
    return session;
}

function readPersistedProfileSpec(profileId, profilesDir, clientMod) {
    if (!isSafeProfileId(profileId)) return null;
    try {
        const fs = require('node:fs');
        const path = require('node:path');
        let metaPath = null;
        if (clientMod && typeof clientMod.getProfileMetadataPath === 'function') {
            try {
                metaPath = profilesDir
                    ? clientMod.getProfileMetadataPath(profileId, profilesDir)
                    : clientMod.getProfileMetadataPath(profileId);
            } catch {
                metaPath = null;
            }
        }
        if (!metaPath) {
            const root = profilesDir || defaultAccountProfilesDir();
            const profDir = resolveSafeChildPath(root, profileId);
            metaPath = profDir ? path.join(profDir, 'profile.json') : null;
        }
        if (!metaPath || !fs.existsSync(metaPath)) return null;
        const parsed = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        return isPlainObject(parsed) ? parsed : null;
    } catch {
        return null;
    }
}

function readPersistedProfileProxy(profileId, profilesDir, clientMod) {
    const meta = readPersistedProfileSpec(profileId, profilesDir, clientMod);
    return meta && meta.proxy ? meta.proxy : null;
}

export const DEFAULT_LEGACY_ACCOUNT_WINDOW = Object.freeze([1360, 900]);

function normalizeWindowSpecTupleOrObject(raw) {
    if (Array.isArray(raw) && raw.length >= 2) {
        if (typeof raw[0] === 'boolean' || typeof raw[1] === 'boolean') return null;
        const w = Math.trunc(Number(raw[0]));
        const h = Math.trunc(Number(raw[1]));
        if (Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0) {
            return [w, h];
        }
        return null;
    }
    if (isPlainObject(raw)) {
        const rawW = raw.outerWidth ?? raw.width;
        const rawH = raw.outerHeight ?? raw.height;
        if (typeof rawW === 'boolean' || typeof rawH === 'boolean') return null;
        const ow = Math.trunc(Number(rawW));
        const oh = Math.trunc(Number(rawH));
        if (Number.isFinite(ow) && Number.isFinite(oh) && ow > 0 && oh > 0) {
            const out = { ...raw };
            out.outerWidth = ow;
            out.outerHeight = oh;
            return out;
        }
        return null;
    }
    return null;
}

export function extractPersistedWindowSpec(spec) {
    if (!isPlainObject(spec)) return null;
    return normalizeWindowSpecTupleOrObject(spec.immutable?.window)
        || normalizeWindowSpecTupleOrObject(spec.window)
        || null;
}

function normalizeValidScreenObject(raw) {
    if (!isPlainObject(raw)) return null;
    if (typeof raw.width === 'boolean' || typeof raw.height === 'boolean') return null;
    const w = Number(raw.width);
    const h = Number(raw.height);
    return (Number.isFinite(w) && w > 0 && Number.isFinite(h) && h > 0) ? raw : null;
}

export function extractPersistedScreenSpec(spec) {
    if (!isPlainObject(spec)) return null;
    return normalizeValidScreenObject(spec.immutable?.screen)
        || normalizeValidScreenObject(spec.screen)
        || null;
}

function isLegacyAccountOriginProfile(profileId, persistedSpec = null) {
    const id = String(profileId || persistedSpec?.id || persistedSpec?.profileId || '').trim();
    if (/^acct-/i.test(id)) return true;
    const title = String(persistedSpec?.title || '').trim();
    if (/^acct[-_]/i.test(title)) return true;
    return false;
}

/**
 * 解析已有 profile 复用时的窗口参数：
 *  1. profile.json 已有持久化 window 时严格沿用（除非 allowIdentityMigration=true），绝不被调用方覆写；
 *  2. 存量老 profile 缺少 window 时，不改写 profile.json（保护既有 Vault identitySha256 不漂移），
 *     在运行期优先使用显式 legacyFallbackWindow / 调用方传入的 window，否则仅对无显式 screen 的
 *     账号建号来源老 profile 回退到历史建号默认窗口 1360x900。
 */
export function resolveAccountReuseWindow({
    profileId = null,
    persistedSpec = null,
    callerWindow = undefined,
    legacyFallbackWindow = undefined,
    allowIdentityMigration = false,
} = {}) {
    const persistedWindow = extractPersistedWindowSpec(persistedSpec);
    if (persistedWindow) {
        if (allowIdentityMigration === true) {
            const override = normalizeWindowSpecTupleOrObject(callerWindow);
            if (override) {
                return { window: override, source: 'migration-override', persisted: true };
            }
        }
        return { window: persistedWindow, source: 'persisted', persisted: true };
    }

    const explicitFallback = normalizeWindowSpecTupleOrObject(legacyFallbackWindow);
    if (explicitFallback) {
        return { window: explicitFallback, source: 'legacy-fallback-explicit', persisted: false };
    }
    const normalizedCaller = normalizeWindowSpecTupleOrObject(callerWindow);
    if (normalizedCaller) {
        return { window: normalizedCaller, source: 'legacy-caller-window', persisted: false };
    }

    const persistedScreen = extractPersistedScreenSpec(persistedSpec);
    if (!persistedScreen && isLegacyAccountOriginProfile(profileId, persistedSpec)) {
        return {
            window: [...DEFAULT_LEGACY_ACCOUNT_WINDOW],
            source: 'legacy-account-default',
            persisted: false,
        };
    }
    const persistedHardwareScreen = normalizeValidScreenObject(persistedSpec?.immutable?.hardwareProfile?.screen)
        || normalizeValidScreenObject(persistedSpec?.hardwareProfile?.screen);
    if (!persistedScreen && !persistedHardwareScreen) {
        return {
            window: [...DEFAULT_LEGACY_ACCOUNT_WINDOW],
            source: 'legacy-signup-default',
            persisted: false,
        };
    }
    return { window: null, source: 'none', persisted: false };
}

export function hasFrozenProfileIdentity(spec) {
    if (!isPlainObject(spec)) return false;
    if (Number(spec.schemaVersion || 0) >= 2) return true;
    if (isPlainObject(spec.immutable) && Object.keys(spec.immutable).length > 0) return true;
    return Boolean(
        spec.presetId
        || spec.resolvedTimezoneId
        || spec.resolvedLocale
        || spec.os
        || spec.window
        || spec.screen
    );
}

function normalizeParityTargetOs(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'win' || s === 'win32' || s === 'windows') return 'windows';
    if (s === 'mac' || s === 'macos' || s === 'darwin' || s === 'osx') return 'macos';
    if (s === 'lin' || s === 'linux' || s === 'ubuntu') return 'linux';
    return s;
}

function applyCrossHostParityLaunchOptions(launchOptions = {}, {
    persistedSpec = null,
    explicitCanvasNoise = undefined,
    env = process.env,
} = {}) {
    const out = isPlainObject(launchOptions) ? { ...launchOptions } : {};
    const targetOs = normalizeParityTargetOs(
        persistedSpec?.immutable?.targetOs
        ?? persistedSpec?.os
        ?? out.os
    );
    const renderingPolicy = isPlainObject(persistedSpec?.immutable?.renderingPolicy)
        ? persistedSpec.immutable.renderingPolicy
        : (isPlainObject(persistedSpec?.renderingPolicy) ? persistedSpec.renderingPolicy : null);
    const needCrossHostRendering = Boolean(
        targetOs === 'windows'
        || renderingPolicy?.canvasNoise === true
        || renderingPolicy?.blockWebgpu === true
    );

    if (needCrossHostRendering) {
        if (explicitCanvasNoise !== false) {
            out.canvas_noise = true;
        }
        const existingPrefs = isPlainObject(out.firefox_user_prefs) ? out.firefox_user_prefs : {};
        out.firefox_user_prefs = {
            ...existingPrefs,
            'gfx.blacklist.webgpu': 4,
        };
        if (isPlainObject(out.launchOptions)) {
            const nestedPrefs = isPlainObject(out.launchOptions.firefox_user_prefs)
                ? out.launchOptions.firefox_user_prefs
                : {};
            out.launchOptions = {
                ...out.launchOptions,
                ...(explicitCanvasNoise !== false ? { canvas_noise: true } : {}),
                firefox_user_prefs: {
                    ...nestedPrefs,
                    'gfx.blacklist.webgpu': 4,
                },
            };
        }
    }

    const fontConfigFile = String(env?.CAMOUFOX_FONTCONFIG_FILE || env?.FONTCONFIG_FILE || '').trim();
    const fontConfigPath = String(env?.CAMOUFOX_FONTCONFIG_PATH || env?.FONTCONFIG_PATH || '').trim();
    if (fontConfigFile || fontConfigPath) {
        out.env = {
            ...(isPlainObject(out.env) ? out.env : {}),
            ...(fontConfigFile ? { FONTCONFIG_FILE: fontConfigFile } : {}),
            ...(fontConfigPath ? { FONTCONFIG_PATH: fontConfigPath } : {}),
        };
    }

    return out;
}

async function startNetdEncryptedDnsForProfile({ profileId, safeName, upstreamProxy, options = {}, log = () => {} }) {
    if (!shouldUseNetdEncryptedDns(options)) return null;
    const parsedProxy = parseProxyForNetdBridge(upstreamProxy);
    // 只有 SOCKS5 上游需要本地 netd + libnetd_dot 接管加密 DNS（HTTP/HTTPS 代理本身在远端 CONNECT 解析）
    if (!parsedProxy || parsedProxy.kind !== 'socks5') return null;

    const injectedStart = typeof options._startNetworkEngine === 'function' ? options._startNetworkEngine : null;
    const injectedDetect = typeof options._detectNetdAvailability === 'function' ? options._detectNetdAvailability : null;

    let startFn = injectedStart;
    let detectFn = injectedDetect;
    if (!startFn || !detectFn) {
        const bridge = await import(NETD_BRIDGE_IMPORT);
        if (!startFn) startFn = bridge.startProfileNetworkEngine;
        if (!detectFn) detectFn = bridge.detectNetdAvailability;
    }

    if (!injectedStart) {
        const avail = detectFn();
        if (!avail || !avail.available) {
            log('本机未检测到可用原生 netd 二进制，继续使用上游代理远程 DNS');
            return null;
        }
    }

    const netCfg = {
        engine: 'xfrpc-netd',
        dns_disguise: 'xfrpc-private-dns',
        egress: 'v4',
        udp_mode: 'socks5-udp',
        tcp2udp_enable: false,
        ...(options.netdNetworkConfig && typeof options.netdNetworkConfig === 'object' ? options.netdNetworkConfig : {}),
    };
    const engine = await startFn(profileId, parsedProxy, netCfg, {
        profileName: safeName,
        allowLoopbackCallbacks: true,
    });
    if (!engine || !engine.port) return null;
    const stats = typeof engine.getDnsCacheStats === 'function' ? engine.getDnsCacheStats() : null;
    const cacheInfo = stats && stats.loadedFromDisk > 0 ? `，已预热缓存 ${stats.loadedFromDisk} 条` : '';
    log(`已启用 netd 加密 DNS 引擎 (${engine.engine} · ${engine.dnsMode || netCfg.dns_disguise} · 127.0.0.1:${engine.port}${cacheInfo})`);
    return engine;
}

/** 将 socks5h:// 归一为 Camoufox socks5Auth 认可的 socks5://（不修改原对象） */
export function normalizeCamoufoxProxy(proxy) {
    if (!proxy) return proxy;
    if (typeof proxy === 'string') {
        return proxy.replace(/^socks5h:\/\//i, 'socks5://');
    }
    if (typeof proxy === 'object' && typeof proxy.server === 'string') {
        return {
            ...proxy,
            server: proxy.server.replace(/^socks5h:\/\//i, 'socks5://'),
        };
    }
    return proxy;
}

/**
 * 强制合并「保住登录态」的 prefs（有没有代理都合并），保留调用方其余 firefox_user_prefs。
 *
 * 2026-12-12 的根因（详见 docs/COOKIE-PURGE-ANALYSIS.md）：Camoufox 159 自带的追踪名单 content-track-digest256
 * 把 google.com / gstatic.com / googleusercontent.com 列为追踪者，并保留了 Firefox 的每日清理器
 * PurgeTrackerService。浏览器启动后，只要键鼠连续空闲约 3 分钟就会触发 idle-daily，它把临时 profile 里
 * 没有「用户交互记录」的追踪者 cookie 整批删掉 —— 表现是 Gmail 已登录的会话在打开后几分钟到几十分钟内
 * cookie 一次性归零（页面还停在收件箱，约 45 秒后被弹到登录页），不经过任何网络响应。
 * 关掉这个清理器不改 cookieBehavior=5（dFPI 分区等页面可测特征保持与 stock Firefox 一致）。
 */
export const SESSION_KEEP_PREFS = Object.freeze({
    'privacy.purge_trackers.enabled': false,
    'privacy.bounceTrackingProtection.mode': 0,
});

export function mergeSessionKeepPrefs(options = {}) {
    const base = isPlainObject(options) ? { ...options } : {};
    const callerPrefs = isPlainObject(base.firefox_user_prefs) ? base.firefox_user_prefs : {};
    base.firefox_user_prefs = {
        ...callerPrefs,
        ...SESSION_KEEP_PREFS,
    };
    if (isPlainObject(base.launchOptions) && isPlainObject(base.launchOptions.firefox_user_prefs)) {
        base.launchOptions = {
            ...base.launchOptions,
            firefox_user_prefs: {
                ...base.launchOptions.firefox_user_prefs,
                ...SESSION_KEEP_PREFS,
            },
        };
    }
    return base;
}

/** 存在代理时强制合并防直连/防 DNS 泄漏 prefs，保留调用方其余 firefox_user_prefs */
export function mergeProxyHardeningPrefs(options = {}, hasProxy = false) {
    const base = isPlainObject(options) ? { ...options } : {};
    if (!hasProxy) return base;
    const callerPrefs = isPlainObject(base.firefox_user_prefs) ? base.firefox_user_prefs : {};
    base.firefox_user_prefs = {
        ...callerPrefs,
        ...PROXY_HARDENING_PREFS,
    };
    if (isPlainObject(base.launchOptions) && isPlainObject(base.launchOptions.firefox_user_prefs)) {
        base.launchOptions = {
            ...base.launchOptions,
            firefox_user_prefs: {
                ...base.launchOptions.firefox_user_prefs,
                ...PROXY_HARDENING_PREFS,
            },
        };
    }
    return base;
}

const SESSION_KEEP_PREF_KEYS = new Set(Object.keys(SESSION_KEEP_PREFS));

/**
 * 语句级剥离 `prefs.js` 中残留冲突的 `privacy.purge_trackers.enabled` /
 * `privacy.bounceTrackingProtection.mode` `(?:user_pref|pref)(...)` 调用：
 *   - 支持跨多行折行的 `user_pref(\n "privacy.purge_trackers.enabled",\n true\n);`，不留残片；
 *   - 正确跳过 `//` 单行注释、`/* ... * /` 块注释及字符串字面量，绝不误删注释或值内含同名子串的无关 `user_pref`。
 */
export function stripConflictingSessionKeepPrefsText(rawText) {
    if (typeof rawText !== 'string' || !rawText) return rawText;
    const n = rawText.length;

    const skipString = (pos) => {
        const quote = rawText[pos];
        let p = pos + 1;
        while (p < n) {
            const ch = rawText[p];
            if (ch === '\\') { p += 2; continue; }
            if (ch === quote) return p + 1;
            p += 1;
        }
        return n;
    };

    const skipLineComment = (pos) => {
        let p = pos + 2;
        while (p < n && rawText[p] !== '\n') p += 1;
        return p;
    };

    const skipBlockComment = (pos) => {
        const end = rawText.indexOf('*/', pos + 2);
        return end === -1 ? n : end + 2;
    };

    const skipWsAndComments = (pos) => {
        let p = pos;
        while (p < n) {
            const ch = rawText[p];
            if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') { p += 1; continue; }
            if (ch === '/' && rawText[p + 1] === '/') { p = skipLineComment(p); continue; }
            if (ch === '/' && rawText[p + 1] === '*') { p = skipBlockComment(p); continue; }
            break;
        }
        return p;
    };

    const unescapeJsString = (lit) => {
        if (lit.length < 2) return '';
        const body = lit.slice(1, -1);
        return body.replace(/\\(.)/gs, '$1');
    };

    let out = '';
    let i = 0;

    while (i < n) {
        const ch = rawText[i];
        if (ch === '/' && rawText[i + 1] === '/') {
            const end = skipLineComment(i);
            out += rawText.slice(i, end);
            i = end;
            continue;
        }
        if (ch === '/' && rawText[i + 1] === '*') {
            const end = skipBlockComment(i);
            out += rawText.slice(i, end);
            i = end;
            continue;
        }
        if (ch === '"' || ch === "'") {
            const end = skipString(i);
            out += rawText.slice(i, end);
            i = end;
            continue;
        }

        const prevChar = i > 0 ? rawText[i - 1] : '';
        if (!/[A-Za-z0-9_.$]/.test(prevChar)) {
            const kw = rawText.startsWith('user_pref', i)
                ? 'user_pref'
                : (rawText.startsWith('pref', i) ? 'pref' : null);
            const afterKw = kw ? (rawText[i + kw.length] || '') : '';
            if (kw && !/[A-Za-z0-9_.$]/.test(afterKw)) {
                const openParen = skipWsAndComments(i + kw.length);
                if (rawText[openParen] === '(') {
                    const firstArg = skipWsAndComments(openParen + 1);
                    if (rawText[firstArg] === '"' || rawText[firstArg] === "'") {
                        const firstArgEnd = skipString(firstArg);
                        const prefKey = unescapeJsString(rawText.slice(firstArg, firstArgEnd));
                        let scan = firstArgEnd;
                        let depth = 1;
                        while (scan < n && depth > 0) {
                            const c = rawText[scan];
                            if (c === '"' || c === "'") { scan = skipString(scan); continue; }
                            if (c === '/' && rawText[scan + 1] === '/') { scan = skipLineComment(scan); continue; }
                            if (c === '/' && rawText[scan + 1] === '*') { scan = skipBlockComment(scan); continue; }
                            if (c === '(') depth += 1;
                            else if (c === ')') depth -= 1;
                            scan += 1;
                        }
                        let afterStmt = scan;
                        if (depth === 0) {
                            while (afterStmt < n && (rawText[afterStmt] === ' ' || rawText[afterStmt] === '\t')) {
                                afterStmt += 1;
                            }
                            if (rawText[afterStmt] === ';') afterStmt += 1;
                        }
                        if (SESSION_KEEP_PREF_KEYS.has(prefKey)) {
                            // 若该语句独占所在行（前缀仅水平空白且后续至换行仅水平空白），连同整行缩进与末尾单个换行一并干净剥离
                            let linePrefixStart = out.length;
                            while (linePrefixStart > 0 && (out[linePrefixStart - 1] === ' ' || out[linePrefixStart - 1] === '\t')) {
                                linePrefixStart -= 1;
                            }
                            const isAtLineStart = linePrefixStart === 0 || out[linePrefixStart - 1] === '\n';
                            let trail = afterStmt;
                            while (trail < n && (rawText[trail] === ' ' || rawText[trail] === '\t')) trail += 1;
                            if (isAtLineStart && (trail >= n || rawText[trail] === '\n' || (rawText[trail] === '\r' && rawText[trail + 1] === '\n'))) {
                                out = out.slice(0, linePrefixStart);
                                if (rawText[trail] === '\r' && rawText[trail + 1] === '\n') trail += 2;
                                else if (rawText[trail] === '\n') trail += 1;
                                i = trail;
                            } else {
                                i = afterStmt;
                            }
                            continue;
                        }
                        out += rawText.slice(i, afterStmt);
                        i = afterStmt;
                        continue;
                    }
                }
            }
        }

        out += ch;
        i += 1;
    }
    return out;
}

function sanitizeStaleSessionKeepPrefsInProfileDir(profileId, profilesDir = null) {
    const fs = require('node:fs');
    const path = require('node:path');
    const root = profilesDir || defaultAccountProfilesDir();
    const profRoot = resolveSafeChildPath(root, profileId);
    if (!profRoot || !fs.existsSync(profRoot)) return false;
    let sanitizedAny = false;
    for (const rel of ['prefs.js', path.join('browser-data', 'prefs.js'), path.join('native', 'prefs.js')]) {
        const prefsPath = path.join(profRoot, rel);
        if (!fs.existsSync(prefsPath)) continue;
        try {
            const raw = fs.readFileSync(prefsPath, 'utf8');
            const filtered = stripConflictingSessionKeepPrefsText(raw);
            if (filtered !== raw) {
                atomicWriteFileSync(prefsPath, filtered, 0o600);
                sanitizedAny = true;
            }
        } catch {
            /* ignore unreadable prefs.js */
        }
    }
    return sanitizedAny;
}

/**
 * 出口探活（三态：ALIVE / DEAD / PROBE_ERROR）
 *
 * 口径：只有明确的 I/O 边界失败才算 DEAD ——
 *   curl 退出码 6(DNS) / 7(连不上) / 28(超时) / 52(空响应) / 56(收包失败)，
 *   且间隔约 3 秒二次复核仍然失败。
 * 代码装配错误、输出解析失败、未知异常一律 PROBE_ERROR，与 DEAD 不等价，不据此换出口。
 */
export function probeExitOnce(proxyUrl, { timeoutSec = 12 } = {}) {
    const { execFileSync } = require('node:child_process');
    const DEAD_CODES = new Set([6, 7, 28, 52, 56]);
    // ★ 探活必须用 socks5h://（DNS 走远端）。用 socks5:// 会让 curl 本地解析，
    // 撞上本机 Clash 的 fake-IP，表现为「所有出口全死」的假象（2026-12-09 踩过两次）。
    const curlProxy = String(proxyUrl).replace(/^socks5:\/\//, 'socks5h://');
    try {
        const out = execFileSync('curl', [
            '-s', '--max-time', String(timeoutSec),
            '-x', curlProxy,
            'https://ipinfo.io/ip',
        ], { encoding: 'utf8', timeout: (timeoutSec + 3) * 1000 }).trim();
        if (isIP(out) !== 0) return { state: 'ALIVE', ip: out };
        return { state: 'PROBE_ERROR', detail: '非 IP 输出: ' + out.slice(0, 40) };
    } catch (err) {
        const code = err && err.status;
        if (DEAD_CODES.has(code)) return { state: 'DEAD', detail: 'curl exit ' + code };
        return { state: 'PROBE_ERROR', detail: 'curl exit ' + code + ' ' + String(err && err.message || '').slice(0, 60) };
    }
}

/** 带二次复核：两次都 DEAD 才判 DEAD */
export async function probeExit(proxyUrl, { log = () => {}, gapMs = 3000 } = {}) {
    const first = probeExitOnce(proxyUrl);
    if (first.state === 'ALIVE') return first;
    if (first.state === 'PROBE_ERROR') return first;
    log('出口第一次探测 DEAD（' + first.detail + '），3 秒后复核');
    await new Promise((r) => setTimeout(r, gapMs));
    const second = probeExitOnce(proxyUrl);
    if (second.state === 'ALIVE') return second;
    return { state: second.state === 'DEAD' ? 'DEAD' : 'PROBE_ERROR', detail: second.detail };
}

function leaseCandidateDirs(profileId, profilesDir = null) {
    if (!isSafeProfileId(profileId)) return [];
    const path = require('node:path');
    if (typeof profilesDir === 'string' && profilesDir.trim()) {
        const single = resolveSafeChildPath(path.join(profilesDir.trim(), '.camoufox-leases~'), profileId);
        return single ? [single] : [];
    }
    const os = require('node:os');
    const leaseRoots = [
        process.env.CAMOUFOX_STORAGE_DIR ? path.join(process.env.CAMOUFOX_STORAGE_DIR, '.camoufox-leases~') : null,
        process.env.CAMOUFOX_PROFILES_DIR ? path.join(process.env.CAMOUFOX_PROFILES_DIR, '.camoufox-leases~') : null,
        process.env.GMAIL_CREATOR_STATE_DIR ? path.join(process.env.GMAIL_CREATOR_STATE_DIR, 'profiles', '.camoufox-leases~') : null,
        path.join(os.homedir(), '.local', 'state', 'gmail-account-creator', 'profiles', '.camoufox-leases~'),
        path.join(os.homedir(), '.camoufox-profiles', '.camoufox-leases~'),
    ].filter(Boolean);
    const safeDirs = leaseRoots
        .map((root) => resolveSafeChildPath(root, profileId))
        .filter(Boolean);
    return [...new Set(safeDirs)];
}

export function resolveLeaseCandidateDirs(profileId, rawOpts = {}) {
    const { profilesDir = null } = isPlainObject(rawOpts) ? rawOpts : {};
    return leaseCandidateDirs(profileId, profilesDir);
}

/**
 * 检查 profile 的本机租约目录状态，明确区分活进程持锁与死进程/异常退出残留。
 * 返回 { status: 'missing' | 'active' | 'unconfirmed' | 'stale', pid, activePids, deadPids, markers, unconfirmed, dir, existingDirs }
 */
export function inspectProfileLease(profileId, rawOpts = {}) {
    if (!isSafeProfileId(profileId)) {
        return {
            status: 'missing',
            pid: null,
            activePids: [],
            deadPids: [],
            markers: [],
            unconfirmed: false,
            dir: null,
            existingDirs: [],
        };
    }
    const { profilesDir = null, killFn = process.kill } = isPlainObject(rawOpts) ? rawOpts : {};
    const fs = require('node:fs');
    const candidates = leaseCandidateDirs(profileId, profilesDir);
    const existingDirs = candidates.filter((d) => fs.existsSync(d));
    if (existingDirs.length === 0) {
        return {
            status: 'missing',
            pid: null,
            activePids: [],
            deadPids: [],
            markers: [],
            unconfirmed: false,
            dir: null,
            existingDirs: [],
        };
    }
    const allMarkers = [];
    const activePids = [];
    const deadPids = [];
    let activeDir = null;
    let unconfirmed = false;
    for (const dir of existingDirs) {
        let entries = [];
        try {
            entries = fs.readdirSync(dir);
        } catch {
            continue;
        }
        if (entries.some((f) => f.includes('native-exit-unconfirmed'))) {
            unconfirmed = true;
        }
        const markers = entries.filter((f) => /^\d+-/.test(f));
        for (const f of markers) {
            allMarkers.push(f);
            const pid = Number(f.split('-')[0]);
            if (!Number.isInteger(pid) || pid <= 0) continue;
            if (isPidAlive(pid, killFn)) {
                if (!activePids.includes(pid)) activePids.push(pid);
                if (!activeDir) activeDir = dir;
            } else if (!deadPids.includes(pid)) {
                deadPids.push(pid);
            }
        }
    }
    if (activePids.length > 0) {
        return {
            status: 'active',
            pid: activePids[0],
            activePids,
            deadPids,
            markers: allMarkers,
            unconfirmed,
            dir: activeDir || existingDirs[0],
            existingDirs,
        };
    }
    return {
        status: unconfirmed ? 'unconfirmed' : 'stale',
        pid: deadPids[0] ?? null,
        activePids: [],
        deadPids,
        markers: allMarkers,
        unconfirmed,
        dir: existingDirs[0],
        existingDirs,
    };
}

/** 兜底：直接删掉该 profile 的租约目录（含 ~native-exit-unconfirmed 标记）。 */
export function forceClearLeaseDir(profileId, log = () => {}, rawOpts = {}) {
    if (!isSafeProfileId(profileId)) return false;
    const { profilesDir = null } = isPlainObject(rawOpts) ? rawOpts : {};
    const fs = require('node:fs');
    const dirs = leaseCandidateDirs(profileId, profilesDir);
    let any = false;
    for (const d of dirs) {
        if (!fs.existsSync(d)) continue;
        fs.rmSync(d, { recursive: true, force: true });
        log('已强制清理租约目录: ' + d);
        any = true;
    }
    return any;
}

function readTunnelsGroups() {
    const fs = require('node:fs');
    const path = require('node:path');
    const fp = path.resolve(path.dirname(require('node:url').fileURLToPath(import.meta.url)), '..', 'state', 'tunnels.json');
    try {
        const j = JSON.parse(fs.readFileSync(fp, 'utf8'));
        return j && typeof j.groups === 'object' && j.groups ? j.groups : {};
    } catch {
        return {};
    }
}

/** 由出口分组名从 tunnels.json 取 proxy 串 */
export function proxyByExitGroup(group) {
    const g = readTunnelsGroups()[group];
    // 原样返回 socks5h://：探活内部保持 socks5h（DNS 走远端），给 camoufox 用时要换 socks5://
    return g && g.proxy ? String(g.proxy) : null;
}

function exitCountryFromTunnels({ group = null, proxy = null } = {}) {
    const groups = readTunnelsGroups();
    if (group && groups[group]) {
        const c = groups[group].country || groups[group].lastProbe?.country || null;
        if (c) return String(c).trim().toUpperCase();
    }
    if (proxy) {
        const target = typeof proxy === 'string'
            ? normalizeCamoufoxProxy(proxy)
            : (proxy && typeof proxy.server === 'string' ? normalizeCamoufoxProxy(proxy.server) : null);
        if (target) {
            for (const g of Object.values(groups)) {
                if (!g || !g.proxy) continue;
                if (normalizeCamoufoxProxy(String(g.proxy)) === target) {
                    const c = g.country || g.lastProbe?.country || null;
                    if (c) return String(c).trim().toUpperCase();
                }
            }
        }
    }
    return null;
}

function resolveKnownCountryGeoSpec(countryCode) {
    if (!countryCode) return null;
    const code = String(countryCode).trim().toUpperCase();
    if (!code) return null;
    const matrix = COUNTRY_MATRIX[code];
    const catalog = COUNTRY_GEO_PROFILE_CATALOG?.[code] || null;
    if (matrix) {
        const allTimeZones = [
            matrix.timezone,
            ...(Array.isArray(catalog?.allTimeZones) ? catalog.allTimeZones : []),
        ].filter(Boolean);
        return {
            country: code,
            timezone: matrix.timezone,
            allTimeZones: [...new Set(allTimeZones)],
            languages: canonicalizeLocaleList(matrix.languages),
        };
    }
    if (catalog) {
        const allTimeZones = [
            catalog.timeZone,
            ...(Array.isArray(catalog.allTimeZones) ? catalog.allTimeZones : []),
        ].filter(Boolean);
        return {
            country: code,
            timezone: catalog.timeZone,
            allTimeZones: [...new Set(allTimeZones)],
            languages: canonicalizeLocaleList(catalog.primaryLang),
        };
    }
    return null;
}

function isValidAcceptLanguageSequence(rawAccept, expectedTags) {
    if (typeof rawAccept !== 'string' || !rawAccept || /\s/.test(rawAccept)) return false;
    if (!Array.isArray(expectedTags) || expectedTags.length === 0) return false;
    const rawParts = rawAccept.split(',');
    if (rawParts.length !== expectedTags.length) return false;
    let prevQ = 1.0;
    for (let i = 0; i < expectedTags.length; i += 1) {
        const segs = rawParts[i].split(';');
        if (i === 0) {
            if (segs.length !== 1 && segs.length !== 2) return false;
            if (segs[0] !== expectedTags[0]) return false;
            if (segs.length === 2 && !/^q=1(?:\.0{1,3})?$/.test(segs[1])) return false;
            continue;
        }
        if (segs.length !== 2) return false;
        if (segs[0] !== expectedTags[i]) return false;
        if (!/^q=(?:0\.\d{1,3}|1(?:\.0{1,3})?)$/.test(segs[1])) return false;
        const q = Number(segs[1].slice(2));
        if (!(q > 0 && q <= 1) || q > prevQ) return false;
        prevQ = q;
    }
    return true;
}

function extractHeaderTagSequence(locales) {
    const canon = canonicalizeLocaleList(locales);
    if (!canon.length) return [];
    const expanded = canonicalizeLocaleList(expandCompatibleLanguages(canon));
    const built = buildAcceptLanguageHeader(expanded);
    return built
        .split(',')
        .map((part) => part.split(';')[0])
        .filter(Boolean);
}

function isValidAcceptLanguageForLocales(rawAccept, expectedLocales, existingLocales = null) {
    if (typeof rawAccept !== 'string' || !rawAccept || /\s/.test(rawAccept)) return false;
    const canonExpected = canonicalizeLocaleList(expectedLocales);
    if (!canonExpected.length) return false;
    const expandedExpected = canonicalizeLocaleList(expandCompatibleLanguages(canonExpected));
    const candidateTagLists = [
        canonExpected,
        expandedExpected,
        extractHeaderTagSequence(canonExpected),
    ];
    if (existingLocales) {
        const canonExisting = canonicalizeLocaleList(existingLocales);
        if (canonExisting.length) {
            candidateTagLists.push(canonExisting);
            candidateTagLists.push(extractHeaderTagSequence(canonExisting));
        }
    }
    return candidateTagLists.some((tags) => isValidAcceptLanguageSequence(rawAccept, tags));
}

/**
 * 复用已有 profile 时同步更新持久化 profile.json 的时区 / 语言 / 国家元数据，
 * 避免换出口或显式传入 timezoneId/locale 后继续沿用旧出口的 geo/locale。
 */
export async function syncReusedProfileGeoMetadata(
    profileId,
    rawOptions = {},
    clientMod = null,
) {
    if (!isSafeProfileId(profileId)) {
        return { updated: false, hasPersistedProxy: false };
    }
    const opts = isPlainObject(rawOptions) ? rawOptions : {};
    const {
        profilesDir = undefined,
        timezoneId = null,
        locale = null,
        country = null,
        exitGroup = null,
        proxy = null,
        allowIdentityMigration = false,
    } = opts;

    const fs = require('node:fs');
    const client = clientMod || await import('../../fingerprint/src/camoufox/client.js');
    if (!client || typeof client.getProfileMetadataPath !== 'function') {
        return { updated: false, hasPersistedProxy: false };
    }

    let metaPath = null;
    try {
        metaPath = profilesDir
            ? client.getProfileMetadataPath(profileId, profilesDir)
            : client.getProfileMetadataPath(profileId);
    } catch {
        return { updated: false, hasPersistedProxy: false };
    }
    if (!metaPath || !fs.existsSync(metaPath)) return { updated: false, hasPersistedProxy: false };

    let existing;
    try {
        existing = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    } catch {
        return { updated: false, hasPersistedProxy: false };
    }
    if (!isPlainObject(existing)) return { updated: false, hasPersistedProxy: false };

    const hasPersistedProxy = Boolean(existing.proxy);
    if ((Number(existing.schemaVersion || 0) >= 2 || isPlainObject(existing.immutable)) && allowIdentityMigration !== true) {
        return { updated: false, hasPersistedProxy, frozen: true };
    }
    const explicitCountry = typeof country === 'string' && country.trim() ? country.trim().toUpperCase() : null;
    const candidateCountry = explicitCountry || exitCountryFromTunnels({ group: exitGroup, proxy });
    const geoSpec = resolveKnownCountryGeoSpec(candidateCountry);
    const inferredCountry = geoSpec ? geoSpec.country : null;

    const existingCountry = existing.country ? String(existing.country).trim().toUpperCase() : null;
    const cleanTimezoneId = typeof timezoneId === 'string' && timezoneId.trim() ? timezoneId.trim() : null;
    const forcedLocales = canonicalizeLocaleList(locale);

    // 防御 `updateProfileProxy(..., { country })` 先一步只把 `profile.json.country` 改掉、
    // 却留下旧国时区与语言的半同步撕裂态（split-brain）：此时即使 existingCountry === inferredCountry，
    // 只要未显式传 timezoneId/locale 且现有时区和主语言均与该国目录失配，同样触发完整同步。
    let countrySplitBrain = false;
    if (geoSpec && inferredCountry && existingCountry === inferredCountry && !cleanTimezoneId && !forcedLocales.length) {
        const curTz = String(existing.timezoneId || existing.resolvedTimezoneId || '').trim();
        const curPrimary = canonicalizeBcp47Tag(
            existing.resolvedLocale
            || (Array.isArray(existing.locale) ? existing.locale[0] : existing.locale)
            || ''
        );
        const tzMismatch = Boolean(curTz && !geoSpec.allTimeZones.includes(curTz));
        const langMismatch = Boolean(
            curPrimary
            && geoSpec.languages.length
            && curPrimary.split('-')[0] !== geoSpec.languages[0].split('-')[0]
            && curPrimary.toLowerCase() !== geoSpec.languages[0].toLowerCase()
        );
        if (tzMismatch && (langMismatch || curPrimary.toLowerCase() !== geoSpec.languages[0].toLowerCase())) {
            countrySplitBrain = true;
        }
    }

    const countryChanged = Boolean(inferredCountry && (inferredCountry !== existingCountry || countrySplitBrain));

    const nextTimezone = cleanTimezoneId || (countryChanged && geoSpec ? geoSpec.timezone : null);
    const nextLocales = forcedLocales.length
        ? forcedLocales
        : (countryChanged && geoSpec ? [...geoSpec.languages] : []);

    if (!nextTimezone && !nextLocales.length && !countryChanged) {
        return { updated: false, hasPersistedProxy };
    }

    const updated = { ...existing };
    let changed = false;

    if (nextTimezone && (updated.timezoneId !== nextTimezone || updated.resolvedTimezoneId !== nextTimezone)) {
        updated.timezoneId = nextTimezone;
        updated.resolvedTimezoneId = nextTimezone;
        changed = true;
    }
    if (nextLocales.length) {
        const normLowerKey = (val) => JSON.stringify(
            [...new Set(canonicalizeLocaleList(val).map((x) => x.toLowerCase()))]
        );
        const expandedNext = canonicalizeLocaleList(expandCompatibleLanguages(nextLocales));
        const nextKey = normLowerKey(nextLocales);
        const expandedNextKey = normLowerKey(expandedNext);
        const primaryExpandedKey = normLowerKey(expandCompatibleLanguages(nextLocales[0]));

        const hasExistingLocale = Boolean(
            (Array.isArray(updated.resolvedLanguages) && updated.resolvedLanguages.length > 0)
            || (typeof updated.locale === 'string' && updated.locale.trim())
            || (Array.isArray(updated.locale) && updated.locale.length > 0)
        );
        const rawKey = updated.locale ? normLowerKey(updated.locale) : '';
        const resKey = Array.isArray(updated.resolvedLanguages) && updated.resolvedLanguages.length
            ? normLowerKey(updated.resolvedLanguages)
            : '';

        const sameLocaleSemantics = hasExistingLocale && (
            (rawKey && (rawKey === nextKey || rawKey === expandedNextKey))
            || (resKey && (resKey === nextKey || resKey === expandedNextKey || (nextLocales.length <= 2 && resKey === primaryExpandedKey)))
        );
        const localeChanged = !sameLocaleSemantics;
        const acceptLang = nextLocales
            .map((l, i) => (i === 0 ? l : `${l};q=${Math.max(0.1, 0.9 - 0.1 * (i - 1)).toFixed(1)}`))
            .join(',');
        const acceptBroken = !isValidAcceptLanguageForLocales(
            updated.acceptLanguage,
            nextLocales,
            !localeChanged ? updated.resolvedLanguages : null,
        );
        const acceptChanged = localeChanged || (acceptBroken && updated.acceptLanguage !== acceptLang);
        const resolvedPrimaryMismatch = updated.resolvedLocale !== nextLocales[0];
        if (localeChanged || resolvedPrimaryMismatch || acceptChanged) {
            if (localeChanged) {
                updated.locale = nextLocales.length > 1 ? nextLocales : nextLocales[0];
                updated.resolvedLanguages = nextLocales;
            }
            updated.resolvedLocale = nextLocales[0];
            if (acceptChanged) updated.acceptLanguage = acceptLang;
            changed = true;
        }
    }
    if (inferredCountry && updated.country !== inferredCountry) {
        updated.country = inferredCountry;
        changed = true;
    }

    if (!changed) return { updated: false, hasPersistedProxy };

    updated.updatedAt = new Date().toISOString();
    atomicWriteFileSync(metaPath, JSON.stringify(updated, null, 2) + '\n', 0o600);
    return { updated: true, hasPersistedProxy, timezoneId: updated.timezoneId, locale: updated.locale, country: updated.country || null };
}

/** 从账号账本里找该邮箱记录过的出口分组 */
export function exitGroupFromLedger(email) {
    const fs = require('node:fs');
    const path = require('node:path');
    const base = path.resolve(path.dirname(require('node:url').fileURLToPath(import.meta.url)), '..', 'state');
    for (const f of ['accounts-confirmed.jsonl', 'accounts-2fa.jsonl']) {
        const fp = path.join(base, f);
        if (!fs.existsSync(fp)) continue;
        const rows = fs.readFileSync(fp, 'utf8').trim().split('\n').filter(Boolean);
        for (let i = rows.length - 1; i >= 0; i -= 1) {
            try {
                const r = JSON.parse(rows[i]);
                if (String(r.email || '').toLowerCase() === String(email || '').toLowerCase() && r.exit) return r.exit;
            } catch { /* 跳过坏行 */ }
        }
    }
    return null;
}

/**
 * 清掉死进程留下的 profile 租约（租约目录里标记文件名以 PID 开头）。
 * 只在 PID 确实不存在（ESRCH）时删；跨 UID 活进程返回 EPERM 同样视为存活不清理。
 */
export function clearStaleLease(profileId, log = () => {}, rawOpts = {}) {
    if (!isSafeProfileId(profileId)) return false;
    const { profilesDir = null, killFn = process.kill } = isPlainObject(rawOpts) ? rawOpts : {};
    try {
        const fs = require('node:fs');
        const candidates = leaseCandidateDirs(profileId, profilesDir);
        const existingDirs = [];
        for (const dir of candidates) {
            if (!fs.existsSync(dir)) continue;
            const entries = fs.readdirSync(dir);
            const markers = entries.filter((f) => /^\d+-/.test(f));
            const alive = markers.some((f) => {
                const pid = Number(f.split('-')[0]);
                return isPidAlive(pid, killFn);
            });
            if (alive) {
                log('租约仍被活进程持有，不清理');
                return false;
            }
            existingDirs.push(dir);
        }
        let clearedAny = false;
        for (const dir of existingDirs) {
            fs.rmSync(dir, { recursive: true, force: true });
            log('已清理死进程留下的租约: ' + dir);
            clearedAny = true;
        }
        return clearedAny;
    } catch (e) { log('清理租约失败: ' + String(e.message).slice(0, 80)); }
    return false;
}

/**
 * 仅在确认无活进程持锁时清理死租约/残留标记；
 * 若检测到活 PID，绝对不调用 forceClearLeaseDir，直接抛出 ERR_CAMOUFOX_PROFILE_BUSY。
 */
export function recoverStaleLeaseIfDead(profileId, rawOpts = {}) {
    const {
        profilesDir = null,
        log = () => {},
        originalError = null,
        killFn = process.kill,
    } = isPlainObject(rawOpts) ? rawOpts : {};
    if (!isSafeProfileId(profileId)) {
        return { recovered: false, status: 'missing', clearedDirs: [] };
    }
    const fs = require('node:fs');
    const info = inspectProfileLease(profileId, { profilesDir, killFn });
    if (info.status === 'active') {
        log('拒绝清理：租约正被活进程持有 (PID=' + info.pid + ')');
        const detail = originalError?.message ? `: ${originalError.message}` : '';
        throw Object.assign(
            new Error(`Profile ${profileId} 租约正被活进程持有 (PID=${info.pid})，禁止删除或双开${detail}`),
            {
                code: 'ERR_CAMOUFOX_PROFILE_BUSY',
                activePid: info.pid,
                activePids: info.activePids,
                leaseDir: info.dir,
                cause: originalError || undefined,
            },
        );
    }
    if (info.status === 'missing') {
        return { recovered: false, status: 'missing', clearedDirs: [] };
    }
    const clearedDirs = [];
    for (const dir of info.existingDirs) {
        if (!fs.existsSync(dir)) continue;
        fs.rmSync(dir, { recursive: true, force: true });
        log('已清理无活进程的陈旧租约目录: ' + dir);
        clearedDirs.push(dir);
    }
    return {
        recovered: clearedDirs.length > 0,
        status: info.status,
        deadPids: info.deadPids,
        unconfirmed: info.unconfirmed,
        clearedDirs,
    };
}

/** 由账号标识推导稳定的 profileId（同一个 key 永远同一个值） */
export function profileIdForAccount(key) {
    const h = createHash('sha1').update(String(key || '')).digest('hex').slice(0, 12);
    return 'acct-' + h;
}

/**
 * 打开（或复用）账号专属 profile。
 *   key      —— 稳定标识，一般用邮箱
 *   proxy    —— 出口；复用时会把它更新到该 profile 上
 *   options  —— 透传给 camoufox 的启动选项
 * 返回 { session, profileId, reused }
 */
export async function openAccountProfile({ key = null, identityId = null, proxy = null, options = {}, log = () => {}, skipProbe = false } = {}) {
    const mod = options._profileModule || await import(ROOT_IMPORT);
    const { createAndStartProfile, CamoufoxProfile } = mod;

    // —— profileId 的归属（2026-12-09 模型改动）——
    // 首选 identityId：一个身份根 = 一台设备 = 一个指纹，底下可挂多个账号；
    // 兼容旧的 key（邮箱）：一个账号一个指纹，仅用于历史数据。
    let identity = null;
    if (identityId) {
        const store = await import('./identity-store.mjs');
        identity = store.getIdentity(identityId);
        if (!identity) throw Object.assign(new Error('identity 不存在: ' + identityId), { code: 'ENOENT' });
    }
    const stableKey = identityId || key;
    const profileId = options.profileId
        || (identity ? identity.profileId : (await import('./identity-store.mjs')).profileIdForIdentity(stableKey));
    const safeName = 'acct_' + String(identity ? identity.identityId : (key || '')).replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 36);

    // —— 出口先探活，别等浏览器起来了才发现连不上 ——
    // 优先级：显式传入的 proxy > 身份的 exit > 旧账本里该账号的 exit > profile 持久绑定
    let resolvedExitGroup = null;
    if (!proxy && !options.proxy) {
        let group = identity && identity.exit ? identity.exit : null;
        if (group) log('未指定出口，沿用身份 ' + identity.identityId + ' 记录的 ' + group);
        if (!group && key) {
            group = exitGroupFromLedger(key);
            if (group) log('未指定出口，沿用旧账本里该账号记录的 ' + group);
        }
        if (group) {
            resolvedExitGroup = group;
            const resolved = proxyByExitGroup(group);
            if (resolved) proxy = resolved;
            else log('出口 ' + group + ' 在 tunnels.json 里找不到，交给 profile 持久绑定');
        }
    }

    let probedExitIp = null;
    if (proxy && !skipProbe) {
        // 探活保持 socks5h://（probeExitOnce 内部强制远端 DNS）
        const pr = await probeExit(proxy, { log });
        if (pr.state === 'DEAD') {
            const ownerExit = (identity && identity.exit) || (key ? exitGroupFromLedger(key) : null);
            throw Object.assign(
                new Error(`出口已死（${pr.detail}）。${ownerExit ? (identity ? '身份 ' + identity.identityId + ' 记录的是 ' + ownerExit + '，' : '账本里该账号记录的是 ' + ownerExit + '，') : ''}请换一个可用出口后重试`),
                { code: 'EXIT_DEAD', exitProbe: pr, ownerExit },
            );
        }
        if (pr.state === 'ALIVE') {
            probedExitIp = pr.ip || null;
            log('出口探活 ALIVE ' + (pr.ip || ''));
        }
    }

    // Camoufox socks5Auth 仅认 socks5://；代理存在时强制合并防直连/防 DNS 泄漏 prefs
    const camoufoxProxy = normalizeCamoufoxProxy(proxy);
    const normalizedOptionProxy = options.proxy ? normalizeCamoufoxProxy(options.proxy) : undefined;
    const effectiveProxy = camoufoxProxy || normalizedOptionProxy || null;
    const normalizedLocale = options.locale ? canonicalizeLocaleList(options.locale) : [];
    const effectiveHeadless = resolveDefaultHeadless(options.headless);
    const effectiveOs = options.os || process.env.FARM_OS || undefined;
    const {
        useNetdEncryptedDns: _useNetdEncryptedDns,
        netdNetworkConfig: _netdNetworkConfig,
        allowIdentityMigration = false,
        expectedIdentitySha256 = null,
        expectedCamoufoxVersion = null,
        installedCamoufoxVersion = null,
        allowVersionMinorDrift = false,
        enforceCamoufoxVersion = true,
        enforceCrossHostParity = true,
        legacyFallbackWindow = undefined,
        _startNetworkEngine,
        _detectNetdAvailability,
        _profileModule,
        _clientModule,
        ...cleanOptions
    } = options;
    const baseLaunchOptions = applyCrossHostParityLaunchOptions(
        mergeSessionKeepPrefs(mergeProxyHardeningPrefs({
            ...cleanOptions,
            headless: effectiveHeadless,
            ...(effectiveOs !== undefined ? { os: effectiveOs } : {}),
            ...(normalizedOptionProxy !== undefined ? { proxy: normalizedOptionProxy } : {}),
            ...(normalizedLocale.length ? { locale: normalizedLocale } : {}),
        }, true)),
        {
            explicitCanvasNoise: options.canvas_noise,
        }
    );
    sanitizeStaleSessionKeepPrefsInProfileDir(profileId, baseLaunchOptions.profilesDir || null);
    {
        const purge = baseLaunchOptions.firefox_user_prefs && baseLaunchOptions.firefox_user_prefs['privacy.purge_trackers.enabled'];
        log(purge === false
            ? '已关闭浏览器的每日追踪者 cookie 清理（privacy.purge_trackers.enabled=false）'
            : '注意：调用方把 privacy.purge_trackers.enabled 设为 ' + JSON.stringify(purge === undefined ? null : purge) + '，每日清理仍可能清掉 Google 登录态');
    }

    let client = _clientModule || null;
    if (!client) {
        try {
            client = await import('../../fingerprint/src/camoufox/client.js');
        } catch {
            client = null;
        }
    }

    const wantNetdOnCreate = Boolean(
        effectiveProxy
        && shouldUseNetdEncryptedDns(options)
        && parseProxyForNetdBridge(effectiveProxy)?.kind === 'socks5'
        && client
        && typeof client.createProfile === 'function'
    );

    const preExistingSpec = (!options._profileModule && !options._clientModule)
        ? readPersistedProfileSpec(profileId, baseLaunchOptions.profilesDir || null, client)
        : null;

    if (!preExistingSpec) {
        let createOptions = { ...baseLaunchOptions, profileId };
        if (!createOptions.country && !createOptions.timezoneId && effectiveProxy) {
            const parsedForGeo = parseProxyForNetdBridge(effectiveProxy);
            const hintCcMatch = parsedForGeo?.username
                ? /(?:^|[;._-])(?:cr\.|country[._-]|cc[._-]|region[._-])([a-z]{2})(?:$|[;._-])/i.exec(parsedForGeo.username)
                : null;
            let inferredCc = hintCcMatch ? hintCcMatch[1].toUpperCase() : null;
            let inferredTz = null;
            if (!inferredCc) {
                const candidateIp = [probedExitIp, parsedForGeo?.host, resolvedExitGroup]
                    .map((v) => {
                        const m = /(?:^|[^0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?:$|[^0-9.])/.exec(String(v || ''));
                        return m ? m[1] : null;
                    })
                    .find((ip) => ip && isIP(ip) === 4 && !/^(?:10\.|127\.|0\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|198\.51\.100\.|203\.0\.113\.|192\.0\.2\.)/.test(ip));
                if (candidateIp) {
                    try {
                        const { lookupIpGeoInVaultMmdb, inferGeoHintForAutoDevice } = await import('../../ops/cloud-server/account-vault-store.mjs');
                        const mmdbGeo = await lookupIpGeoInVaultMmdb(candidateIp);
                        if (mmdbGeo?.country) {
                            const canon = inferGeoHintForAutoDevice(null, null, null, mmdbGeo);
                            inferredCc = canon.country || mmdbGeo.country;
                            inferredTz = canon.timezone || null;
                        }
                    } catch {
                        // Offline MMDB optional when creating new profile
                    }
                }
            }
            if (inferredCc) {
                createOptions = {
                    ...createOptions,
                    country: inferredCc,
                    ...(inferredTz ? { timezoneId: inferredTz } : {})
                };
                log('新 profile 按代理出口推断地域: country=' + inferredCc + (inferredTz ? ' tz=' + inferredTz : ''));
            }
        }
        if (!wantNetdOnCreate) {
            try {
                const session = await createAndStartProfile(safeName, camoufoxProxy, createOptions);
                log('新 profile ' + profileId);
                return { session, profileId, identityId: identity ? identity.identityId : null, reused: false, networkEngine: null };
            } catch (err) {
                const isExist = err && (err.code === 'EEXIST' || /already exists/i.test(String(err.message || '')));
                if (!isExist) throw err;
            }
        } else {
            // 新建 profile 时仍把真实上游隧道写入 profile.json（供后续复用和 IP 锁定反查），
            // 再在运行期把本地 netd 加密 DNS 回环端口传给 CamoufoxProfile。
            let profileData = null;
            try {
                profileData = await client.createProfile(safeName, camoufoxProxy, createOptions);
            } catch (err) {
                const isExist = err && (err.code === 'EEXIST' || /already exists/i.test(String(err.message || '')));
                if (!isExist) throw err;
            }
            if (profileData) {
                let networkEngine = null;
                try {
                    networkEngine = await startNetdEncryptedDnsForProfile({
                        profileId,
                        safeName,
                        upstreamProxy: effectiveProxy,
                        options,
                        log,
                    });
                    const runtimeProxy = formatNetdEngineProxyUrl(networkEngine);
                    const { proxy: _creationProxy, ...startBase } = baseLaunchOptions;
                    const path = require('node:path');
                    const newStartOpts = {
                        ...startBase,
                        profilesDir: profileData.profileDir ? path.dirname(profileData.profileDir) : startBase.profilesDir,
                        os: profileData.os,
                        geoip: profileData.geoip,
                        humanize: profileData.humanize,
                        ...(runtimeProxy ? { proxy: runtimeProxy } : {}),
                    };
                    const mgr = new CamoufoxProfile(profileData.id, newStartOpts);
                    await mgr.start(profileData._storageGeneration, profileData);
                    attachNetworkEngineLifecycle(mgr, networkEngine, log);
                    log('新 profile ' + profileId);
                    return { session: mgr, profileId, identityId: identity ? identity.identityId : null, reused: false, networkEngine };
                } catch (startErr) {
                    try { await networkEngine?.close?.(); } catch { /* ignore */ }
                    try {
                        if (typeof client.deleteProfile === 'function') {
                            await client.deleteProfile(profileData.id, { profilesDir: baseLaunchOptions.profilesDir });
                        }
                    } catch { /* ignore */ }
                    throw startErr;
                }
            }
        }
    }

    {
        log('profile ' + profileId + ' 已存在，复用（指纹与登录态都保留）');

        // 1) Read persisted profile.json FIRST before any launch or mutation
        const profilesDir = baseLaunchOptions.profilesDir || undefined;
        const persistedSpec = readPersistedProfileSpec(profileId, profilesDir || null, client);
        const frozenIdentity = hasFrozenProfileIdentity(persistedSpec);
        const allowMigration = allowIdentityMigration === true;

        // 2) Fail-closed pre-launch validation (identitySha256 + Camoufox version + parity when ProfileSpecV2)
        if (persistedSpec) {
            const hasEmbeddedPrefs = Boolean(
                Number(persistedSpec?.schemaVersion || 0) >= 2
                || persistedSpec?.specVersion === 2
                || persistedSpec?.immutable?.sessionPrefs
            );
            const effectiveInstalledVersion = enforceCamoufoxVersion === false
                ? null
                : (installedCamoufoxVersion ?? detectInstalledCamoufoxVersion().version);
            validateSpecBeforeLaunch({
                profileSpec: persistedSpec,
                expectedIdentitySha256: allowMigration ? null : (expectedIdentitySha256 || null),
                expectedCamoufoxVersion: expectedCamoufoxVersion || null,
                installedCamoufoxVersion: effectiveInstalledVersion,
                allowVersionMinorDrift: Boolean(allowVersionMinorDrift),
                enforceCrossHostParity: enforceCrossHostParity === false ? false : hasEmbeddedPrefs,
                throwOnError: true,
            });
        }

        // 复用前把出口更新到该 profile（换出口不该换指纹），且传规范化后的 socks5://；
        // 注意剥离 country/locale/timezoneId/os/window/screen，绝不覆写已冻结指纹字段。
        if (effectiveProxy && client && typeof client.updateProfileProxy === 'function') {
            try {
                const {
                    country: _omitCountry,
                    locale: _omitLocale,
                    timezoneId: _omitTimezoneId,
                    os: _omitOs,
                    window: _omitWindow,
                    screen: _omitScreen,
                    ...proxyOnlyOptions
                } = baseLaunchOptions;
                await client.updateProfileProxy([profileId], effectiveProxy, proxyOnlyOptions);
                log('已把出口更新到该 profile');
            } catch (e) { log('更新出口失败（继续用旧出口）: ' + String(e.message).slice(0, 80)); }
        }

        // 3) 冻结指纹保护：若持久化 profile.json 已有冻结身份字段，禁止调用方 timezoneId/locale/os/window 覆写，
        // 仅在显式 allowIdentityMigration === true 或未冻结时才允许同步刷新。
        let geoSync = { updated: false, hasPersistedProxy: Boolean(persistedSpec?.proxy) };
        if (frozenIdentity && !allowMigration) {
            log('profile ' + profileId + ' 已冻结指纹/地域元数据，忽略调用方 timezoneId/locale/os/window 覆写');
        } else {
            try {
                geoSync = await syncReusedProfileGeoMetadata(profileId, {
                    profilesDir: baseLaunchOptions.profilesDir,
                    timezoneId: options.timezoneId || null,
                    locale: options.locale || null,
                    country: options.country || null,
                    exitGroup: resolvedExitGroup || (identity && identity.exit) || null,
                    proxy: effectiveProxy,
                    allowIdentityMigration: allowMigration,
                }, client);
                if (geoSync.updated) {
                    log('已同步复用 profile 的时区/语言元数据: tz=' + (geoSync.timezoneId || '-') + ' locale=' + JSON.stringify(geoSync.locale || null));
                }
            } catch (e) {
                log('同步复用 profile 时区/语言元数据失败: ' + String(e.message).slice(0, 80));
            }
        }

        sanitizeStaleSessionKeepPrefsInProfileDir(profileId, profilesDir || null);
        const upstreamProxyForNetd = effectiveProxy || persistedSpec?.proxy || readPersistedProfileProxy(profileId, profilesDir, client);
        let reuseBase = { ...baseLaunchOptions };
        const callerReuseWindow = baseLaunchOptions.window;
        const persistedWindow = extractPersistedWindowSpec(persistedSpec);
        if (frozenIdentity && !allowMigration) {
            delete reuseBase.timezoneId;
            delete reuseBase.locale;
            delete reuseBase.os;
            delete reuseBase.window;
            delete reuseBase.screen;
            delete reuseBase.country;
            delete reuseBase.geolocation;
        }
        if (!persistedWindow) {
            const resolvedLegacyWindow = resolveAccountReuseWindow({
                profileId,
                persistedSpec,
                callerWindow: callerReuseWindow,
                legacyFallbackWindow,
                allowIdentityMigration: allowMigration,
            });
            if (resolvedLegacyWindow.window) {
                reuseBase.window = resolvedLegacyWindow.window;
                const label = Array.isArray(resolvedLegacyWindow.window)
                    ? resolvedLegacyWindow.window.join('x')
                    : `${resolvedLegacyWindow.window.outerWidth}x${resolvedLegacyWindow.window.outerHeight}`;
                log(
                    'profile ' + profileId + ' 缺少持久化 window，运行期回退窗口 ' + label
                    + '（source=' + resolvedLegacyWindow.source + '，不改写 profile.json）'
                );
            }
        }
        const reuseOptions = applyCrossHostParityLaunchOptions(
            mergeSessionKeepPrefs(mergeProxyHardeningPrefs(reuseBase, true)),
            {
                persistedSpec,
                explicitCanvasNoise: options.canvas_noise,
            }
        );
        const networkEngine = await startNetdEncryptedDnsForProfile({
            profileId,
            safeName,
            upstreamProxy: upstreamProxyForNetd,
            options,
            log,
        });
        let engineAttached = false;
        try {
            const runtimeProxy = formatNetdEngineProxyUrl(networkEngine);
            const startOpts = {
                ...reuseOptions,
                ...(profilesDir ? { profilesDir } : {}),
                ...(runtimeProxy ? { proxy: runtimeProxy } : {}),
            };
            const mgr = new CamoufoxProfile(profileId, {
                ...startOpts,
                suppressRecoverableStartErrorLog: true,
            });
            try {
                await mgr.start();
            } catch (startErr) {
                // 复用时撞到的两种"上次没干净退出"的残留：
                //  ① in use by an active owner —— 租约没释放（进程被 kill）
                //  ② ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED —— 上次启动中途崩了，留下 ~native-exit-unconfirmed 标记
                // 两种都严格走"PID 已死才清"的自救，遇活进程立即抛出 ERR_CAMOUFOX_PROFILE_BUSY，绝不回退强删活租约！
                const msg = String(startErr && startErr.message || '');
                const recoverable = /in use by an active owner/i.test(msg)
                    || /lease owner could not be verified/i.test(msg)
                    || /invalid camoufox profile lease/i.test(msg)
                    || startErr?.code === 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED'
                    || /native browser exit is unconfirmed/i.test(msg);
                if (!recoverable) {
                    throw startErr;
                }
                const leaseRecovery = recoverStaleLeaseIfDead(profileId, {
                    profilesDir: startOpts.profilesDir || null,
                    log,
                    originalError: startErr,
                });
                if (!leaseRecovery.recovered) {
                    throw startErr;
                }
                const retry = new CamoufoxProfile(profileId, startOpts);
                await retry.start();
                attachNetworkEngineLifecycle(retry, networkEngine, log);
                engineAttached = true;
                return { session: retry, profileId, identityId: identity ? identity.identityId : null, reused: true, recovered: true, networkEngine };
            }
            attachNetworkEngineLifecycle(mgr, networkEngine, log);
            engineAttached = true;
            return { session: mgr, profileId, identityId: identity ? identity.identityId : null, reused: true, networkEngine };
        } catch (reuseErr) {
            if (!engineAttached) {
                try { await networkEngine?.close?.(); } catch { /* ignore */ }
            }
            throw reuseErr;
        }
    }
}

/** 账号专属 profile 的存放目录（对齐 state-paths.js 的 CAMOUFOX_STORAGE_DIR / CAMOUFOX_PROFILES_DIR 优先级） */
function defaultAccountProfilesDir() {
    const path = require('node:path');
    const os = require('node:os');
    if (process.env.CAMOUFOX_STORAGE_DIR) return process.env.CAMOUFOX_STORAGE_DIR;
    if (process.env.CAMOUFOX_PROFILES_DIR) return process.env.CAMOUFOX_PROFILES_DIR;
    if (process.env.GMAIL_CREATOR_STATE_DIR) return path.join(process.env.GMAIL_CREATOR_STATE_DIR, 'profiles');
    return path.join(os.homedir(), '.local', 'state', 'gmail-account-creator', 'profiles');
}

/**
 * 列出某个账号专属 profileId（acct-…）名下已有的原生 profile，按创建时间升序。
 * 两种都算：目录名本身就是这个 id（openAccountBrowser 新建的），或目录里 profile.json 的 title 等于它
 * （2026-12-12 之前的运维脚本每开一次浏览器就随机新建一个目录，标题写的就是 acct id）。
 * 返回 [{ id, created, stateBytes, cookies, loginCookies, goodLoginCookies, deviceModel }]。
 */
export function listNativeProfiles(acctProfileId, rawOpts = {}) {
    const fs = require('node:fs');
    const path = require('node:path');
    const { profilesDir = null } = isPlainObject(rawOpts) ? rawOpts : {};
    const dir = profilesDir || defaultAccountProfilesDir();
    const out = [];
    let names = [];
    try { names = fs.readdirSync(dir); } catch { return out; }
    for (const name of names) {
        const profDir = resolveSafeChildPath(dir, name);
        if (!profDir) continue;
        const metaPath = path.join(profDir, 'profile.json');
        if (!fs.existsSync(metaPath)) continue;
        let j;
        try { j = JSON.parse(fs.readFileSync(metaPath, 'utf8')); } catch { continue; }
        if (!isPlainObject(j)) continue;
        if (name !== String(acctProfileId) && String(j.title || '') !== String(acctProfileId)) continue;
        const st = path.join(profDir, 'storage-state.json');
        const goodSt = path.join(profDir, 'storage-state.good.json');
        let stateBytes = 0, cookies = 0;
        try {
            stateBytes = fs.statSync(st).size;
            const parsed = JSON.parse(fs.readFileSync(st, 'utf8'));
            cookies = Array.isArray(parsed?.cookies) ? parsed.cookies.length : 0;
        } catch { /* 还没有登录态文件 */ }
        const loginCookies = countLoginCookies(st);
        const goodLoginCookies = fs.existsSync(goodSt) ? countLoginCookies(goodSt) : 0;
        out.push({
            id: name,
            created: String(j.createdAt || ''),
            stateBytes,
            cookies,
            loginCookies,
            goodLoginCookies,
            deviceModel: j.deviceModel || null,
        });
    }
    return out.sort((a, b) => (a.created < b.created ? -1 : a.created > b.created ? 1 : 0));
}

/**
 * 打开一个账号的浏览器，并保证「同一个账号永远是同一台设备、同一份登录态」。
 *   - 账号名下已有原生 profile（老脚本留下的随机目录）→ 认领最早那个带有效（或可从 .good.json 恢复）登录态的，走复用；
 *   - 名下还没有（新账号）→ 用账号推导的稳定 id 新建，之后每次打开都是复用。
 * 登录态不需要调用方保存或注入：启动时框架按 profile 自动加载 storage-state，正常 stop 时自动写回。
 * 返回 { session, profileId, nativeProfileId, reused, adopted }
 */
export async function openAccountBrowser(rawArgs = {}) {
    const args = isPlainObject(rawArgs) ? rawArgs : {};
    const {
        email,
        proxy = null,
        options = {},
        log = () => {},
        nativeProfileId = null,
        profilesDir = null,
        skipProbe = false,
    } = args;
    if (!email) throw new Error('openAccountBrowser 需要 email');
    if (nativeProfileId !== null && nativeProfileId !== undefined && !isSafeProfileId(nativeProfileId)) {
        throw Object.assign(new Error('非法 nativeProfileId: ' + String(nativeProfileId)), {
            code: 'ERR_CAMOUFOX_PROFILE_ID_INVALID',
        });
    }
    const safeOptions = isPlainObject(options) ? options : {};
    const effectiveProfilesDir = profilesDir || safeOptions.profilesDir || null;
    const acctId = profileIdForAccount(email);
    const existing = listNativeProfiles(acctId, { profilesDir: effectiveProfilesDir });
    let pick = nativeProfileId || null;
    if (!pick) {
        const withLogin = existing.filter((x) => (x.loginCookies || 0) > 0 || (x.goodLoginCookies || 0) > 0);
        const withState = existing.filter((x) => x.stateBytes > 100);
        pick = (withLogin[0] || withState[0] || existing[0] || { id: acctId }).id;
    }
    const adopted = pick !== acctId;
    if (adopted) log('账号 ' + acctId + ' 认领原生 profile ' + pick + '（名下已有 ' + existing.length + ' 个，取最早带登录态的那个）');
    else log('账号 ' + acctId + ' 用稳定 id 作为 profile，之后每次打开都复用');
    // 打开前先看看当前登录态是不是已经空了（被登出后又被落盘），是就用最后一份好的恢复
    restoreGoodStorageState(pick, { profilesDir: effectiveProfilesDir, log });
    const mergedOptions = {
        ...safeOptions,
        ...(effectiveProfilesDir ? { profilesDir: effectiveProfilesDir } : {}),
        profileId: pick,
    };
    const r = await openAccountProfile({ key: email, proxy, options: mergedOptions, log, skipProbe });
    return { ...r, nativeProfileId: pick, adopted };
}

const _ipInfoCache = new Map();

/** 查一个出口 IP 的运营商 / 城市 / 国家（ipinfo，带缓存；查不到返回 null） */
export async function exitMeta(ip, { timeoutSec = 10, tries = 3 } = {}) {
    if (!ip) return null;
    if (_ipInfoCache.has(ip)) return _ipInfoCache.get(ip);
    const { spawn } = require('node:child_process');
    const get = () => new Promise((resolve) => {
        const c = spawn('curl', ['-s', '--max-time', String(timeoutSec), 'https://ipinfo.io/' + ip + '/json']);
        let out = '';
        c.stdout.on('data', (d) => { out += d; });
        c.on('exit', () => resolve(out));
        c.on('error', () => resolve(''));
    });
    let info = null;
    for (let i = 0; i < tries && !info; i += 1) {
        try {
            const j = JSON.parse(await get());
            if (j && !j.bogons && (j.org || j.city || j.country)) {
                info = { org: String(j.org || ''), city: String(j.city || ''), region: String(j.region || ''), country: String(j.country || '') };
            }
        } catch { /* 不是 JSON，重试 */ }
        if (!info) await new Promise((r) => setTimeout(r, 2000));
    }
    // ipinfo 免费额度会限流（2026-12-12 21:41 实测返回 429，所有出口都会被判成「查不到」）：
    // 限流时退到 ip-api，它的 as 字段和 ipinfo 的 org 是同一种写法（如 AS45899 VNPT Corp），账本里的运营商字段可以直接比。
    // 注意两家的城市命名不完全一致（同一条 FPT 线路一家写 Phan Rang-Tháp Chàm、一家写 Hanoi），
    // 不一致时 judgeExit 会判成 foreign 而拦下，宁可错拦不放过。
    if (!info) {
        try {
            const out = await new Promise((resolve) => {
                const c = spawn('curl', ['-s', '--max-time', String(timeoutSec), 'http://ip-api.com/json/' + ip + '?fields=status,message,countryCode,regionName,city,as,isp,org']);
                let s = '';
                c.stdout.on('data', (d) => { s += d; });
                c.on('exit', () => resolve(s));
                c.on('error', () => resolve(''));
            });
            const j = JSON.parse(out);
            if (j && j.status === 'success' && (j.as || j.city || j.isp)) {
                info = { org: String(j.as || j.org || j.isp || ''), city: String(j.city || ''), region: String(j.regionName || ''), country: String(j.countryCode || ''), source: 'ip-api' };
            }
        } catch { /* 备用来源也不通：返回 null，调用方按 unknown 处理 */ }
    }
    if (info) _ipInfoCache.set(ip, info);
    return info;
}

const normKey = (v) => String(v || '').trim().toLowerCase();

function normalizeComparableIp(rawIp) {
    const s = String(rawIp || '').trim();
    const ver = isIP(s);
    if (ver === 4) {
        return s.split('.').map((o) => String(Number(o))).join('.');
    }
    if (ver === 6) {
        let addr = s.split('%')[0].toLowerCase();
        const lastColon = addr.lastIndexOf(':');
        if (lastColon >= 0) {
            const tail = addr.slice(lastColon + 1);
            if (isIP(tail) === 4) {
                const octs = tail.split('.').map(Number);
                const hi = ((octs[0] << 8) | octs[1]).toString(16);
                const lo = ((octs[2] << 8) | octs[3]).toString(16);
                addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
            }
        }
        const halves = addr.split('::');
        const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
        const right = halves.length > 1 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
        const fillCount = Math.max(0, 8 - left.length - right.length);
        const groups = [...left, ...Array(fillCount).fill('0'), ...right];
        if (groups.length === 8) {
            return groups.map((g) => g.padStart(4, '0')).join(':');
        }
        return addr;
    }
    return '';
}

/**
 * 判断「一个账号现在能不能用这条出口打开」。
 *   硬条件是隧道一致；地址允许在同一运营商、同一城市内漂移
 *   （2026-12-12 实测 yki539039：同一条隧道 11 小时内出现 4 个地址，都是 AS45899 VNPT / 胡志明市，登录态无损）。
 *   record —— 账本里该账号的合并记录（exit / exitIp / exitOrg / exitCity…）；current —— { sn, ip }（ip 为空表示探活不通）。
 *   verdict: same（地址没变）| drift（地址变了，运营商和城市没变）| foreign（隧道不同，或运营商/城市变了）| dead（探活不通）| unknown（账本没记录或查不到）
 */
export async function judgeExit(record, current, log = () => {}, { metaLookup = exitMeta } = {}) {
    if (!isPlainObject(record) || !isPlainObject(current)) {
        return { verdict: 'unknown', reason: '账本里没有建号隧道或建号 IP' };
    }
    const wantSn = String(record.exit || '').trim();
    const wantIp = String(record.exitIp || '').trim();
    const curSn = String(current.sn || '').trim();
    const curIp = String(current.ip || '').trim();
    if (!wantSn || !wantIp || !isIP(wantIp)) return { verdict: 'unknown', reason: '账本里没有建号隧道或建号 IP' };
    if (!curSn || curSn.toLowerCase() !== wantSn.toLowerCase()) {
        return { verdict: 'foreign', reason: '隧道变了（建号 ' + wantSn + '，现在 ' + (curSn || '缺失') + '）' };
    }
    if (!curIp || !isIP(curIp)) return { verdict: 'dead', reason: '建号隧道 ' + wantSn + ' 此刻不通' };
    if (normalizeComparableIp(curIp) === normalizeComparableIp(wantIp)) {
        return { verdict: 'same', reason: '出口与建号一致', prevIp: wantIp };
    }
    const lookup = typeof metaLookup === 'function' ? metaLookup : exitMeta;
    const recOrg = String(record.exitOrg || '').trim();
    const recCity = String(record.exitCity || '').trim();
    const recRegion = String(record.exitRegion || '').trim();
    const recCountry = String(record.exitCountry || '').trim();
    let want = null;
    if (recOrg && recCity) {
        want = { org: recOrg, city: recCity, region: recRegion, country: recCountry };
    } else {
        const looked = await lookup(wantIp);
        if (looked) {
            want = {
                org: recOrg || String(looked.org || ''),
                city: recCity || String(looked.city || ''),
                region: recRegion || String(looked.region || ''),
                country: recCountry || String(looked.country || ''),
            };
        }
    }
    const now = await lookup(curIp);
    if (!want || !now) return { verdict: 'unknown', reason: '查不到运营商/城市，无法判断（建号 ' + wantIp + '，现在 ' + curIp + '）', prevIp: wantIp };
    const wantCountry = normKey(want.country);
    const nowCountry = normKey(now.country);
    const countryMatches = (!wantCountry || !nowCountry) ? true : wantCountry === nowCountry;
    const cityMatches = Boolean(
        normKey(want.city)
        && normKey(now.city)
        && normKey(want.city) === normKey(now.city)
        && countryMatches
    );
    const sameCarrier = Boolean(
        cityMatches
        && normKey(want.org)
        && normKey(now.org)
        && normKey(want.org) === normKey(now.org)
    );
    if (cityMatches) {
        if (sameCarrier) {
            log('出口地址漂移：' + wantIp + ' → ' + curIp + '，' + now.org + ' / ' + now.city + ' 没变，放行');
            return { verdict: 'drift', reason: '同运营商同城市内漂移', prevIp: wantIp, carrierChanged: false, ...now };
        }
        log('同城换运营商：' + wantIp + ' → ' + curIp + '，城市 ' + now.city + ' 未变，放行（建号 ' + (want.org || '?') + '，现在 ' + (now.org || '?') + '）');
        return { verdict: 'drift', reason: '同城换运营商（建号 ' + want.org + ' / ' + want.city + '，现在 ' + now.org + ' / ' + now.city + '）', prevIp: wantIp, carrierChanged: true, ...now };
    }
    return { verdict: 'foreign', reason: '城市变了（建号 ' + wantIp + ' ' + want.org + ' / ' + want.city + '，现在 ' + curIp + ' ' + now.org + ' / ' + now.city + '）', prevIp: wantIp, ...now };
}

const LOGIN_COOKIE_PREFIXES = ['SID', 'HSID', 'SSID', 'APISID', 'SAPISID', '__Secure-1PSID', '__Secure-3PSID', '__Secure-1PSIDTS', 'LSID'];
const GOOGLE_AUTH_DOMAIN_RE = /(?:^|\.)(?:google\.com|google\.[a-z]{2,3}(?:\.[a-z]{2})?|youtube\.com|googleusercontent\.com)$/i;

function countLoginCookiesFromRawText(rawText) {
    try {
        const parsed = JSON.parse(rawText);
        const cookies = Array.isArray(parsed?.cookies) ? parsed.cookies : [];
        const nowMs = Date.now();
        let count = 0;
        for (const c of cookies) {
            if (!c || typeof c !== 'object') continue;
            const name = String(c.name || '');
            const value = c.value !== undefined && c.value !== null ? String(c.value) : '';
            if (!name || !value) continue;
            if (/SIDCC$/i.test(name) || /^SIDCC\b/i.test(name)) continue;
            if (typeof c.expires === 'number' && Number.isFinite(c.expires) && c.expires > 0 && c.expires * 1000 <= nowMs) {
                continue;
            }
            const domain = c.domain !== undefined && c.domain !== null ? String(c.domain).trim() : '';
            if (!domain || !GOOGLE_AUTH_DOMAIN_RE.test(domain)) continue;
            if (LOGIN_COOKIE_PREFIXES.some((p) => name.startsWith(p))) {
                count += 1;
            }
        }
        return count;
    } catch {
        return 0;
    }
}

/** 一份登录态里「有效 Google 登录 cookie」的条数（SID 家族）；0 就是已经登出 */
export function countLoginCookies(statePath) {
    try {
        return countLoginCookiesFromRawText(require('node:fs').readFileSync(statePath, 'utf8'));
    } catch {
        return 0;
    }
}

function statePaths(nativeProfileId, profilesDir = null) {
    const path = require('node:path');
    const dir = profilesDir || defaultAccountProfilesDir();
    const profDir = resolveSafeChildPath(dir, nativeProfileId);
    if (!profDir) return null;
    return { dir, cur: path.join(profDir, 'storage-state.json'), good: path.join(profDir, 'storage-state.good.json') };
}

/**
 * 「最后一份好的」保护 —— 保存之后调用。
 * 2026-12-12 的教训：yki539039 在浏览器开着时被 Google 登出，周期落盘把 37 条登录 cookie 的那份直接覆盖成了 3 条登出态，
 * 关闭时那份好的再也找不回。所以：这一份还登录着（登录 cookie 够多）才原子更新 .good.json；已经登出就不动它。
 */
export function trackGoodStorageState(nativeProfileId, rawOpts = {}) {
    const fs = require('node:fs');
    const { minSid = 6, profilesDir = null } = isPlainObject(rawOpts) ? rawOpts : {};
    const paths = statePaths(nativeProfileId, profilesDir);
    if (!paths) return { kept: false, sid: 0 };
    const { cur, good } = paths;
    if (!fs.existsSync(cur)) return { kept: false, sid: 0 };
    let curBuf;
    try {
        curBuf = fs.readFileSync(cur);
    } catch {
        return { kept: false, sid: 0 };
    }
    const sid = countLoginCookiesFromRawText(curBuf.toString('utf8'));
    if (sid >= minSid) {
        atomicWriteFileSync(good, curBuf, 0o600);
        return { kept: true, sid };
    }
    return { kept: false, sid, goodSid: fs.existsSync(good) ? countLoginCookies(good) : 0 };
}

/** 打开之前调用：当前登录态已经空了、而 .good.json 还有一份好的，就原子用好的恢复 */
export function restoreGoodStorageState(nativeProfileId, rawOpts = {}) {
    const fs = require('node:fs');
    const { minSid = 6, profilesDir = null, log = () => {} } = isPlainObject(rawOpts) ? rawOpts : {};
    const paths = statePaths(nativeProfileId, profilesDir);
    if (!paths) return false;
    const { cur, good } = paths;
    if (!fs.existsSync(good)) return false;
    const curSid = countLoginCookies(cur);
    if (curSid >= minSid) return false;
    let goodBuf;
    try {
        goodBuf = fs.readFileSync(good);
    } catch {
        return false;
    }
    const goodSid = countLoginCookiesFromRawText(goodBuf.toString('utf8'));
    if (goodSid < minSid) return false;
    atomicWriteFileSync(cur, goodBuf, 0o600);
    log('当前登录态只剩 ' + curSid + ' 条登录 cookie，用最后一份好的（' + goodSid + ' 条）恢复');
    return true;
}

/**
 * 不开新标签页地保存登录态。
 * 2026-12-12 的发现：框架的 saveStorageState 走 Playwright 的 context.storageState()，它为了读每个站点的 localStorage
 * 会临时开标签页 —— 有头模式下每 2 分钟闪出一个空白窗口 1~2 秒，而且会真的去加载站点根地址。
 * 这里改成：cookie 用 context.cookies() 直接取，localStorage 从已经开着的页面里读，一个新标签页都不开。
 * 写出的文件格式和 Playwright 的 storageState 一致，框架下次启动照样能加载。
 */
export async function saveLoginState(session, rawOpts = {}) {
    const { page = null, profilesDir = null } = isPlainObject(rawOpts) ? rawOpts : {};
    const context = session && session.context;
    if (!context) throw new Error('saveLoginState: 浏览器上下文不存在');
    const cookies = await context.cookies();
    const origins = [];
    const pages = [];
    try { pages.push(...(typeof context.pages === 'function' ? context.pages() : [])); } catch { /* ignore */ }
    const isOpen = (x) => x && !(typeof x.isClosed === 'function' && x.isClosed());
    const target = (isOpen(page) ? page : null) || pages.find((x) => isOpen(x) && /^https?:/.test(x.url())) || null;
    if (target) {
        try {
            const origin = new URL(target.url()).origin;
            const localStorage = await target.evaluate(() => {
                const out = [];
                for (let i = 0; i < window.localStorage.length; i += 1) {
                    const name = window.localStorage.key(i);
                    out.push({ name, value: window.localStorage.getItem(name) });
                }
                return out;
            });
            origins.push({ origin, localStorage });
        } catch { /* 页面正在跳转时读不到，下一次保存再读 */ }
    }
    const sessionProfilesDir = profilesDir
        || (isPlainObject(session.options) && session.options.profilesDir)
        || null;
    let cur = (typeof session.storageStatePath === 'string' && session.storageStatePath.trim() && !session.storageStatePath.includes('\0'))
        ? session.storageStatePath.trim()
        : null;
    if (!cur) {
        const resolvedPaths = statePaths(session.profileId, sessionProfilesDir);
        if (!resolvedPaths) {
            throw Object.assign(new Error('saveLoginState: 非法 profileId'), {
                code: 'ERR_CAMOUFOX_PROFILE_ID_INVALID',
            });
        }
        cur = resolvedPaths.cur;
    }
    atomicWriteFileSync(cur, JSON.stringify({ cookies, origins }, null, 2), 0o600);
    return { path: cur, cookies: cookies.length, origins: origins.length };
}
