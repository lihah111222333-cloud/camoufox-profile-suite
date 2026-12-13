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
import { COUNTRY_MATRIX, normalizeLocaleList, resolveDefaultHeadless } from './env-matrix.js';
const require = createRequire(import.meta.url);

const ROOT_IMPORT = '../../fingerprint/src/camoufox/profile.js';
const NETD_BRIDGE_IMPORT = '../../fingerprint/desktop/netd-bridge.mjs';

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

function readPersistedProfileProxy(profileId, profilesDir, clientMod) {
    try {
        if (!clientMod || typeof clientMod.getProfileMetadataPath !== 'function') return null;
        const metaPath = profilesDir
            ? clientMod.getProfileMetadataPath(profileId, profilesDir)
            : clientMod.getProfileMetadataPath(profileId);
        if (!metaPath) return null;
        const fs = require('node:fs');
        if (!fs.existsSync(metaPath)) return null;
        const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        return meta && meta.proxy ? meta.proxy : null;
    } catch {
        return null;
    }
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
    const base = options && typeof options === 'object' ? { ...options } : {};
    base.firefox_user_prefs = {
        ...SESSION_KEEP_PREFS,
        ...(base.firefox_user_prefs || {}),
    };
    return base;
}

/** 存在代理时强制合并防直连/防 DNS 泄漏 prefs，保留调用方其余 firefox_user_prefs */
export function mergeProxyHardeningPrefs(options = {}, hasProxy = false) {
    const base = options && typeof options === 'object' ? { ...options } : {};
    if (!hasProxy) return base;
    base.firefox_user_prefs = {
        ...(base.firefox_user_prefs || {}),
        ...PROXY_HARDENING_PREFS,
    };
    return base;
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
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(out) || /^[0-9a-f:]{6,}$/i.test(out)) return { state: 'ALIVE', ip: out };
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

function isPidAlive(pid) {
    const num = Number(pid);
    if (!Number.isInteger(num) || num <= 0) return false;
    try {
        process.kill(num, 0);
        return true;
    } catch (err) {
        return err?.code === 'EPERM';
    }
}

export function resolveLeaseCandidateDirs(profileId, { profilesDir = null } = {}) {
    const path = require('node:path');
    const os = require('node:os');
    const cleanId = String(profileId || '').trim();
    if (!cleanId || cleanId === '.' || cleanId === '..' || /[\\/]/.test(cleanId)) {
        return [];
    }
    const raw = [
        profilesDir ? path.join(profilesDir, '.camoufox-leases~', cleanId) : null,
        process.env.CAMOUFOX_PROFILES_DIR ? path.join(process.env.CAMOUFOX_PROFILES_DIR, '.camoufox-leases~', cleanId) : null,
        process.env.GMAIL_CREATOR_STATE_DIR ? path.join(process.env.GMAIL_CREATOR_STATE_DIR, 'profiles', '.camoufox-leases~', cleanId) : null,
        path.join(os.homedir(), '.local', 'state', 'gmail-account-creator', 'profiles', '.camoufox-leases~', cleanId),
        path.join(os.homedir(), '.camoufox-profiles', '.camoufox-leases~', cleanId),
    ].filter(Boolean);
    const seen = new Set();
    const out = [];
    for (const dir of raw) {
        const resolved = path.resolve(dir);
        if (seen.has(resolved)) continue;
        seen.add(resolved);
        out.push(resolved);
    }
    return out;
}

/**
 * 检查 profile 的本机租约目录状态，明确区分活进程持锁与死进程/异常退出残留。
 * 返回 { status: 'missing' | 'active' | 'unconfirmed' | 'stale', pid, activePids, deadPids, markers, unconfirmed, dir, existingDirs }
 */
export function inspectProfileLease(profileId, { profilesDir = null } = {}) {
    const fs = require('node:fs');
    const candidates = resolveLeaseCandidateDirs(profileId, { profilesDir });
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
            if (isPidAlive(pid)) {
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
export function forceClearLeaseDir(profileId, log = () => {}) {
    const fs = require('node:fs');
    const dirs = resolveLeaseCandidateDirs(profileId);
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

/**
 * 复用已有 profile 时同步更新持久化 profile.json 的时区 / 语言 / 国家元数据，
 * 避免换出口或显式传入 timezoneId/locale 后继续沿用旧出口的 geo/locale。
 */
export async function syncReusedProfileGeoMetadata(
    profileId,
    { profilesDir = undefined, timezoneId = null, locale = null, country = null, exitGroup = null, proxy = null } = {},
    clientMod = null,
) {
    const fs = require('node:fs');
    const client = clientMod || await import('../../fingerprint/src/camoufox/client.js');
    if (typeof client.getProfileMetadataPath !== 'function') return { updated: false, hasPersistedProxy: false };

    const metaPath = profilesDir
        ? client.getProfileMetadataPath(profileId, profilesDir)
        : client.getProfileMetadataPath(profileId);
    if (!metaPath || !fs.existsSync(metaPath)) return { updated: false, hasPersistedProxy: false };

    let existing;
    try {
        existing = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    } catch {
        return { updated: false, hasPersistedProxy: false };
    }
    if (!existing || typeof existing !== 'object') return { updated: false, hasPersistedProxy: false };

    const hasPersistedProxy = Boolean(existing.proxy);
    const explicitCountry = country ? String(country).trim().toUpperCase() : null;
    const inferredCountry = explicitCountry || exitCountryFromTunnels({ group: exitGroup, proxy });
    const matrix = inferredCountry ? (COUNTRY_MATRIX[inferredCountry] || null) : null;

    const existingCountry = existing.country ? String(existing.country).trim().toUpperCase() : null;
    const countryChanged = Boolean(inferredCountry && inferredCountry !== existingCountry);

    const nextTimezone = timezoneId || (countryChanged && matrix ? matrix.timezone : null);
    const forcedLocales = normalizeLocaleList(locale);
    const nextLocales = forcedLocales.length
        ? forcedLocales
        : (countryChanged && matrix ? [...matrix.languages] : []);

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
        // 2026-12-12 的坑：这里以前拿「字符串」和「数组」直接比，每次复用都被判成变了，然后把 locale 改写成数组、
        // acceptLanguage 去掉 q 值写回去（'en-US,en;q=0.9' → 'en-US,en'）。同一台设备前后两次会话的 Accept-Language 不一样，
        // yki539039 / kzw373718 复用打开后 15~18 分钟被 Google 登出。现在按语义比较：没变就一个字都不写；
        // 已经被改坏过的（非首位的语言没有 q 值）在这里顺手按建号时的写法（0.9 起每次降 0.1）恢复。
        const lower = (arr) => arr.map((x) => String(x).toLowerCase());
        const sameLocales = (a, b) => JSON.stringify([...new Set(lower(normalizeLocaleList(a)))]) === JSON.stringify([...new Set(lower(b))]);
        const acceptLang = nextLocales.map((l, i) => (i === 0 ? l : l + ';q=' + Math.max(0.1, 0.9 - 0.1 * (i - 1)).toFixed(1))).join(',');
        const normAcc = (v) => String(v || '').replace(/\s/g, '').toLowerCase();
        const parts = normAcc(updated.acceptLanguage).split(',').filter(Boolean);
        const acceptBroken = parts.length >= 2 && parts.slice(1).every((x) => !x.includes('q='));
        const localeChanged = !sameLocales(updated.resolvedLanguages || updated.locale, nextLocales);
        // 语言列表真变了（换出口国家）→ 按新语言重写；语言没变但旧值丢了 q 值 → 恢复成建号写法；其余情况一个字不动
        const acceptChanged = localeChanged || (acceptBroken && normAcc(updated.acceptLanguage) !== normAcc(acceptLang));
        if (localeChanged || updated.resolvedLocale !== nextLocales[0] || acceptChanged) {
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
    const tmpPath = `${metaPath}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tmpPath, JSON.stringify(updated, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmpPath, metaPath);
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
 * 只在确认所有候选目录都无活 PID 时删，避免误删正在跑的实例。
 */
export function clearStaleLease(profileId, log = () => {}, { profilesDir = null } = {}) {
    try {
        const fs = require('node:fs');
        const info = inspectProfileLease(profileId, { profilesDir });
        if (info.status === 'missing') return false;
        if (info.status === 'active') {
            log('租约仍被活进程持有，不清理 (PID=' + info.pid + ')');
            return false;
        }
        let cleared = false;
        for (const dir of info.existingDirs) {
            if (!fs.existsSync(dir)) continue;
            fs.rmSync(dir, { recursive: true, force: true });
            log('已清理死进程留下的租约: ' + dir);
            cleared = true;
        }
        return cleared;
    } catch (e) {
        log('清理租约失败: ' + String(e.message).slice(0, 80));
        return false;
    }
}

/**
 * 仅在确认无活进程持锁时清理死租约/残留标记；
 * 若检测到活 PID，绝对不调用 forceClearLeaseDir，直接抛出 ERR_CAMOUFOX_PROFILE_BUSY。
 */
export function recoverStaleLeaseIfDead(profileId, { profilesDir = null, log = () => {}, originalError = null } = {}) {
    const fs = require('node:fs');
    const info = inspectProfileLease(profileId, { profilesDir });
    if (info.status === 'active') {
        log('拒绝清理：租约正被活进程持有 (PID=' + info.pid + ')');
        throw Object.assign(
            new Error(`Profile ${profileId} 租约正被活进程持有 (PID=${info.pid})，禁止删除或双开`),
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
        if (pr.state === 'ALIVE') log('出口探活 ALIVE ' + (pr.ip || ''));
    }

    // Camoufox socks5Auth 仅认 socks5://；代理存在时强制合并防直连/防 DNS 泄漏 prefs
    const camoufoxProxy = normalizeCamoufoxProxy(proxy);
    const normalizedOptionProxy = options.proxy ? normalizeCamoufoxProxy(options.proxy) : undefined;
    const effectiveProxy = camoufoxProxy || normalizedOptionProxy || null;
    const normalizedLocale = options.locale ? normalizeLocaleList(options.locale) : [];
    const effectiveHeadless = resolveDefaultHeadless(options.headless);
    const effectiveOs = options.os || process.env.FARM_OS || undefined;
    const {
        useNetdEncryptedDns: _useNetdEncryptedDns,
        netdNetworkConfig: _netdNetworkConfig,
        _startNetworkEngine,
        _detectNetdAvailability,
        _profileModule,
        _clientModule,
        ...cleanOptions
    } = options;
    const baseLaunchOptions = mergeSessionKeepPrefs(mergeProxyHardeningPrefs({
        ...cleanOptions,
        headless: effectiveHeadless,
        ...(effectiveOs !== undefined ? { os: effectiveOs } : {}),
        ...(normalizedOptionProxy !== undefined ? { proxy: normalizedOptionProxy } : {}),
        ...(normalizedLocale.length ? { locale: normalizedLocale } : {}),
    }, Boolean(effectiveProxy)));
    // 调用方传了同名 pref 时以调用方为准，所以日志按实际生效值说，不无条件写「已关闭」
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

    if (!wantNetdOnCreate) {
        try {
            const session = await createAndStartProfile(safeName, camoufoxProxy, { ...baseLaunchOptions, profileId });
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
            profileData = await client.createProfile(safeName, camoufoxProxy, { ...baseLaunchOptions, profileId });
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

    {
        log('profile ' + profileId + ' 已存在，复用（指纹与登录态都保留）');

        // 复用前把出口更新到该 profile（换出口不该换指纹），且传规范化后的 socks5://
        if (effectiveProxy && client && typeof client.updateProfileProxy === 'function') {
            try {
                await client.updateProfileProxy([profileId], effectiveProxy, baseLaunchOptions);
                log('已把出口更新到该 profile');
            } catch (e) { log('更新出口失败（继续用旧出口）: ' + String(e.message).slice(0, 80)); }
        }

        // 若换了出口国家或调用方显式传了 timezoneId/locale，同步刷新持久化 profile.json 的时区/语言元数据
        let geoSync = { updated: false, hasPersistedProxy: false };
        try {
            geoSync = await syncReusedProfileGeoMetadata(profileId, {
                profilesDir: baseLaunchOptions.profilesDir,
                timezoneId: options.timezoneId || null,
                locale: options.locale || null,
                country: options.country || null,
                exitGroup: resolvedExitGroup || (identity && identity.exit) || null,
                proxy: effectiveProxy,
            }, client);
            if (geoSync.updated) {
                log('已同步复用 profile 的时区/语言元数据: tz=' + (geoSync.timezoneId || '-') + ' locale=' + JSON.stringify(geoSync.locale || null));
            }
        } catch (e) {
            log('同步复用 profile 时区/语言元数据失败: ' + String(e.message).slice(0, 80));
        }

        const profilesDir = baseLaunchOptions.profilesDir || undefined;
        const upstreamProxyForNetd = effectiveProxy || readPersistedProfileProxy(profileId, profilesDir, client);
        const reuseOptions = mergeProxyHardeningPrefs(
            baseLaunchOptions,
            Boolean(upstreamProxyForNetd || geoSync.hasPersistedProxy),
        );
        const networkEngine = await startNetdEncryptedDnsForProfile({
            profileId,
            safeName,
            upstreamProxy: upstreamProxyForNetd,
            options,
            log,
        });
        const runtimeProxy = formatNetdEngineProxyUrl(networkEngine);
        const startOpts = {
            ...reuseOptions,
            ...(profilesDir ? { profilesDir } : {}),
            ...(runtimeProxy ? { proxy: runtimeProxy } : {}),
        };
        const mgr = new CamoufoxProfile(profileId, startOpts);
        try {
            await mgr.start();
        } catch (startErr) {
            // 复用时撞到的两种"上次没干净退出"的残留：
            //  ① in use by an active owner —— 租约没释放（进程被 kill）
            //  ② ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED —— 上次启动中途崩了，留下 ~native-exit-unconfirmed 标记
            // 两种都走"PID 已死才清"的自救，然后重试一次。
            const msg = String(startErr && startErr.message || '');
            const recoverable = /in use by an active owner/i.test(msg)
                || startErr?.code === 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED'
                || /native browser exit is unconfirmed/i.test(msg);
            if (!recoverable) {
                try { await networkEngine?.close?.(); } catch { /* ignore */ }
                throw startErr;
            }
            let leaseRecovery;
            try {
                leaseRecovery = recoverStaleLeaseIfDead(profileId, {
                    profilesDir: startOpts.profilesDir || null,
                    log,
                    originalError: startErr,
                });
            } catch (leaseErr) {
                try { await networkEngine?.close?.(); } catch { /* ignore */ }
                throw leaseErr;
            }
            if (!leaseRecovery.recovered) {
                try { await networkEngine?.close?.(); } catch { /* ignore */ }
                throw startErr;
            }
            const retry = new CamoufoxProfile(profileId, startOpts);
            try {
                await retry.start();
            } catch (retryErr) {
                try { await networkEngine?.close?.(); } catch { /* ignore */ }
                throw retryErr;
            }
            attachNetworkEngineLifecycle(retry, networkEngine, log);
            return { session: retry, profileId, identityId: identity ? identity.identityId : null, reused: true, recovered: true, networkEngine };
        }
        attachNetworkEngineLifecycle(mgr, networkEngine, log);
        return { session: mgr, profileId, identityId: identity ? identity.identityId : null, reused: true, networkEngine };
    }
}

/** 账号专属 profile 的存放目录（与 clearStaleLease 的默认候选一致） */
function defaultAccountProfilesDir() {
    const path = require('node:path');
    const os = require('node:os');
    if (process.env.CAMOUFOX_PROFILES_DIR) return process.env.CAMOUFOX_PROFILES_DIR;
    if (process.env.GMAIL_CREATOR_STATE_DIR) return path.join(process.env.GMAIL_CREATOR_STATE_DIR, 'profiles');
    return path.join(os.homedir(), '.local', 'state', 'gmail-account-creator', 'profiles');
}

/**
 * 列出某个账号专属 profileId（acct-…）名下已有的原生 profile，按创建时间升序。
 * 两种都算：目录名本身就是这个 id（openAccountBrowser 新建的），或目录里 profile.json 的 title 等于它
 * （2026-12-12 之前的运维脚本每开一次浏览器就随机新建一个目录，标题写的就是 acct id）。
 * 返回 [{ id, created, stateBytes, cookies, deviceModel }]。
 */
export function listNativeProfiles(acctProfileId, { profilesDir = null } = {}) {
    const fs = require('node:fs');
    const path = require('node:path');
    const dir = profilesDir || defaultAccountProfilesDir();
    const out = [];
    let names = [];
    try { names = fs.readdirSync(dir); } catch { return out; }
    for (const name of names) {
        const metaPath = path.join(dir, name, 'profile.json');
        if (!fs.existsSync(metaPath)) continue;
        let j;
        try { j = JSON.parse(fs.readFileSync(metaPath, 'utf8')); } catch { continue; }
        if (name !== String(acctProfileId) && String(j.title || '') !== String(acctProfileId)) continue;
        const st = path.join(dir, name, 'storage-state.json');
        let stateBytes = 0, cookies = 0;
        try {
            stateBytes = fs.statSync(st).size;
            cookies = (JSON.parse(fs.readFileSync(st, 'utf8')).cookies || []).length;
        } catch { /* 还没有登录态文件 */ }
        out.push({ id: name, created: String(j.createdAt || ''), stateBytes, cookies, deviceModel: j.deviceModel || null });
    }
    return out.sort((a, b) => (a.created < b.created ? -1 : a.created > b.created ? 1 : 0));
}

/**
 * 打开一个账号的浏览器，并保证「同一个账号永远是同一台设备、同一份登录态」。
 *   - 账号名下已有原生 profile（老脚本留下的随机目录）→ 认领最早那个带登录态的，走复用；
 *   - 名下还没有（新账号）→ 用账号推导的稳定 id 新建，之后每次打开都是复用。
 * 登录态不需要调用方保存或注入：启动时框架按 profile 自动加载 storage-state，正常 stop 时自动写回。
 * 返回 { session, profileId, nativeProfileId, reused, adopted }
 */
export async function openAccountBrowser({ email, proxy = null, options = {}, log = () => {}, nativeProfileId = null, profilesDir = null }) {
    if (!email) throw new Error('openAccountBrowser 需要 email');
    const acctId = profileIdForAccount(email);
    const existing = listNativeProfiles(acctId, { profilesDir });
    let pick = nativeProfileId || null;
    if (!pick) {
        const withState = existing.filter((x) => x.stateBytes > 100);
        pick = (withState[0] || existing[0] || { id: acctId }).id;
    }
    const adopted = pick !== acctId;
    if (adopted) log('账号 ' + acctId + ' 认领原生 profile ' + pick + '（名下已有 ' + existing.length + ' 个，取最早带登录态的那个）');
    else log('账号 ' + acctId + ' 用稳定 id 作为 profile，之后每次打开都复用');
    // 打开前先看看当前登录态是不是已经空了（被登出后又被落盘），是就用最后一份好的恢复
    restoreGoodStorageState(pick, { log });
    const r = await openAccountProfile({ key: email, proxy, options: { ...options, profileId: pick }, log });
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

/**
 * 判断「一个账号现在能不能用这条出口打开」。
 *   硬条件是隧道一致；地址允许在同一运营商、同一城市内漂移
 *   （2026-12-12 实测 yki539039：同一条隧道 11 小时内出现 4 个地址，都是 AS45899 VNPT / 胡志明市，登录态无损）。
 *   record —— 账本里该账号的合并记录（exit / exitIp / exitOrg / exitCity…）；current —— { sn, ip }（ip 为空表示探活不通）。
 *   verdict: same（地址没变）| drift（地址变了，运营商和城市没变）| foreign（隧道不同，或运营商/城市变了）| dead（探活不通）| unknown（账本没记录或查不到）
 */
export async function judgeExit(record, current, log = () => {}) {
    const wantSn = String(record.exit || ''), wantIp = String(record.exitIp || '');
    const curSn = String(current.sn || ''), curIp = String(current.ip || '');
    if (!wantSn || !wantIp) return { verdict: 'unknown', reason: '账本里没有建号隧道或建号 IP' };
    if (curSn && curSn !== wantSn) return { verdict: 'foreign', reason: '隧道变了（建号 ' + wantSn + '，现在 ' + curSn + '）' };
    if (!curIp) return { verdict: 'dead', reason: '建号隧道 ' + wantSn + ' 此刻不通' };
    if (curIp === wantIp) return { verdict: 'same', reason: '出口与建号一致', prevIp: wantIp };
    const want = record.exitOrg || record.exitCity
        ? { org: String(record.exitOrg || ''), city: String(record.exitCity || ''), region: String(record.exitRegion || ''), country: String(record.exitCountry || '') }
        : await exitMeta(wantIp);
    const now = await exitMeta(curIp);
    if (!want || !now) return { verdict: 'unknown', reason: '查不到运营商/城市，无法判断（建号 ' + wantIp + '，现在 ' + curIp + '）', prevIp: wantIp };
    const sameCarrier = normKey(want.org) && normKey(now.org) && normKey(want.org) === normKey(now.org)
        && normKey(want.city) === normKey(now.city) && normKey(want.country) === normKey(now.country);
    if (sameCarrier) {
        log('出口地址漂移：' + wantIp + ' → ' + curIp + '，' + now.org + ' / ' + now.city + ' 没变，放行');
        return { verdict: 'drift', reason: '同运营商同城市内漂移', prevIp: wantIp, ...now };
    }
    return { verdict: 'foreign', reason: '运营商或城市变了（建号 ' + wantIp + ' ' + want.org + ' / ' + want.city + '，现在 ' + curIp + ' ' + now.org + ' / ' + now.city + '）', prevIp: wantIp, ...now };
}

const LOGIN_COOKIE_PREFIXES = ['SID', 'HSID', 'SSID', 'APISID', 'SAPISID', '__Secure-1PSID', '__Secure-3PSID', '__Secure-1PSIDTS', 'LSID'];

/** 一份登录态里「登录 cookie」的条数（SID 家族）；0 就是已经登出 */
export function countLoginCookies(statePath) {
    try {
        const cookies = JSON.parse(require('node:fs').readFileSync(statePath, 'utf8')).cookies || [];
        return cookies.filter((c) => LOGIN_COOKIE_PREFIXES.some((p) => String(c.name || '').startsWith(p))).length;
    } catch { return 0; }
}

function statePaths(nativeProfileId, profilesDir = null) {
    const path = require('node:path');
    const dir = profilesDir || defaultAccountProfilesDir();
    return { dir, cur: path.join(dir, nativeProfileId, 'storage-state.json'), good: path.join(dir, nativeProfileId, 'storage-state.good.json') };
}

/**
 * 「最后一份好的」保护 —— 保存之后调用。
 * 2026-12-12 的教训：yki539039 在浏览器开着时被 Google 登出，周期落盘把 37 条登录 cookie 的那份直接覆盖成了 3 条登出态，
 * 关闭时那份好的再也找不回。所以：这一份还登录着（登录 cookie 够多）才更新 .good.json；已经登出就不动它。
 */
export function trackGoodStorageState(nativeProfileId, { minSid = 6, profilesDir = null } = {}) {
    const fs = require('node:fs');
    const { cur, good } = statePaths(nativeProfileId, profilesDir);
    if (!fs.existsSync(cur)) return { kept: false, sid: 0 };
    const sid = countLoginCookies(cur);
    if (sid >= minSid) { fs.copyFileSync(cur, good); fs.chmodSync(good, 0o600); return { kept: true, sid }; }
    return { kept: false, sid, goodSid: fs.existsSync(good) ? countLoginCookies(good) : 0 };
}

/** 打开之前调用：当前登录态已经空了、而 .good.json 还有一份好的，就用好的恢复 */
export function restoreGoodStorageState(nativeProfileId, { minSid = 6, profilesDir = null, log = () => {} } = {}) {
    const fs = require('node:fs');
    const { cur, good } = statePaths(nativeProfileId, profilesDir);
    if (!fs.existsSync(good)) return false;
    const curSid = countLoginCookies(cur);
    if (curSid >= minSid) return false;
    const goodSid = countLoginCookies(good);
    if (goodSid < minSid) return false;
    fs.copyFileSync(good, cur); fs.chmodSync(cur, 0o600);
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
export async function saveLoginState(session, { page = null } = {}) {
    const fs = require('node:fs');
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
    const { cur } = statePaths(session.profileId);
    const tmp = cur + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify({ cookies, origins }, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, cur);
    return { path: cur, cookies: cookies.length, origins: origins.length };
}
