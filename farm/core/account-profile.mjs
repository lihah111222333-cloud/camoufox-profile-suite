/**
 * account-profile.mjs —— 账号级持久化 profile（一个账号固定一个浏览器身份）
 *
 * 通用浏览器持久化会话、.camoufox-leases~ 锁保护、保活 prefs（privacy.purge_trackers.enabled=false）
 * 与 AGENTS.md §5 优雅关闭保存逻辑已下沉至 L0 `fingerprint/src/camoufox/browser-session-engine.mjs`；
 * 本模块仅保留 farm/Google 专属业务（identity-store、tunnels.json/账本出口、出口探活、Google SID 计数、
 * netd 加密 DNS 传输钩子与历史原生目录认领），100% 保持既有导出兼容。
 */
import { createRequire } from 'node:module';
import { isIP } from 'node:net';
import { COUNTRY_MATRIX } from './env-matrix.js';
import {
    COUNTRY_GEO_PROFILE_CATALOG,
    expandCompatibleLanguages,
    buildAcceptLanguageHeader,
} from '../../fingerprint/src/camoufox/device-presets.js';
import {
    SESSION_KEEP_PREFS,
    PROXY_HARDENING_PREFS,
    DEFAULT_LEGACY_ACCOUNT_WINDOW,
    isSafeProfileId,
    resolveSafeChildPath,
    defaultProfilesDir,
    profileIdForAccount,
    canonicalizeBcp47Tag,
    canonicalizeLocaleList,
    isPidAlive,
    atomicWriteFileSync,
    normalizeCamoufoxProxy,
    mergeSessionKeepPrefs,
    mergeProxyHardeningPrefs,
    stripConflictingSessionKeepPrefsText,
    resolveLeaseCandidateDirs,
    inspectProfileLease,
    forceClearLeaseDir,
    clearStaleLease,
    recoverStaleLeaseIfDead,
    extractPersistedWindowSpec,
    extractPersistedScreenSpec,
    resolveAccountReuseWindow,
    hasFrozenProfileIdentity,
    saveStorageState,
    saveLoginState,
    gracefulStopSession,
    openPersistentSession,
} from '../../fingerprint/src/camoufox/browser-session-engine.mjs';

const require = createRequire(import.meta.url);
const NETD_BRIDGE_IMPORT = '../../fingerprint/src/transport/netd-bridge.mjs';

export {
    SESSION_KEEP_PREFS,
    PROXY_HARDENING_PREFS,
    DEFAULT_LEGACY_ACCOUNT_WINDOW,
    isSafeProfileId,
    profileIdForAccount,
    canonicalizeBcp47Tag,
    canonicalizeLocaleList,
    isPidAlive,
    normalizeCamoufoxProxy,
    mergeSessionKeepPrefs,
    mergeProxyHardeningPrefs,
    stripConflictingSessionKeepPrefsText,
    resolveLeaseCandidateDirs,
    inspectProfileLease,
    forceClearLeaseDir,
    clearStaleLease,
    recoverStaleLeaseIfDead,
    extractPersistedWindowSpec,
    extractPersistedScreenSpec,
    resolveAccountReuseWindow,
    hasFrozenProfileIdentity,
    saveStorageState,
    saveLoginState,
    gracefulStopSession,
};

function isPlainObject(value) {
    return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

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
 * 打开（或复用）账号专属 profile（farm/Google 业务门面，底层持久化会话与锁保护委托给 L0 browser-session-engine）。
 * 返回 { session, profileId, identityId, reused, recovered?, networkEngine, gracefulStop, saveStorageState, ... }
 */
export async function openAccountProfile({ key = null, identityId = null, proxy = null, options = {}, log = () => {}, skipProbe = false } = {}) {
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

    // 出口解析优先级：显式 proxy > 身份记录 exit > 旧账本 exit > profile 持久绑定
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

    const transportHook = {
        shouldPrepareOnCreate: ({ effectiveProxy, options: opts }) => Boolean(
            effectiveProxy
            && shouldUseNetdEncryptedDns(opts)
            && parseProxyForNetdBridge(effectiveProxy)?.kind === 'socks5'
        ),
        prepare: ({ profileId: pid, safeName: sName, upstreamProxy, options: opts, log: l }) =>
            startNetdEncryptedDnsForProfile({
                profileId: pid,
                safeName: sName,
                upstreamProxy,
                options: opts,
                log: l,
            }),
        formatProxyUrl: formatNetdEngineProxyUrl,
    };

    const onPrepareCreateOptions = async (createOptions, { effectiveProxy, log: l }) => {
        if (createOptions.country || createOptions.timezoneId || !effectiveProxy) {
            return createOptions;
        }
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
            l('新 profile 按代理出口推断地域: country=' + inferredCc + (inferredTz ? ' tz=' + inferredTz : ''));
            return {
                ...createOptions,
                country: inferredCc,
                ...(inferredTz ? { timezoneId: inferredTz } : {}),
            };
        }
        return createOptions;
    };

    const onBeforeReuse = async ({ profileId: pid, allowMigration, client, baseLaunchOptions, effectiveProxy, log: l }) => {
        try {
            const geoSync = await syncReusedProfileGeoMetadata(pid, {
                profilesDir: baseLaunchOptions.profilesDir,
                timezoneId: options.timezoneId || null,
                locale: options.locale || null,
                country: options.country || null,
                exitGroup: resolvedExitGroup || (identity && identity.exit) || null,
                proxy: effectiveProxy,
                allowIdentityMigration: allowMigration,
            }, client);
            if (geoSync.updated) {
                l('已同步复用 profile 的时区/语言元数据: tz=' + (geoSync.timezoneId || '-') + ' locale=' + JSON.stringify(geoSync.locale || null));
            }
        } catch (e) {
            l('同步复用 profile 时区/语言元数据失败: ' + String(e.message).slice(0, 80));
        }
    };

    const opened = await openPersistentSession({
        key,
        profileId,
        profileName: safeName,
        proxy,
        options,
        log,
        transportHook,
        onPrepareCreateOptions,
        onBeforeReuse,
    });

    return {
        ...opened,
        identityId: identity ? identity.identityId : null,
    };
}

/**
 * 列出某个账号专属 profileId（acct-…）名下已有的原生 profile，按创建时间升序。
 */
export function listNativeProfiles(acctProfileId, rawOpts = {}) {
    const fs = require('node:fs');
    const path = require('node:path');
    const { profilesDir = null } = isPlainObject(rawOpts) ? rawOpts : {};
    const dir = profilesDir || defaultProfilesDir();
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
    const dir = profilesDir || defaultProfilesDir();
    const profDir = resolveSafeChildPath(dir, nativeProfileId);
    if (!profDir) return null;
    return { dir, cur: path.join(profDir, 'storage-state.json'), good: path.join(profDir, 'storage-state.good.json') };
}

/** 「最后一份好的」保护 —— 保存之后调用。 */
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
