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

export const PROXY_HARDENING_PREFS = Object.freeze({
    'network.proxy.socks_remote_dns': true,
    'network.proxy.failover_direct': false,
    'network.trr.mode': 5,
});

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

/** 兜底：直接删掉该 profile 的租约目录（含 ~native-exit-unconfirmed 标记）。 */
export function forceClearLeaseDir(profileId, log = () => {}) {
    const fs = require('node:fs');
    const path = require('node:path');
    const os = require('node:os');
    const dirs = [
        process.env.CAMOUFOX_PROFILES_DIR ? path.join(process.env.CAMOUFOX_PROFILES_DIR, '.camoufox-leases~', profileId) : null,
        process.env.GMAIL_CREATOR_STATE_DIR ? path.join(process.env.GMAIL_CREATOR_STATE_DIR, 'profiles', '.camoufox-leases~', profileId) : null,
        path.join(os.homedir(), '.local', 'state', 'gmail-account-creator', 'profiles', '.camoufox-leases~', profileId),
        path.join(os.homedir(), '.camoufox-profiles', '.camoufox-leases~', profileId),
    ].filter(Boolean);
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
        const localeValue = nextLocales.length > 1 ? nextLocales : nextLocales[0];
        const acceptLang = nextLocales.join(',');
        if (
            JSON.stringify(updated.locale) !== JSON.stringify(localeValue)
            || updated.resolvedLocale !== nextLocales[0]
            || JSON.stringify(updated.resolvedLanguages) !== JSON.stringify(nextLocales)
            || updated.acceptLanguage !== acceptLang
        ) {
            updated.locale = localeValue;
            updated.resolvedLocale = nextLocales[0];
            updated.resolvedLanguages = nextLocales;
            updated.acceptLanguage = acceptLang;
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
 * 只在 PID 确实不存在时删，避免误删正在跑的实例。
 */
export function clearStaleLease(profileId, log = () => {}) {
    try {
        const fs = require('node:fs');
        const path = require('node:path');
        const os = require('node:os');
        const candidates = [
            process.env.CAMOUFOX_PROFILES_DIR ? path.join(process.env.CAMOUFOX_PROFILES_DIR, '.camoufox-leases~', profileId) : null,
            process.env.GMAIL_CREATOR_STATE_DIR ? path.join(process.env.GMAIL_CREATOR_STATE_DIR, 'profiles', '.camoufox-leases~', profileId) : null,
            path.join(os.homedir(), '.local', 'state', 'gmail-account-creator', 'profiles', '.camoufox-leases~', profileId),
            path.join(os.homedir(), '.camoufox-profiles', '.camoufox-leases~', profileId),
        ].filter(Boolean);
        for (const dir of candidates) {
            if (!fs.existsSync(dir)) continue;
            const markers = fs.readdirSync(dir).filter((f) => /^\d+-/.test(f));
            const alive = markers.some((f) => {
                const pid = Number(f.split('-')[0]);
                if (!pid) return false;
                try { process.kill(pid, 0); return true; } catch { return false; }
            });
            if (alive) { log('租约仍被活进程持有，不清理'); return false; }
            fs.rmSync(dir, { recursive: true, force: true });
            log('已清理死进程留下的租约: ' + dir);
            return true;
        }
    } catch (e) { log('清理租约失败: ' + String(e.message).slice(0, 80)); }
    return false;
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
    const mod = await import(ROOT_IMPORT);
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
    const baseLaunchOptions = mergeProxyHardeningPrefs({
        ...options,
        headless: effectiveHeadless,
        ...(effectiveOs !== undefined ? { os: effectiveOs } : {}),
        ...(normalizedOptionProxy !== undefined ? { proxy: normalizedOptionProxy } : {}),
        ...(normalizedLocale.length ? { locale: normalizedLocale } : {}),
    }, Boolean(effectiveProxy));

    try {
        const session = await createAndStartProfile(safeName, camoufoxProxy, { ...baseLaunchOptions, profileId });
        log('新 profile ' + profileId);
        return { session, profileId, identityId: identity ? identity.identityId : null, reused: false };
    } catch (err) {
        const isExist = err && (err.code === 'EEXIST' || /already exists/i.test(String(err.message || '')));
        if (!isExist) throw err;
        log('profile ' + profileId + ' 已存在，复用（指纹与登录态都保留）');

        let client = null;
        try {
            client = await import('../../fingerprint/src/camoufox/client.js');
        } catch {
            client = null;
        }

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
        const reuseOptions = mergeProxyHardeningPrefs(
            baseLaunchOptions,
            Boolean(effectiveProxy || geoSync.hasPersistedProxy),
        );
        const startOpts = profilesDir ? { ...reuseOptions, profilesDir } : { ...reuseOptions };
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
            if (!recoverable) throw startErr;
            if (!clearStaleLease(profileId, log) && !forceClearLeaseDir(profileId, log)) throw startErr;
            const retry = new CamoufoxProfile(profileId, startOpts);
            await retry.start();
            return { session: retry, profileId, identityId: identity ? identity.identityId : null, reused: true, recovered: true };
        }
        return { session: mgr, profileId, identityId: identity ? identity.identityId : null, reused: true };
    }
}