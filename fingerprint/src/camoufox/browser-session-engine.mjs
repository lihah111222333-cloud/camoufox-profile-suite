// SPDX-License-Identifier: AGPL-3.0-or-later
// L0 Pure Browser Persistent Session Engine:
//   - Deterministic profile IDs & symlink-safe path resolution
//   - `.camoufox-leases~` live-PID lock inspection & safe dead-PID stale recovery
//   - Session keepalive prefs (`privacy.purge_trackers.enabled=false`) & proxy hardening prefs
//   - ProfileSpecV2 fail-closed pre-launch validation & frozen identity/window protection
//   - Tab-less `saveStorageState()` / `saveLoginState()` and `AGENTS.md §5` compliant `gracefulStopSession()`
//   - Self-contained L0 module depending only on Node built-ins and sibling camoufox primitives.

import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { threadId } from 'node:worker_threads';
import { parseHeadlessMode } from './display-mode.js';
import {
    computeIdentitySha256,
    detectInstalledCamoufoxVersion,
    validateSpecBeforeLaunch,
} from './profile-spec-v2.mjs';

function isPlainObject(value) {
    return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

export const SESSION_KEEP_PREFS = Object.freeze({
    'privacy.purge_trackers.enabled': false,
    'privacy.bounceTrackingProtection.mode': 0,
});

export const PROXY_HARDENING_PREFS = Object.freeze({
    'network.proxy.socks_remote_dns': true,
    'network.proxy.failover_direct': false,
    'network.trr.mode': 5,
});

export const DEFAULT_LEGACY_ACCOUNT_WINDOW = Object.freeze([1360, 900]);

const SESSION_KEEP_PREF_KEYS = new Set(Object.keys(SESSION_KEEP_PREFS));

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

export function resolveSafeChildPath(rootDir, childSegment) {
    if (!rootDir || typeof rootDir !== 'string' || !isSafeProfileId(childSegment)) return null;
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

export function defaultProfilesDir(env = process.env) {
    if (env?.CAMOUFOX_STORAGE_DIR) return env.CAMOUFOX_STORAGE_DIR;
    if (env?.CAMOUFOX_PROFILES_DIR) return env.CAMOUFOX_PROFILES_DIR;
    if (env?.GMAIL_CREATOR_STATE_DIR) return path.join(env.GMAIL_CREATOR_STATE_DIR, 'profiles');
    return path.join(os.homedir(), '.local', 'state', 'gmail-account-creator', 'profiles');
}

export function profileIdForKey(key, prefix = 'acct-') {
    const h = createHash('sha1').update(String(key || '')).digest('hex').slice(0, 12);
    return `${prefix}${h}`;
}

export function profileIdForAccount(key) {
    return profileIdForKey(key, 'acct-');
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

export function resolveDefaultHeadless(explicitHeadless = undefined, env = process.env, platform = process.platform) {
    if (explicitHeadless !== undefined && explicitHeadless !== null) {
        if (typeof explicitHeadless === 'boolean') return explicitHeadless;
        const parsed = parseHeadlessMode(explicitHeadless);
        if (parsed !== undefined) return parsed;
        return Boolean(explicitHeadless);
    }
    const modeVars = ['FARM_HEADLESS_MODE', 'CAMOUFOX_HEADLESS_MODE', 'FARM_HEADLESS', 'CAMOUFOX_HEADLESS'];
    if (env && typeof env === 'object') {
        for (const key of modeVars) {
            if (env[key] === undefined) continue;
            const parsed = parseHeadlessMode(env[key]);
            if (parsed !== undefined) return parsed;
        }
    }
    const hasDisplay = Boolean(
        env && (String(env.DISPLAY || '').trim() || String(env.WAYLAND_DISPLAY || '').trim())
    );
    if (platform === 'linux' && !hasDisplay) {
        const noXvfb = env && env.CAMOUFOX_NO_XVFB !== undefined
            ? parseHeadlessMode(env.CAMOUFOX_NO_XVFB) === true
            : false;
        return noXvfb ? true : 'virtual';
    }
    return false;
}

/**
 * POSIX `kill(pid, 0)` liveness probe:
 *  - no error -> process is alive
 *  - EPERM -> alive under another UID (must NEVER treat as dead)
 *  - ESRCH / invalid PID -> dead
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
export function atomicWriteFileSync(targetPath, content, mode = 0o600) {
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

/** Normalize socks5h:// -> socks5:// for Camoufox socks5Auth without mutating input. */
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

/**
 * Statement-level stripping of conflicting `privacy.purge_trackers.enabled` and
 * `privacy.bounceTrackingProtection.mode` user_pref/pref calls in prefs.js.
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

export function sanitizeStaleSessionKeepPrefsInProfileDir(profileId, profilesDir = null) {
    const root = profilesDir || defaultProfilesDir();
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

function leaseCandidateDirs(profileId, profilesDir = null) {
    if (!isSafeProfileId(profileId)) return [];
    if (typeof profilesDir === 'string' && profilesDir.trim()) {
        const single = resolveSafeChildPath(path.join(profilesDir.trim(), '.camoufox-leases~'), profileId);
        return single ? [single] : [];
    }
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

export function forceClearLeaseDir(profileId, log = () => {}, rawOpts = {}) {
    if (!isSafeProfileId(profileId)) return false;
    const { profilesDir = null } = isPlainObject(rawOpts) ? rawOpts : {};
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

export function clearStaleLease(profileId, log = () => {}, rawOpts = {}) {
    if (!isSafeProfileId(profileId)) return false;
    const { profilesDir = null, killFn = process.kill } = isPlainObject(rawOpts) ? rawOpts : {};
    try {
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
    } catch (e) {
        log('清理租约失败: ' + String(e.message).slice(0, 80));
    }
    return false;
}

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

export function readPersistedProfileSpec(profileId, profilesDir = null, clientMod = null) {
    if (!isSafeProfileId(profileId)) return null;
    try {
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
            const root = profilesDir || defaultProfilesDir();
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

export function applyCrossHostParityLaunchOptions(launchOptions = {}, {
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

function formatEngineProxyUrl(engine) {
    if (!engine) return null;
    if (typeof engine.proxyUrl === 'string' && engine.proxyUrl.trim()) return engine.proxyUrl.trim();
    if (typeof engine.server === 'string' && engine.server.trim()) return engine.server.trim();
    if (!engine.host || !engine.port) return null;
    const host = String(engine.host).includes(':') ? `[${engine.host}]` : String(engine.host);
    const kind = String(engine.kind || 'socks5').toLowerCase() === 'http' ? 'http' : 'socks5';
    return `${kind}://${host}:${Number(engine.port)}`;
}

export function attachNetworkEngineLifecycle(session, networkEngine, log = () => {}) {
    if (!session || !networkEngine) return session;
    let engineClosed = false;
    const closeEngineOnce = async () => {
        if (engineClosed) return;
        engineClosed = true;
        try {
            if (typeof networkEngine.close === 'function') {
                await networkEngine.close();
            } else if (typeof networkEngine.teardown === 'function') {
                await networkEngine.teardown();
            }
        } catch (err) {
            log('关闭网络传输引擎失败: ' + String(err?.message || err).slice(0, 80));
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

function resolveStorageStatePath(session, profilesDir = null) {
    const sessionProfilesDir = profilesDir
        || (isPlainObject(session?.options) && session.options.profilesDir)
        || null;
    if (typeof session?.storageStatePath === 'string' && session.storageStatePath.trim() && !session.storageStatePath.includes('\0')) {
        return session.storageStatePath.trim();
    }
    const dir = sessionProfilesDir || defaultProfilesDir();
    const profDir = resolveSafeChildPath(dir, session?.profileId);
    if (!profDir) return null;
    return path.join(profDir, 'storage-state.json');
}

/**
 * Save browser cookies & open-page localStorage to `storage-state.json` atomically
 * WITHOUT opening any new Playwright tabs/windows.
 */
export async function saveStorageState(session, rawOpts = {}) {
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
        } catch { /* page mid-navigation; skip localStorage read */ }
    }
    const cur = resolveStorageStatePath(session, profilesDir);
    if (!cur) {
        throw Object.assign(new Error('saveLoginState: 非法 profileId'), {
            code: 'ERR_CAMOUFOX_PROFILE_ID_INVALID',
        });
    }
    atomicWriteFileSync(cur, JSON.stringify({ cookies, origins }, null, 2), 0o600);
    return { path: cur, cookies: cookies.length, origins: origins.length };
}

export const saveLoginState = saveStorageState;

export function isSessionAlive(session) {
    if (!session) return false;
    if (typeof session.isRunning === 'function') {
        return Boolean(session.isRunning());
    }
    if (session.browser && typeof session.browser.isConnected === 'function') {
        return Boolean(session.browser.isConnected());
    }
    return Boolean(session.context);
}

/**
 * Gracefully stop a Camoufox session (strictly obeying AGENTS.md §5 — NEVER SIGKILL):
 *  1. Flush cookies/localStorage to `storage-state.json` via `saveStorageState()` while context is still open.
 *  2. Invoke `session.stop()` (or `session.close()` fallback) to flush native profile state and release `.camoufox-leases~`.
 */
export async function gracefulStopSession(session, rawOpts = {}) {
    const {
        profilesDir = null,
        page = null,
        reason = 'normal',
        saveState = true,
        log = () => {},
        onSaved = null,
    } = isPlainObject(rawOpts) ? rawOpts : {};

    let stateSaved = false;
    let saved = null;
    let saveError = null;

    if (saveState !== false && session?.context) {
        try {
            saved = await saveStorageState(session, { page, profilesDir });
            stateSaved = true;
            if (typeof onSaved === 'function') {
                await onSaved(saved);
            }
        } catch (err) {
            saveError = err?.message || String(err);
            log('gracefulStop 保存 storage-state.json 失败（将继续优雅关闭）: ' + saveError.slice(0, 120));
        }
    }

    if (session) {
        if (typeof session.stop === 'function') {
            await session.stop();
        } else if (typeof session.close === 'function') {
            await session.close();
        }
    }

    return {
        stateSaved,
        saved,
        stopped: true,
        reason: String(reason || 'normal'),
        ...(saveError ? { saveError } : {}),
    };
}

/**
 * Pure L0 persistent browser session opener (self-contained inside L0 camoufox layer).
 * Optional proxy transport engines, reuse hooks, and browser extensions are injected via parameters.
 */
export async function openPersistentSession({
    key = null,
    profileId: explicitProfileId = null,
    profileName = null,
    proxy = null,
    options = {},
    log = () => {},
    browserExtensions = null,
    transportHook = null,
    onPrepareCreateOptions = null,
    onBeforeReuse = null,
} = {}) {
    const safeOptions = isPlainObject(options) ? options : {};
    const mod = safeOptions._profileModule || await import('./profile.js');
    const { createAndStartProfile, CamoufoxProfile } = mod;

    const profileId = safeOptions.profileId || explicitProfileId || profileIdForKey(key || 'default');
    const safeName = profileName
        || ('acct_' + String(key || profileId).replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 36));

    const camoufoxProxy = normalizeCamoufoxProxy(proxy);
    const normalizedOptionProxy = safeOptions.proxy ? normalizeCamoufoxProxy(safeOptions.proxy) : undefined;
    const effectiveProxy = camoufoxProxy || normalizedOptionProxy || null;
    const normalizedLocale = safeOptions.locale ? canonicalizeLocaleList(safeOptions.locale) : [];
    const effectiveHeadless = resolveDefaultHeadless(safeOptions.headless);
    const effectiveOs = safeOptions.os || process.env.FARM_OS || undefined;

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
        browserExtensions: optBrowserExtensions = null,
        _startNetworkEngine,
        _detectNetdAvailability,
        _profileModule,
        _clientModule,
        ...cleanOptions
    } = safeOptions;

    const effectiveExtensions = Array.isArray(browserExtensions)
        ? browserExtensions
        : (Array.isArray(optBrowserExtensions) ? optBrowserExtensions : null);

    const baseLaunchOptions = applyCrossHostParityLaunchOptions(
        mergeSessionKeepPrefs(mergeProxyHardeningPrefs({
            ...cleanOptions,
            headless: effectiveHeadless,
            ...(effectiveOs !== undefined ? { os: effectiveOs } : {}),
            ...(normalizedOptionProxy !== undefined ? { proxy: normalizedOptionProxy } : {}),
            ...(normalizedLocale.length ? { locale: normalizedLocale } : {}),
            ...(effectiveExtensions && effectiveExtensions.length > 0 && cleanOptions.addons === undefined
                ? { addons: [...effectiveExtensions] }
                : {}),
        }, true)),
        {
            explicitCanvasNoise: safeOptions.canvas_noise,
        }
    );

    const profilesDir = baseLaunchOptions.profilesDir || null;
    sanitizeStaleSessionKeepPrefsInProfileDir(profileId, profilesDir);

    {
        const purge = baseLaunchOptions.firefox_user_prefs && baseLaunchOptions.firefox_user_prefs['privacy.purge_trackers.enabled'];
        log(purge === false
            ? '已关闭浏览器的每日追踪者 cookie 清理（privacy.purge_trackers.enabled=false）'
            : '注意：调用方把 privacy.purge_trackers.enabled 设为 ' + JSON.stringify(purge === undefined ? null : purge) + '，每日清理仍可能清掉登录态');
    }

    let client = _clientModule || null;
    if (!client) {
        try {
            client = await import('./client.js');
        } catch {
            client = null;
        }
    }

    const wrapResult = ({ session, reused, recovered = false, networkEngine = null, spec = null }) => {
        const specHash = spec ? computeIdentitySha256(spec) : null;
        const result = {
            session,
            profileId,
            specHash,
            reused,
            networkEngine,
            getPlaywrightContext: () => session?.context || null,
            saveStorageState: (saveOpts = {}) => saveStorageState(session, { profilesDir, ...saveOpts }),
            saveLoginState: (saveOpts = {}) => saveStorageState(session, { profilesDir, ...saveOpts }),
            gracefulStop: (reason = 'normal', stopOpts = {}) =>
                gracefulStopSession(session, { profilesDir, reason, log, ...stopOpts }),
            isAlive: () => isSessionAlive(session),
        };
        if (recovered) result.recovered = true;
        return result;
    };

    const prepareTransport = async (upstreamProxy) => {
        if (!transportHook || typeof transportHook.prepare !== 'function') return null;
        return transportHook.prepare({
            profileId,
            safeName,
            upstreamProxy,
            options: safeOptions,
            log,
        });
    };

    const resolveRuntimeProxy = (networkEngine) => {
        if (!networkEngine) return null;
        if (transportHook && typeof transportHook.formatProxyUrl === 'function') {
            return transportHook.formatProxyUrl(networkEngine);
        }
        return formatEngineProxyUrl(networkEngine);
    };

    const wantTransportOnCreate = Boolean(
        effectiveProxy
        && transportHook
        && typeof transportHook.prepare === 'function'
        && (typeof transportHook.shouldPrepareOnCreate === 'function'
            ? transportHook.shouldPrepareOnCreate({ effectiveProxy, options: safeOptions, client })
            : true)
        && client
        && typeof client.createProfile === 'function'
    );

    const preExistingSpec = (!safeOptions._profileModule && !safeOptions._clientModule)
        ? readPersistedProfileSpec(profileId, profilesDir, client)
        : null;

    if (!preExistingSpec) {
        let createOptions = { ...baseLaunchOptions, profileId };
        if (typeof onPrepareCreateOptions === 'function') {
            const prepared = await onPrepareCreateOptions(createOptions, {
                profileId,
                effectiveProxy,
                log,
            });
            if (isPlainObject(prepared)) createOptions = prepared;
        }

        if (!wantTransportOnCreate) {
            try {
                const session = await createAndStartProfile(safeName, camoufoxProxy, createOptions);
                log('新 profile ' + profileId);
                return wrapResult({
                    session,
                    reused: false,
                    networkEngine: null,
                    spec: readPersistedProfileSpec(profileId, profilesDir, client),
                });
            } catch (err) {
                const isExist = err && (err.code === 'EEXIST' || /already exists/i.test(String(err.message || '')));
                if (!isExist) throw err;
            }
        } else {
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
                    networkEngine = await prepareTransport(effectiveProxy);
                    const runtimeProxy = resolveRuntimeProxy(networkEngine);
                    const { proxy: _creationProxy, ...startBase } = baseLaunchOptions;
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
                    return wrapResult({
                        session: mgr,
                        reused: false,
                        networkEngine,
                        spec: profileData,
                    });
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

    // Reuse existing profile
    log('profile ' + profileId + ' 已存在，复用（指纹与登录态都保留）');

    const persistedSpec = readPersistedProfileSpec(profileId, profilesDir, client);
    const frozenIdentity = hasFrozenProfileIdentity(persistedSpec);
    const allowMigration = allowIdentityMigration === true;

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
        } catch (e) {
            log('更新出口失败（继续用旧出口）: ' + String(e.message).slice(0, 80));
        }
    }

    if (frozenIdentity && !allowMigration) {
        log('profile ' + profileId + ' 已冻结指纹/地域元数据，忽略调用方 timezoneId/locale/os/window 覆写');
    } else if (typeof onBeforeReuse === 'function') {
        await onBeforeReuse({
            profileId,
            persistedSpec,
            frozenIdentity,
            allowMigration,
            client,
            baseLaunchOptions,
            effectiveProxy,
            log,
        });
    }

    sanitizeStaleSessionKeepPrefsInProfileDir(profileId, profilesDir);
    const upstreamProxyForTransport = effectiveProxy || persistedSpec?.proxy || readPersistedProfileProxy(profileId, profilesDir, client);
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
            explicitCanvasNoise: safeOptions.canvas_noise,
        }
    );

    const networkEngine = await prepareTransport(upstreamProxyForTransport);
    let engineAttached = false;
    try {
        const runtimeProxy = resolveRuntimeProxy(networkEngine);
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
            return wrapResult({
                session: retry,
                reused: true,
                recovered: true,
                networkEngine,
                spec: persistedSpec,
            });
        }
        attachNetworkEngineLifecycle(mgr, networkEngine, log);
        engineAttached = true;
        return wrapResult({
            session: mgr,
            reused: true,
            networkEngine,
            spec: persistedSpec,
        });
    } catch (reuseErr) {
        if (!engineAttached) {
            try { await networkEngine?.close?.(); } catch { /* ignore */ }
        }
        throw reuseErr;
    }
}

/**
 * Drop-in L0 compatible entrypoint matching vault-stream-runner's `openAccountProfile({ key, proxy, options, log })` call signature.
 */
export async function openAccountProfile({
    key = null,
    profileId = null,
    proxy = null,
    options = {},
    log = () => {},
    browserExtensions = null,
    transportHook = null,
} = {}) {
    return openPersistentSession({
        key,
        profileId,
        proxy,
        options,
        log,
        browserExtensions,
        transportHook,
    });
}

function mapDisplayModeToHeadless(displayMode, fallbackHeadless) {
    if (displayMode === 'headed') return false;
    if (displayMode === 'xvfb') return 'virtual';
    if (displayMode === 'headless') return true;
    return fallbackHeadless;
}

/**
 * L0 BrowserSessionEngine facade implementing the §4.2 BrowserSessionEngine / ManagedBrowserSession contract.
 */
export function createBrowserSessionEngine(defaultDeps = {}) {
    return {
        async launch(spec = {}, launchOptions = {}) {
            const safeSpec = isPlainObject(spec) ? spec : {};
            const safeLaunch = isPlainObject(launchOptions) ? launchOptions : {};
            const log = typeof safeLaunch.log === 'function'
                ? safeLaunch.log
                : (typeof defaultDeps.log === 'function' ? defaultDeps.log : () => {});
            const store = safeLaunch.store || defaultDeps.store || null;
            const transport = safeLaunch.transport || defaultDeps.transport || null;
            const browserExtensions = Array.isArray(safeLaunch.browserExtensions)
                ? safeLaunch.browserExtensions
                : (Array.isArray(defaultDeps.browserExtensions) ? defaultDeps.browserExtensions : []);
            const hudActions = Array.isArray(safeLaunch.hudActions)
                ? safeLaunch.hudActions
                : [];

            const profileId = safeSpec.profileId
                || safeSpec.deviceId
                || safeLaunch.profileId
                || profileIdForKey(safeSpec.key || safeSpec.id || 'session');
            const profilesDir = safeLaunch.profilesDir
                || safeSpec.profilesDir
                || defaultDeps.profilesDir
                || null;

            let storeLease = null;
            if (store && typeof store.acquireLease === 'function') {
                storeLease = await store.acquireLease(profileId, safeLaunch.leaseHolder || { pid: process.pid });
                if (typeof store.materializeToDir === 'function' && profilesDir) {
                    const targetDir = resolveSafeChildPath(profilesDir, profileId);
                    if (targetDir) {
                        await store.materializeToDir(profileId, targetDir, storeLease);
                    }
                }
            }

            let resolvedProxy = safeSpec.proxy ?? safeLaunch.proxy ?? null;
            let transportEndpoint = null;
            let transportHook = safeLaunch.transportHook || defaultDeps.transportHook || null;
            if (!transportHook && transport && typeof transport.prepareEndpoint === 'function') {
                transportEndpoint = await transport.prepareEndpoint({
                    profileId,
                    proxy: resolvedProxy,
                    spec: safeSpec,
                });
                if (transportEndpoint?.proxyUrl || transportEndpoint?.server || (transportEndpoint?.host && transportEndpoint?.port)) {
                    resolvedProxy = formatEngineProxyUrl(transportEndpoint);
                }
            }

            const mergedOptions = {
                ...(isPlainObject(defaultDeps.options) ? defaultDeps.options : {}),
                ...(isPlainObject(safeSpec.options) ? safeSpec.options : {}),
                ...(isPlainObject(safeLaunch.options) ? safeLaunch.options : {}),
                profileId,
                ...(profilesDir ? { profilesDir } : {}),
                headless: mapDisplayModeToHeadless(
                    safeLaunch.displayMode,
                    safeLaunch.options?.headless ?? safeSpec.options?.headless ?? safeSpec.headless
                ),
            };

            let opened;
            try {
                opened = await openPersistentSession({
                    key: safeSpec.key || profileId,
                    profileId,
                    profileName: safeSpec.profileName || null,
                    proxy: resolvedProxy,
                    options: mergedOptions,
                    log,
                    browserExtensions,
                    transportHook,
                });
            } catch (launchErr) {
                if (transportEndpoint && transport && typeof transport.teardown === 'function') {
                    try { await transport.teardown(transportEndpoint.id || transportEndpoint.endpointId || profileId); } catch { /* ignore */ }
                }
                if (storeLease && store && typeof store.releaseLease === 'function') {
                    try { await store.releaseLease(storeLease); } catch { /* ignore */ }
                }
                throw launchErr;
            }

            const sessionId = `cfx_${profileId}_${Date.now().toString(36)}_${randomBytes(4).toString('hex')}`;
            return {
                sessionId,
                profileId: opened.profileId,
                specHash: opened.specHash,
                reused: opened.reused,
                ...(opened.recovered ? { recovered: true } : {}),
                session: opened.session,
                networkEngine: opened.networkEngine,
                hudActions,
                getPlaywrightContext: () => opened.getPlaywrightContext(),
                saveStorageState: (opts = {}) => opened.saveStorageState(opts),
                saveLoginState: (opts = {}) => opened.saveLoginState(opts),
                isAlive: () => opened.isAlive(),
                async gracefulStop(reason = 'normal', stopOpts = {}) {
                    let stopRes;
                    let revision;
                    try {
                        stopRes = await opened.gracefulStop(reason, stopOpts);
                        if (store && typeof store.commitFromDir === 'function' && profilesDir && storeLease) {
                            const sourceDir = resolveSafeChildPath(profilesDir, profileId);
                            if (sourceDir) {
                                const committed = await store.commitFromDir(profileId, sourceDir, storeLease);
                                revision = committed?.revision;
                            }
                        }
                    } finally {
                        if (transportEndpoint && transport && typeof transport.teardown === 'function') {
                            try { await transport.teardown(transportEndpoint.id || transportEndpoint.endpointId || profileId); } catch { /* ignore */ }
                        }
                        if (storeLease && store && typeof store.releaseLease === 'function') {
                            try { await store.releaseLease(storeLease); } catch { /* ignore */ }
                        }
                    }
                    return {
                        ...stopRes,
                        ...(revision !== undefined ? { revision } : {}),
                    };
                },
            };
        },
        openPersistentSession: (params = {}) => openPersistentSession({ ...defaultDeps, ...params }),
        openAccountProfile: (params = {}) => openAccountProfile({ ...defaultDeps, ...params }),
        inspectLease: inspectProfileLease,
        recoverStaleLease: recoverStaleLeaseIfDead,
        clearStaleLease,
        saveStorageState,
        saveLoginState: saveStorageState,
        gracefulStop: gracefulStopSession,
    };
}

export default {
    SESSION_KEEP_PREFS,
    PROXY_HARDENING_PREFS,
    DEFAULT_LEGACY_ACCOUNT_WINDOW,
    isSafeProfileId,
    resolveSafeChildPath,
    defaultProfilesDir,
    profileIdForKey,
    profileIdForAccount,
    canonicalizeBcp47Tag,
    canonicalizeLocaleList,
    resolveDefaultHeadless,
    isPidAlive,
    atomicWriteFileSync,
    normalizeCamoufoxProxy,
    mergeSessionKeepPrefs,
    mergeProxyHardeningPrefs,
    stripConflictingSessionKeepPrefsText,
    sanitizeStaleSessionKeepPrefsInProfileDir,
    resolveLeaseCandidateDirs,
    inspectProfileLease,
    forceClearLeaseDir,
    clearStaleLease,
    recoverStaleLeaseIfDead,
    readPersistedProfileSpec,
    extractPersistedWindowSpec,
    extractPersistedScreenSpec,
    resolveAccountReuseWindow,
    hasFrozenProfileIdentity,
    applyCrossHostParityLaunchOptions,
    attachNetworkEngineLifecycle,
    saveStorageState,
    saveLoginState,
    isSessionAlive,
    gracefulStopSession,
    openPersistentSession,
    openAccountProfile,
    createBrowserSessionEngine,
};
