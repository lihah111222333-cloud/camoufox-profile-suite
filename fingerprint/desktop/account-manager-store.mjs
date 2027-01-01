// SPDX-License-Identifier: AGPL-3.0-or-later
// Camoufox Studio Admin Edition — Read-only Account Manager Store
//
// Aggregates farm/state files (credentials vault, event ledger, Antigravity tokens,
// phone usage, tunnel-lost) with ~/.local/state/gmail-account-creator/profiles/
// by normalized email. Strictly read-only, zero secrets in list responses,
// and credentials are ONLY read through farm/core/credentials.mjs.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));

export const LOGIN_COOKIE_PREFIXES = Object.freeze([
    'SID',
    'HSID',
    'SSID',
    'APISID',
    'SAPISID',
    '__Secure-1PSID',
    '__Secure-3PSID',
    '__Secure-1PSIDTS',
    'LSID'
]);

export const STRIPPED_LEDGER_SECRET_KEYS = Object.freeze([
    'password',
    'totpSecret',
    'otpauthUri',
    'token',
    'refresh_token',
    'access_token',
    'id_token'
]);

export const DEFAULT_REVEAL_TTL_MS = 18_000;
export const DEFAULT_CACHE_TTL_MS = 5_000;

export function normalizeEmail(raw) {
    return String(raw || '').trim().toLowerCase();
}

/** Deterministic account profile id matching farm/core/account-profile.mjs:profileIdForAccount */
export function profileIdForAccount(email) {
    const h = crypto.createHash('sha1').update(String(email || '')).digest('hex').slice(0, 12);
    return `acct-${h}`;
}

/** Strip any historical plaintext secret fields from an accounts-qr.jsonl row immediately upon read. */
export function stripLedgerSecrets(row) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) return {};
    const clean = { ...row };
    for (const key of STRIPPED_LEDGER_SECRET_KEYS) {
        if (Object.prototype.hasOwnProperty.call(clean, key)) {
            delete clean[key];
        }
    }
    return clean;
}

export function countLoginCookies(statePath) {
    try {
        if (!fs.existsSync(statePath)) return 0;
        const parsed = JSON.parse(fs.readFileSync(statePath, 'utf8'));
        const cookies = Array.isArray(parsed?.cookies) ? parsed.cookies : [];
        return cookies.filter((c) =>
            LOGIN_COOKIE_PREFIXES.some((prefix) => String(c?.name || '').startsWith(prefix))
        ).length;
    } catch {
        return 0;
    }
}

export function isProcessAlive(pid) {
    const num = Number(pid);
    if (!Number.isInteger(num) || num <= 0) return false;
    try {
        process.kill(num, 0);
        return true;
    } catch (err) {
        return err?.code === 'EPERM';
    }
}

/**
 * Inspect .camoufox-leases~/<profileId> for live/stale/unconfirmed lease state.
 * Matches farm/core/account-profile.mjs:clearStaleLease marker convention (`<pid>-*`).
 */
export function inspectProfileLease(profileId, profilesDir) {
    if (!profileId || !profilesDir) {
        return { status: 'idle', pid: null, markers: [] };
    }
    const leaseDir = path.join(profilesDir, '.camoufox-leases~', String(profileId));
    if (!fs.existsSync(leaseDir)) {
        return { status: 'idle', pid: null, markers: [] };
    }
    let entries = [];
    try {
        entries = fs.readdirSync(leaseDir);
    } catch {
        return { status: 'idle', pid: null, markers: [] };
    }
    const markers = entries.filter((f) => /^\d+-/.test(f));
    let deadPid = null;
    for (const marker of markers) {
        const pid = Number(marker.split('-')[0]);
        if (!Number.isInteger(pid) || pid <= 0) continue;
        if (isProcessAlive(pid)) {
            return { status: 'active', pid, markers };
        }
        if (deadPid === null) deadPid = pid;
    }
    if (entries.some((f) => f.includes('native-exit-unconfirmed'))) {
        return { status: 'unconfirmed', pid: deadPid, markers };
    }
    return { status: 'stale', pid: deadPid, markers };
}

function expandHomePath(rawPath) {
    const s = String(rawPath || '').trim();
    if (!s) return '';
    if (s === '~') return os.homedir();
    if (s.startsWith('~/') || s.startsWith('~\\')) {
        return path.join(os.homedir(), s.slice(2));
    }
    return s;
}

function isExistingDir(dirPath) {
    try {
        return Boolean(dirPath) && fs.existsSync(dirPath) && fs.statSync(dirPath).isDirectory();
    } catch {
        return false;
    }
}

function resolveStateAndFarmRootFromCandidate(rawCandidate) {
    const expanded = expandHomePath(rawCandidate);
    if (!expanded) return { farmRoot: null, farmStateDir: null };
    const abs = path.resolve(expanded);
    if (
        path.basename(abs) === 'state' ||
        fs.existsSync(path.join(abs, 'accounts-2fa.jsonl')) ||
        fs.existsSync(path.join(abs, 'accounts-qr.jsonl'))
    ) {
        return { farmRoot: path.dirname(abs), farmStateDir: abs };
    }
    const nestedFarmState = path.join(abs, 'farm', 'state');
    if (isExistingDir(nestedFarmState)) {
        return { farmRoot: path.join(abs, 'farm'), farmStateDir: nestedFarmState };
    }
    const directState = path.join(abs, 'state');
    return { farmRoot: abs, farmStateDir: directState };
}

/**
 * Resolve farm paths in strict priority order:
 * 1) CAMOUFOX_FARM_STATE_DIR
 * 2) CAMOUFOX_FARM_ROOT/state
 * 3) uiPrefs.farmRootPath
 * 4) Dev fallback (<repo>/farm/state relative to fingerprint/desktop)
 */
export function resolveFarmPaths({
    env = process.env,
    uiPrefs = {},
    moduleDir = HERE,
    disableDevFallback = false
} = {}) {
    let source = null;
    let farmRoot = null;
    let farmStateDir = null;

    const envStateDir = expandHomePath(env?.CAMOUFOX_FARM_STATE_DIR);
    const envFarmRoot = expandHomePath(env?.CAMOUFOX_FARM_ROOT);
    const prefFarmRoot = expandHomePath(uiPrefs?.farmRootPath);

    if (envStateDir) {
        farmStateDir = path.resolve(envStateDir);
        farmRoot = path.basename(farmStateDir) === 'state' ? path.dirname(farmStateDir) : farmStateDir;
        source = 'env:CAMOUFOX_FARM_STATE_DIR';
    } else if (envFarmRoot) {
        const resolved = resolveStateAndFarmRootFromCandidate(envFarmRoot);
        farmRoot = resolved.farmRoot;
        farmStateDir = resolved.farmStateDir;
        source = 'env:CAMOUFOX_FARM_ROOT';
    } else if (prefFarmRoot) {
        const resolved = resolveStateAndFarmRootFromCandidate(prefFarmRoot);
        farmRoot = resolved.farmRoot;
        farmStateDir = resolved.farmStateDir;
        source = 'uiPrefs.farmRootPath';
    } else if (!disableDevFallback) {
        const devFarmRoot = path.resolve(moduleDir, '../../farm');
        const devStateDir = path.join(devFarmRoot, 'state');
        if (isExistingDir(devStateDir)) {
            farmRoot = devFarmRoot;
            farmStateDir = devStateDir;
            source = 'dev-fallback';
        }
    }

    const configured = isExistingDir(farmStateDir);

    let repoRoot = null;
    if (farmRoot) {
        const parentOfFarm = path.resolve(farmRoot, '..');
        if (fs.existsSync(path.join(parentOfFarm, 'ops', 'scripts', 'open-account.mjs'))) {
            repoRoot = parentOfFarm;
        }
    }
    if (!repoRoot) {
        const devRepoRoot = path.resolve(moduleDir, '../..');
        if (fs.existsSync(path.join(devRepoRoot, 'ops', 'scripts', 'open-account.mjs'))) {
            repoRoot = devRepoRoot;
        }
    }

    let credentialsModulePath = null;
    const credCandidates = [
        farmRoot ? path.join(farmRoot, 'core', 'credentials.mjs') : null,
        repoRoot ? path.join(repoRoot, 'farm', 'core', 'credentials.mjs') : null,
        path.resolve(moduleDir, '../../farm/core/credentials.mjs')
    ].filter(Boolean);
    for (const candidate of credCandidates) {
        if (fs.existsSync(candidate)) {
            credentialsModulePath = candidate;
            break;
        }
    }

    const openAccountScriptPath = repoRoot
        ? path.join(repoRoot, 'ops', 'scripts', 'open-account.mjs')
        : null;

    return {
        configured,
        source,
        farmRoot: configured ? farmRoot : (farmRoot || null),
        farmStateDir: configured ? farmStateDir : (farmStateDir || null),
        repoRoot,
        credentialsModulePath,
        openAccountScriptPath: openAccountScriptPath && fs.existsSync(openAccountScriptPath)
            ? openAccountScriptPath
            : null,
        guide: configured
            ? null
            : '请配置仓库或 farm 路径（环境变量 CAMOUFOX_FARM_STATE_DIR / CAMOUFOX_FARM_ROOT，或在下方填写本地路径保存至 uiPrefs.farmRootPath，例如 /path/to/camoufox-profile-suite/farm）。'
    };
}

function readJsonlRaw(filePath) {
    if (!filePath || !fs.existsSync(filePath)) return [];
    const out = [];
    let content = '';
    try {
        content = fs.readFileSync(filePath, 'utf8');
    } catch {
        return out;
    }
    for (const line of content.split('\n')) {
        if (!line.trim()) continue;
        try {
            out.push(JSON.parse(line));
        } catch {
            // skip malformed lines
        }
    }
    return out;
}

function readJsonObject(filePath) {
    if (!filePath || !fs.existsSync(filePath)) return {};
    try {
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch {
        return {};
    }
}

function base32DecodeFallback(input) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const clean = String(input || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
    let bits = '';
    for (const ch of clean) {
        const idx = alphabet.indexOf(ch);
        if (idx >= 0) bits += idx.toString(2).padStart(5, '0');
    }
    const bytes = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) {
        bytes.push(Number.parseInt(bits.slice(i, i + 8), 2));
    }
    return Buffer.from(bytes);
}

function extractTotpSecret(secretOrUri) {
    let secret = String(secretOrUri || '').trim();
    if (secret.startsWith('otpauth://')) {
        try {
            secret = new URL(secret).searchParams.get('secret') || '';
        } catch {
            secret = '';
        }
    }
    return secret.trim();
}

function generateTotpFallback(secretOrUri, stepOffset = 0) {
    const secret = extractTotpSecret(secretOrUri);
    const key = base32DecodeFallback(secret);
    if (!key.length) {
        throw Object.assign(new Error('Invalid TOTP secret'), { status: 400, code: 'INVALID_TOTP_SECRET' });
    }
    const epoch = Math.floor(Date.now() / 1000);
    const step = Math.floor(epoch / 30) + stepOffset;
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(step));
    const hmac = crypto.createHmac('sha1', key).update(buf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary = ((hmac[offset] & 0x7f) << 24) |
        ((hmac[offset + 1] & 0xff) << 16) |
        ((hmac[offset + 2] & 0xff) << 8) |
        (hmac[offset + 3] & 0xff);
    return String(binary % 1_000_000).padStart(6, '0');
}

/**
 * Single-pass scan of profilesDir that mirrors farm/core/account-profile.mjs:listNativeProfiles
 * while also indexing direct acct-* directories without profile.json and storage-state stats.
 */
export function scanProfilesDirectory(profilesDir) {
    const byAcctId = new Map(); // acctId -> listNativeProfiles-compatible array
    const byDirName = new Map(); // dirName -> entry metadata

    if (!profilesDir || !isExistingDir(profilesDir)) {
        return { byAcctId, byDirName };
    }

    let names = [];
    try {
        names = fs.readdirSync(profilesDir);
    } catch {
        return { byAcctId, byDirName };
    }

    for (const name of names) {
        if (!name || name.startsWith('.')) continue;
        const fullDir = path.join(profilesDir, name);
        let isDir = false;
        try {
            isDir = fs.statSync(fullDir).isDirectory();
        } catch {
            continue;
        }
        if (!isDir) continue;

        const metaPath = path.join(fullDir, 'profile.json');
        const hasProfileJson = fs.existsSync(metaPath);
        let meta = null;
        if (hasProfileJson) {
            try {
                meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
            } catch {
                meta = null;
            }
        }

        const statePath = path.join(fullDir, 'storage-state.json');
        const goodPath = path.join(fullDir, 'storage-state.good.json');
        const hasStorageState = fs.existsSync(statePath);
        const hasGoodState = fs.existsSync(goodPath);

        let stateBytes = 0;
        let loginCookieCount = 0;
        if (hasStorageState) {
            try {
                stateBytes = fs.statSync(statePath).size;
            } catch {
                stateBytes = 0;
            }
            loginCookieCount = countLoginCookies(statePath);
        }
        const goodCookieCount = hasGoodState ? countLoginCookies(goodPath) : 0;

        const entry = {
            id: name,
            created: String(meta?.createdAt || ''),
            stateBytes,
            deviceModel: meta?.deviceModel || null,
            hasProfileJson: Boolean(hasProfileJson && meta),
            hasStorageState,
            hasGoodState,
            loginCookieCount,
            goodCookieCount,
            title: String(meta?.title || ''),
            proxyUsername: String(meta?.proxy?.username || ''),
            proxyServer: String(meta?.proxy?.server || ''),
            proxyManual: Boolean(meta?.proxy?.manual),
            hasManualProxyFile: fs.existsSync(path.join(fullDir, '.manual-proxy.json'))
        };
        byDirName.set(name, entry);

        // Exact listNativeProfiles matching rule (requires readable profile.json)
        if (meta) {
            const keys = new Set();
            if (name.startsWith('acct-')) keys.add(name);
            if (entry.title && entry.title.startsWith('acct-')) keys.add(entry.title);
            for (const key of keys) {
                if (!byAcctId.has(key)) byAcctId.set(key, []);
                byAcctId.get(key).push(entry);
            }
        }
    }

    for (const list of byAcctId.values()) {
        list.sort((a, b) => (a.created < b.created ? -1 : a.created > b.created ? 1 : 0));
    }

    return { byAcctId, byDirName };
}

/**
 * Select the primary native profile for an account using the exact same priority
 * as farm/core/account-profile.mjs:openAccountBrowser (lines 791-796):
 *   1. listNativeProfiles(acctId) sorted by createdAt asc, earliest with stateBytes > 100
 *   2. else earliest in listNativeProfiles(acctId)
 *   3. else direct acct-* directory on disk (even without profile.json)
 *   4. else ledger.nativeProfile or token.native_profile if directory exists on disk
 */
export function selectPrimaryDevice({
    acctId,
    scan,
    ledgerNativeProfile = null,
    tokenNativeProfile = null,
    profilesDir = null
}) {
    const existing = scan.byAcctId.get(acctId) || [];
    const withState = existing.filter((x) => x.stateBytes > 100);
    const openBrowserPick = withState[0] || existing[0] || null;

    let selected = openBrowserPick;
    let selectionSource = openBrowserPick ? 'listNativeProfiles' : 'none';

    if (!selected && scan.byDirName.has(acctId)) {
        selected = scan.byDirName.get(acctId);
        selectionSource = 'direct_acct_dir';
    }
    if (!selected && ledgerNativeProfile && scan.byDirName.has(ledgerNativeProfile)) {
        selected = scan.byDirName.get(ledgerNativeProfile);
        selectionSource = 'ledger_native';
    }
    if (!selected && tokenNativeProfile && scan.byDirName.has(tokenNativeProfile)) {
        selected = scan.byDirName.get(tokenNativeProfile);
        selectionSource = 'token_native';
    }

    const leaseTargetId = selected ? selected.id : null;
    const lease = leaseTargetId
        ? inspectProfileLease(leaseTargetId, profilesDir)
        : inspectProfileLease(acctId, profilesDir);

    return {
        primaryNativeProfileId: selected ? selected.id : null,
        matchedCount: existing.length > 0 ? existing.length : (selected ? 1 : 0),
        selectionSource,
        hasProfileJson: Boolean(selected?.hasProfileJson),
        hasStorageState: Boolean(selected?.hasStorageState),
        hasGoodState: Boolean(selected?.hasGoodState),
        loginCookieCount: selected ? selected.loginCookieCount : 0,
        goodCookieCount: selected ? selected.goodCookieCount : 0,
        deviceModel: selected?.deviceModel || null,
        leaseStatus: lease.status,
        leasePid: lease.pid,
        activeJobId: null
    };
}

function pickNonEmptyString(next, prev = null) {
    if (next === null || next === undefined) return prev;
    const s = String(next).trim();
    return s ? s : prev;
}

function normalizeSourcePayload(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
    return { ...raw };
}

function computeSourceSummaryCounts(items) {
    const byProduct = {};
    const byTenant = {};
    for (const item of Array.isArray(items) ? items : []) {
        const productId = pickNonEmptyString(item?.productId) || 'platform-studio';
        const tenantId = pickNonEmptyString(item?.tenantId) || 'default';
        byProduct[productId] = (byProduct[productId] || 0) + 1;
        byTenant[tenantId] = (byTenant[tenantId] || 0) + 1;
    }
    return { byProduct, byTenant };
}

function pickTimestamp(row) {
    return (
        pickNonEmptyString(row.ts) ||
        pickNonEmptyString(row.checkedAt) ||
        pickNonEmptyString(row.at) ||
        pickNonEmptyString(row.updatedAt) ||
        pickNonEmptyString(row.createdAt) ||
        null
    );
}

function isValidTimestamp(val) {
    return typeof val === 'string' && val.length > 0 && Number.isFinite(Date.parse(val));
}

function latestIso(a, b) {
    if (!a) return b || null;
    if (!b) return a;
    const ta = Date.parse(a);
    const tb = Date.parse(b);
    if (Number.isFinite(ta) && Number.isFinite(tb)) {
        return tb >= ta ? b : a;
    }
    if (Number.isFinite(tb)) return b;
    if (Number.isFinite(ta)) return a;
    return b > a ? b : a;
}

function earliestIso(a, b) {
    if (!a) return b || null;
    if (!b) return a;
    const ta = Date.parse(a);
    const tb = Date.parse(b);
    if (Number.isFinite(ta) && Number.isFinite(tb)) {
        return tb <= ta ? b : a;
    }
    if (Number.isFinite(tb)) return b;
    if (Number.isFinite(ta)) return a;
    return b < a ? b : a;
}

function parseSignupSnFromProxyUsername(username) {
    const m = /scanner\+([A-Z0-9]+)/i.exec(String(username || ''));
    return m ? m[1] : null;
}

function cleanExitFieldValue(val) {
    if (val === null || val === undefined) return '';
    const s = String(val).trim();
    return (!s || s === '-') ? '' : s;
}

/**
 * Classify an account's current exit binding into:
 *   - 'phone_tunnel' (mobile reverse tunnel / scanner+<SN> / relay.cnetios.cc / device SN)
 *   - 'custom_proxy' (manual/custom static or residential proxy)
 *   - 'unbound'      (no exit bound)
 */
export function classifyAccountExitKind({
    exitSn,
    exitIp,
    proxyManual,
    proxyServer,
    proxyUsername,
    hasManualFile,
    ledgerManual
} = {}) {
    const cleanSn = cleanExitFieldValue(exitSn);
    const cleanIp = cleanExitFieldValue(exitIp);
    const cleanServer = String(proxyServer || '').trim();
    const cleanUsername = String(proxyUsername || '').trim();

    if (
        !cleanSn &&
        !cleanIp &&
        !hasManualFile &&
        !cleanServer &&
        !cleanUsername &&
        proxyManual !== true &&
        ledgerManual !== true
    ) {
        return 'unbound';
    }
    if (hasManualFile || proxyManual === true || ledgerManual === true) {
        return 'custom_proxy';
    }
    if (
        /scanner\+([A-Z0-9]+)/i.test(cleanUsername) ||
        /scanner\+([A-Z0-9]+)/i.test(cleanSn) ||
        /cnetios\.cc/i.test(cleanServer) ||
        /cnetios\.cc/i.test(cleanSn)
    ) {
        return 'phone_tunnel';
    }
    if (cleanServer) {
        return 'custom_proxy';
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

function inspectLocalProfileExitSignals(profilesDir, candidateIds, rawExitSn = null) {
    const result = {
        hasManualFile: false,
        proxyManual: false,
        proxyServer: '',
        proxyUsername: ''
    };
    if (!profilesDir) return result;
    const cleanRawSn = cleanExitFieldValue(rawExitSn);
    let matchedProxy = null;
    for (const rawId of candidateIds) {
        const id = String(rawId || '').trim();
        if (!id || id.includes('/') || id.includes('\\') || id === '.' || id === '..') continue;
        const dir = path.join(profilesDir, id);
        const manualPath = path.join(dir, '.manual-proxy.json');
        if (!result.hasManualFile && fs.existsSync(manualPath)) {
            try {
                const mDoc = JSON.parse(fs.readFileSync(manualPath, 'utf8'));
                const mSn = cleanExitFieldValue(mDoc?.exit?.sn || mDoc?.proxy?.exitSn);
                if (!cleanRawSn || !mSn || mSn === cleanRawSn) {
                    result.hasManualFile = true;
                }
            } catch {
                result.hasManualFile = true;
            }
        }
        if (!matchedProxy) {
            const profilePath = path.join(dir, 'profile.json');
            if (fs.existsSync(profilePath)) {
                try {
                    const meta = JSON.parse(fs.readFileSync(profilePath, 'utf8'));
                    const px = meta?.proxy;
                    if (px && typeof px === 'object') {
                        const pUser = String(px.username || '');
                        const pScannerSn = parseSignupSnFromProxyUsername(pUser);
                        const pExitSn = cleanExitFieldValue(px.exitSn);
                        const snConflict = Boolean(
                            cleanRawSn &&
                            ((pExitSn && pExitSn !== cleanRawSn) ||
                                (!pExitSn && pScannerSn && pScannerSn.toUpperCase() !== cleanRawSn.toUpperCase()))
                        );
                        if (!snConflict) {
                            matchedProxy = {
                                proxyManual: Boolean(px.manual),
                                proxyServer: String(
                                    px.server ||
                                    (px.host && px.port ? `${px.kind || 'socks5'}://${px.host}:${px.port}` : '') ||
                                    ''
                                ),
                                proxyUsername: pUser
                            };
                        }
                    }
                } catch {
                    /* ignore malformed profile.json */
                }
            }
        }
    }
    if (matchedProxy) {
        result.proxyManual = matchedProxy.proxyManual;
        result.proxyServer = matchedProxy.proxyServer;
        result.proxyUsername = matchedProxy.proxyUsername;
    }
    return result;
}

function redactStoreErrorText(msg) {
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

export function readOfflineDirtyMarker(deviceDir) {
    if (!deviceDir) return null;
    const markerPath = path.join(String(deviceDir), '.offline-dirty.json');
    if (!fs.existsSync(markerPath)) return null;
    try {
        const parsed = JSON.parse(fs.readFileSync(markerPath, 'utf8'));
        return parsed && typeof parsed === 'object' ? parsed : { markedAt: null };
    } catch {
        return { markedAt: null };
    }
}

export function createAccountManagerStore({
    getProfilesDir = () => process.env.CAMOUFOX_PROFILES_DIR
        || (process.env.GMAIL_CREATOR_STATE_DIR
            ? path.join(process.env.GMAIL_CREATOR_STATE_DIR, 'profiles')
            : path.join(os.homedir(), '.local', 'state', 'gmail-account-creator', 'profiles')),
    getUiPrefs = () => ({}),
    getStateDir = null,
    getVaultClient = null,
    mode = null,
    getMode = null,
    generateTotp = generateTotpFallback,
    env = process.env,
    moduleDir = HERE,
    cacheTtlMs = DEFAULT_CACHE_TTL_MS,
    disableDevFallback = false
} = {}) {
    let cache = null; // { key, expiresAt, snapshot }
    const credModCache = new Map();

    function resolveMode() {
        if (typeof getMode === 'function') {
            const m = String(getMode() || '').trim().toLowerCase();
            if (m === 'server' || m === 'local') return m;
        }
        if (mode) {
            const m = String(mode).trim().toLowerCase();
            if (m === 'server' || m === 'local') return m;
        }
        const envMode = String(env?.CAMOUFOX_ACCOUNT_STORE_MODE || '').trim().toLowerCase();
        if (envMode === 'server' || envMode === 'local') return envMode;
        const uiPrefs = typeof getUiPrefs === 'function' ? (getUiPrefs() || {}) : {};
        const prefMode = String(uiPrefs?.accountStoreMode || '').trim().toLowerCase();
        if (prefMode === 'server' || prefMode === 'local') return prefMode;
        const stateDir = typeof getStateDir === 'function' ? getStateDir() : null;
        if (stateDir) {
            try {
                const cfgPath = path.join(path.resolve(String(stateDir)), 'vault-client.json');
                if (fs.existsSync(cfgPath)) {
                    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
                    if (String(parsed?.mode || '').trim().toLowerCase() === 'server') {
                        return 'server';
                    }
                }
            } catch { /* ignore */ }
        }
        return 'local';
    }

    async function loadCredentialsModule(paths) {
        if (!paths.credentialsModulePath) {
            throw Object.assign(
                new Error('找不到 farm/core/credentials.mjs，无法读取凭据保险柜'),
                { status: 500, code: 'CREDENTIALS_MODULE_MISSING' }
            );
        }
        const key = paths.credentialsModulePath;
        if (!credModCache.has(key)) {
            const mod = await import(pathToFileURL(key).href);
            credModCache.set(key, mod);
        }
        return credModCache.get(key);
    }

    function getResolvedPaths() {
        const uiPrefs = typeof getUiPrefs === 'function' ? (getUiPrefs() || {}) : {};
        return resolveFarmPaths({ env, uiPrefs, moduleDir, disableDevFallback });
    }

    function invalidateCache() {
        cache = null;
    }

    function getMarksFilePath() {
        let stateDir = typeof getStateDir === 'function' ? getStateDir() : null;
        if (!stateDir) {
            try {
                const pdir = typeof getProfilesDir === 'function' ? getProfilesDir() : getProfilesDir;
                if (pdir) stateDir = path.dirname(String(pdir));
            } catch { /* ignore */ }
        }
        const raw = String(stateDir || '').trim();
        return raw ? path.join(path.resolve(raw), 'account-manager-marks.json') : null;
    }

    // 账号管理 UI 的人工标记（目前仅“已使用”），与账号账本/凭据分离，文件内不含任何密钥。
    function readUsedMarks() {
        const filePath = getMarksFilePath();
        if (!filePath || !fs.existsSync(filePath)) return new Map();
        try {
            const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
            const accounts = raw && typeof raw === 'object' && !Array.isArray(raw) && raw.accounts && typeof raw.accounts === 'object'
                ? raw.accounts
                : (raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {});
            const marks = new Map();
            for (const [rawEmail, mark] of Object.entries(accounts)) {
                const email = normalizeEmail(rawEmail);
                if (!email || !mark) continue;
                if (mark && typeof mark === 'object') {
                    if (mark.used === false) continue;
                    marks.set(email, { usedAt: pickNonEmptyString(mark.usedAt) || null });
                } else if (mark === true) {
                    marks.set(email, { usedAt: null });
                }
            }
            return marks;
        } catch {
            return new Map();
        }
    }

    function writeUsedMarks(marks) {
        const filePath = getMarksFilePath();
        if (!filePath) {
            throw Object.assign(new Error('未配置应用状态目录，无法保存已使用标记'), {
                status: 500,
                code: 'STATE_DIR_UNAVAILABLE'
            });
        }
        const accounts = {};
        for (const [email, mark] of [...marks.entries()].sort(([a], [b]) => a.localeCompare(b))) {
            if (!email) continue;
            accounts[email] = { used: true, usedAt: mark?.usedAt || null };
        }
        const payload = JSON.stringify({ version: 1, accounts }, null, 2) + '\n';
        fs.mkdirSync(path.dirname(filePath), { recursive: true });
        const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}`;
        fs.writeFileSync(tmp, payload, { mode: 0o600 });
        fs.renameSync(tmp, filePath);
        try { fs.chmodSync(filePath, 0o600); } catch { /* ignore */ }
    }

    async function setUsed({ email, used = true } = {}) {
        const wantEmail = normalizeEmail(email);
        if (!wantEmail) {
            throw Object.assign(new Error('缺少账号邮箱'), { status: 400, code: 'INVALID_EMAIL' });
        }
        const marks = readUsedMarks();
        const wantUsed = used !== false && used !== 'false';
        if (wantUsed) {
            if (!marks.has(wantEmail)) marks.set(wantEmail, { usedAt: new Date().toISOString() });
        } else {
            marks.delete(wantEmail);
        }
        writeUsedMarks(marks);
        invalidateCache();
        const mark = marks.get(wantEmail) || null;
        return { email: wantEmail, used: Boolean(mark), usedAt: mark?.usedAt || null };
    }

    async function buildSnapshot({ forceRefresh = false } = {}) {
        const paths = getResolvedPaths();
        const profilesDir = typeof getProfilesDir === 'function' ? getProfilesDir() : String(getProfilesDir || '');
        const cacheKey = `${paths.farmStateDir || ''}|${profilesDir}`;
        const nowMs = Date.now();

        if (!forceRefresh && cache && cache.key === cacheKey && nowMs < cache.expiresAt) {
            return cache.snapshot;
        }

        const emptySummary = {
            total: 0,
            withPassword: 0,
            with2fa: 0,
            withRt: 0,
            readyCount: 0,
            withDevice: 0,
            withRisk: 0,
            tunnelLost: 0,
            activeLeases: 0,
            byProduct: {},
            byTenant: {}
        };

        if (!paths.configured) {
            const unconfigured = {
                configured: false,
                reason: 'FARM_STATE_DIR_NOT_FOUND',
                guide: paths.guide,
                farmRoot: paths.farmRoot,
                farmStateDir: paths.farmStateDir,
                repoRoot: paths.repoRoot,
                profilesDir,
                generatedAt: new Date(nowMs).toISOString(),
                summary: emptySummary,
                items: []
            };
            return unconfigured;
        }

        const credFile = path.join(paths.farmStateDir, 'accounts-2fa.jsonl');
        const ledgerFile = path.join(paths.farmStateDir, 'accounts-qr.jsonl');
        const tokensFile = path.join(paths.farmStateDir, 'antigravity-tokens.jsonl');
        const phoneUsageFile = path.join(paths.farmStateDir, 'phone-usage.jsonl');
        const tunnelLostFile = path.join(paths.farmStateDir, 'tunnel-lost.json');

        // 1) Credentials vault — strictly via farm/core/credentials.mjs (booleans & metadata ONLY, zero secret retention)
        const credMod = await loadCredentialsModule(paths);
        const credRows = credMod.readAll(credFile);
        const credsByEmail = new Map();
        for (const raw of credRows) {
            const email = normalizeEmail(raw?.email);
            if (!email) continue;
            let rec = credsByEmail.get(email);
            if (!rec) {
                rec = {
                    hasPassword: false,
                    has2fa: false,
                    exit: null,
                    profileId: null,
                    createdAt: null,
                    firstAt: null,
                    at: null,
                    via: null
                };
                credsByEmail.set(email, rec);
            }
            // Match credentials.mjs iron rule: earlier non-empty credential is NEVER overwritten by later empty row.
            if (!rec.hasPassword && Boolean(raw?.password)) rec.hasPassword = true;
            if (!rec.has2fa && Boolean(raw?.totpSecret || raw?.otpauthUri)) rec.has2fa = true;
            rec.exit = pickNonEmptyString(raw?.exit, rec.exit);
            rec.profileId = pickNonEmptyString(raw?.profileId, rec.profileId);
            const rawCreatedAt = pickNonEmptyString(raw?.createdAt);
            if (isValidTimestamp(rawCreatedAt)) {
                rec.createdAt = isValidTimestamp(rec.createdAt)
                    ? earliestIso(rec.createdAt, rawCreatedAt)
                    : rawCreatedAt;
            } else if (!rec.createdAt && rawCreatedAt) {
                rec.createdAt = rawCreatedAt;
            }
            const rowTs = pickTimestamp(raw);
            if (isValidTimestamp(rowTs)) {
                rec.firstAt = earliestIso(rec.firstAt, rowTs);
            }
            rec.at = latestIso(rec.at, rowTs);
            rec.via = pickNonEmptyString(raw?.via, rec.via);
        }

        // 2) Event ledger — strip all historical plaintext secret fields on read
        const ledgerByEmail = new Map();
        for (const raw of readJsonlRaw(ledgerFile)) {
            const row = stripLedgerSecrets(raw);
            const email = normalizeEmail(row.email);
            if (!email) continue;
            let rec = ledgerByEmail.get(email);
            if (!rec) {
                rec = {
                    stage: null,
                    lastEvent: null,
                    gmailOk: null,
                    nativeProfile: null,
                    exit: null,
                    exitIp: null,
                    exitOrg: null,
                    exitCity: null,
                    exitCountry: null,
                    manualExit: null,
                    eligibility: null,
                    validationRequired: false,
                    projectId: null,
                    modelsCount: null,
                    recoveryPhone: null,
                    recoveryEmail: null,
                    risk: null,
                    cooldownUntil: null,
                    firstSeenAt: null,
                    lastCheckedAt: null,
                    tenantId: null,
                    productId: null,
                    platformType: null,
                    sourceOperator: null,
                    sourcePayload: {}
                };
                ledgerByEmail.set(email, rec);
            }
            rec.stage = pickNonEmptyString(row.stage, rec.stage);
            rec.lastEvent = pickNonEmptyString(row.event || row.stage, rec.lastEvent);
            rec.tenantId = pickNonEmptyString(row.tenantId || row.tenant_id, rec.tenantId);
            rec.productId = pickNonEmptyString(row.productId || row.product_id, rec.productId);
            rec.platformType = pickNonEmptyString(row.platformType || row.platform_type, rec.platformType);
            const rowSourcePayload = row.sourcePayload || row.payload || row.payload_jsonb;
            if (rowSourcePayload && typeof rowSourcePayload === 'object' && !Array.isArray(rowSourcePayload)) {
                rec.sourcePayload = { ...rec.sourcePayload, ...stripLedgerSecrets(rowSourcePayload) };
            }
            rec.sourceOperator = pickNonEmptyString(
                row.sourceOperator || row.source_operator || row.operatorId || rec.sourcePayload?.operatorId || rec.sourcePayload?.promoUsername,
                rec.sourceOperator
            );
            if (typeof row.gmailOk === 'boolean') rec.gmailOk = row.gmailOk;
            rec.nativeProfile = pickNonEmptyString(row.nativeProfile || row.native_profile, rec.nativeProfile);
            rec.exit = pickNonEmptyString(row.exit, rec.exit);
            if (typeof row.manual === 'boolean') {
                rec.manualExit = row.manual;
            } else if (row.event === 'exit-rebind') {
                rec.manualExit = false;
            }
            if (row.event === 'exit-rebind' && row.manual === true) {
                if (Object.prototype.hasOwnProperty.call(row, 'exitIp') || Object.prototype.hasOwnProperty.call(row, 'exit_ip')) {
                    rec.exitIp = pickNonEmptyString(row.exitIp ?? row.exit_ip, null);
                }
                if (Object.prototype.hasOwnProperty.call(row, 'exitOrg') || Object.prototype.hasOwnProperty.call(row, 'exit_org')) {
                    rec.exitOrg = pickNonEmptyString(row.exitOrg ?? row.exit_org, null);
                }
                if (Object.prototype.hasOwnProperty.call(row, 'exitCity') || Object.prototype.hasOwnProperty.call(row, 'exit_city')) {
                    rec.exitCity = pickNonEmptyString(row.exitCity ?? row.exit_city, null);
                }
                if (Object.prototype.hasOwnProperty.call(row, 'exitCountry') || Object.prototype.hasOwnProperty.call(row, 'exit_country')) {
                    rec.exitCountry = pickNonEmptyString(row.exitCountry ?? row.exit_country, null);
                }
            } else {
                rec.exitIp = pickNonEmptyString(row.exitIp || row.exit_ip, rec.exitIp);
                rec.exitOrg = pickNonEmptyString(row.exitOrg || row.exit_org, rec.exitOrg);
                rec.exitCity = pickNonEmptyString(row.exitCity || row.exit_city, rec.exitCity);
                rec.exitCountry = pickNonEmptyString(row.exitCountry || row.exit_country, rec.exitCountry);
            }
            rec.eligibility = pickNonEmptyString(row.eligibility, rec.eligibility);
            if (typeof row.validationRequired === 'boolean') rec.validationRequired = row.validationRequired;
            if (typeof row.validation_required === 'boolean') rec.validationRequired = row.validation_required;
            rec.projectId = pickNonEmptyString(row.projectId || row.project_id, rec.projectId);
            if (typeof row.modelsCount === 'number') rec.modelsCount = row.modelsCount;
            else if (typeof row.models_count === 'number') rec.modelsCount = row.models_count;
            rec.recoveryPhone = pickNonEmptyString(row.recoveryPhone || row.recovery_phone, rec.recoveryPhone);
            rec.recoveryEmail = pickNonEmptyString(row.recoveryEmail || row.recovery_email, rec.recoveryEmail);
            if (row.event === 'risk-cleared' && !row.risk) {
                rec.risk = null;
            } else {
                rec.risk = pickNonEmptyString(row.risk, rec.risk);
            }
            if (Object.prototype.hasOwnProperty.call(row, 'cooldownUntil') && row.cooldownUntil === null) {
                rec.cooldownUntil = null;
            } else {
                rec.cooldownUntil = pickNonEmptyString(row.cooldownUntil || row.cooldown_until, rec.cooldownUntil);
            }
            const rowTs = pickTimestamp(row);
            rec.firstSeenAt = earliestIso(rec.firstSeenAt, rowTs);
            rec.lastCheckedAt = latestIso(rec.lastCheckedAt, rowTs);
        }

        // 3) Antigravity long-lived tokens — metadata ONLY (never copy token values into list)
        const tokensByEmail = new Map();
        for (const raw of readJsonlRaw(tokensFile)) {
            const email = normalizeEmail(raw?.email);
            if (!email) continue;
            const prev = tokensByEmail.get(email) || {};
            tokensByEmail.set(email, {
                hasRt: Boolean(prev.hasRt || raw?.refresh_token),
                eligibility: pickNonEmptyString(raw?.eligibility, prev.eligibility || null),
                projectId: pickNonEmptyString(raw?.project_id || raw?.projectId, prev.projectId || null),
                validationRequired: typeof raw?.validation_required === 'boolean'
                    ? raw.validation_required
                    : Boolean(prev.validationRequired),
                modelsCount: typeof raw?.models_count === 'number'
                    ? raw.models_count
                    : (prev.modelsCount ?? null),
                nativeProfile: pickNonEmptyString(raw?.native_profile || raw?.nativeProfile, prev.nativeProfile || null),
                exit: pickNonEmptyString(raw?.exit, prev.exit || null),
                expiresAt: pickNonEmptyString(raw?.expires_at, prev.expiresAt || null),
                firstAt: earliestIso(prev.firstAt, pickTimestamp(raw)),
                lastAt: latestIso(prev.lastAt, pickTimestamp(raw))
            });
        }

        // 4) Phone usage (keyed by account)
        const phoneByEmail = new Map();
        for (const raw of readJsonlRaw(phoneUsageFile)) {
            const email = normalizeEmail(raw?.account || raw?.email);
            if (!email) continue;
            const prev = phoneByEmail.get(email) || { phone: null, count: 0 };
            prev.count += 1;
            prev.phone = pickNonEmptyString(raw?.phone || raw?.number || raw?.recoveryPhone, prev.phone);
            phoneByEmail.set(email, prev);
        }

        // 5) Tunnel lost map
        const tunnelLostRaw = readJsonObject(tunnelLostFile);
        const tunnelLostSet = new Set();
        for (const key of Object.keys(tunnelLostRaw)) {
            const email = normalizeEmail(key);
            if (email) tunnelLostSet.add(email);
        }

        const usedMarks = readUsedMarks();

        // 6) Scan profiles directory once
        const scan = scanProfilesDirectory(profilesDir);

        // Union of all emails across all authoritative sources
        const allEmails = new Set([
            ...credsByEmail.keys(),
            ...ledgerByEmail.keys(),
            ...tokensByEmail.keys(),
            ...tunnelLostSet.keys()
        ]);

        const items = [];
        for (const email of allEmails) {
            const cred = credsByEmail.get(email) || null;
            const ledger = ledgerByEmail.get(email) || null;
            const tok = tokensByEmail.get(email) || null;
            const phoneRec = phoneByEmail.get(email) || null;
            const acctId = profileIdForAccount(email);

            const device = selectPrimaryDevice({
                acctId,
                scan,
                ledgerNativeProfile: ledger?.nativeProfile || null,
                tokenNativeProfile: tok?.nativeProfile || null,
                profilesDir
            });

            // Fallback exit SN from earliest matching profile.json proxy username (same as open-account.mjs:resolveSignupSn)
            let profileFallbackSn = null;
            const matchedProfiles = scan.byAcctId.get(acctId) || [];
            for (const mp of matchedProfiles) {
                const sn = parseSignupSnFromProxyUsername(mp.proxyUsername);
                if (sn) {
                    profileFallbackSn = sn;
                    break;
                }
            }

            const exitSn = ledger?.exit || tok?.exit || cred?.exit || profileFallbackSn || null;
            const exitIp = ledger?.exitIp || null;
            const primaryEntry = device.primaryNativeProfileId
                ? (scan.byDirName.get(device.primaryNativeProfileId) || null)
                : null;
            const acctDirEntry = scan.byDirName.get(acctId) || null;
            const activeProfileEntry = primaryEntry || acctDirEntry || matchedProfiles[0] || null;
            const hasManualFile = Boolean(
                primaryEntry?.hasManualProxyFile ||
                acctDirEntry?.hasManualProxyFile ||
                matchedProfiles.some((p) => p.hasManualProxyFile)
            );
            const exitKind = classifyAccountExitKind({
                exitSn,
                exitIp,
                proxyManual: Boolean(activeProfileEntry?.proxyManual),
                proxyServer: activeProfileEntry?.proxyServer || '',
                proxyUsername: activeProfileEntry?.proxyUsername || '',
                hasManualFile,
                ledgerManual: ledger?.manualExit ?? null
            });
            const tunnelLost = tunnelLostSet.has(email);
            const hasPassword = Boolean(cred?.hasPassword);
            const has2fa = Boolean(cred?.has2fa);
            const hasRt = Boolean(tok?.hasRt);
            const eligibility = tok?.eligibility || ledger?.eligibility || null;
            const validationRequired = Boolean(tok?.validationRequired || ledger?.validationRequired);
            const projectId = tok?.projectId || ledger?.projectId || null;
            const modelsCount = tok?.modelsCount ?? ledger?.modelsCount ?? null;
            const recoveryPhone = ledger?.recoveryPhone || phoneRec?.phone || null;
            const recoveryEmail = ledger?.recoveryEmail || null;
            const externalImported = Boolean(!has2fa && recoveryEmail);
            const risk = ledger?.risk || null;
            const cooldownUntil = ledger?.cooldownUntil || null;
            const cooldownTs = cooldownUntil ? Date.parse(cooldownUntil) : NaN;
            const inCooldown = Boolean(Number.isFinite(cooldownTs) && cooldownTs > nowMs);
            const cooldownRemainingMs = inCooldown ? Math.max(0, cooldownTs - nowMs) : 0;
            const createdAt = cred?.createdAt || cred?.firstAt || ledger?.firstSeenAt || tok?.firstAt || cred?.at || null;
            const usedMark = usedMarks.get(email) || null;

            const hasDevice = Boolean(device.primaryNativeProfileId);
            const canLaunch = Boolean(hasDevice || has2fa);
            const launchDisabledReason = canLaunch
                ? null
                : '该账号既无本地浏览器设备也未绑定 2FA，暂不可直接启动';

            const lastCheckedAt = latestIso(
                latestIso(ledger?.lastCheckedAt || null, tok?.lastAt || null),
                cred?.at || cred?.createdAt || null
            );

            const localSourcePayload = normalizeSourcePayload(ledger?.sourcePayload);
            const localTenantId = pickNonEmptyString(ledger?.tenantId) || 'default';
            const localProductId = pickNonEmptyString(ledger?.productId) || 'platform-studio';
            const localPlatformType = pickNonEmptyString(ledger?.platformType) || 'google';
            const localSourceOperator = pickNonEmptyString(
                ledger?.sourceOperator || localSourcePayload.operatorId || localSourcePayload.promoUsername
            ) || null;

            items.push({
                email,
                acctId,
                tenantId: localTenantId,
                productId: localProductId,
                platformType: localPlatformType,
                sourceOperator: localSourceOperator,
                sourcePayload: localSourcePayload,
                stage: ledger?.stage || null,
                lastEvent: ledger?.lastEvent || null,
                gmailOk: ledger ? ledger.gmailOk : null,
                hasPassword,
                has2fa,
                hasRt,
                eligibility,
                validationRequired,
                projectId,
                modelsCount,
                recoveryPhone,
                recoveryEmail,
                externalImported,
                device,
                exit: {
                    sn: exitSn,
                    ip: exitIp,
                    org: ledger?.exitOrg || null,
                    city: ledger?.exitCity || null,
                    country: ledger?.exitCountry || null,
                    tunnelLost,
                    kind: exitKind,
                    isPhoneTunnel: exitKind === 'phone_tunnel',
                    isCustomProxy: exitKind === 'custom_proxy'
                },
                risk,
                cooldownUntil,
                inCooldown,
                cooldownRemainingMs,
                requiresLaunchConfirm: Boolean(inCooldown || risk),
                canLaunch,
                launchDisabledReason,
                createdAt,
                used: Boolean(usedMark),
                usedAt: usedMark?.usedAt || null,
                lastCheckedAt
            });
        }

        // Deterministic sort: running/good-login/2FA/device accounts first, then by lastCheckedAt desc, then email asc
        items.sort((a, b) => {
            const score = (x) =>
                (x.device.leaseStatus === 'active' ? 1000 : 0) +
                (x.hasRt ? 200 : 0) +
                (x.device.hasGoodState || x.device.loginCookieCount >= 6 ? 100 : 0) +
                (x.has2fa ? 50 : 0) +
                (x.device.primaryNativeProfileId ? 20 : 0);
            const diff = score(b) - score(a);
            if (diff !== 0) return diff;
            const ta = a.lastCheckedAt ? Date.parse(a.lastCheckedAt) : 0;
            const tb = b.lastCheckedAt ? Date.parse(b.lastCheckedAt) : 0;
            if (Number.isFinite(ta) && Number.isFinite(tb) && tb !== ta) return tb - ta;
            return a.email.localeCompare(b.email);
        });

        const localSourceCounts = computeSourceSummaryCounts(items);
        const summary = {
            total: items.length,
            withPassword: items.filter((x) => x.hasPassword).length,
            with2fa: items.filter((x) => x.has2fa).length,
            withRt: items.filter((x) => x.hasRt).length,
            readyCount: items.filter((x) => x.eligibility === 'ready' || x.gmailOk === true).length,
            withDevice: items.filter((x) => Boolean(x.device.primaryNativeProfileId)).length,
            withRisk: items.filter((x) => Boolean(x.risk || x.inCooldown)).length,
            tunnelLost: items.filter((x) => x.exit.tunnelLost).length,
            activeLeases: items.filter((x) => x.device.leaseStatus === 'active').length,
            byProduct: localSourceCounts.byProduct,
            byTenant: localSourceCounts.byTenant
        };

        const snapshot = {
            configured: true,
            reason: null,
            guide: null,
            farmRoot: paths.farmRoot,
            farmStateDir: paths.farmStateDir,
            repoRoot: paths.repoRoot,
            profilesDir,
            generatedAt: new Date(nowMs).toISOString(),
            summary,
            items
        };

        cache = {
            key: cacheKey,
            expiresAt: nowMs + Math.max(0, Number(cacheTtlMs) || 0),
            snapshot
        };
        return snapshot;
    }

    function applyQueryAndFilter(
        rawItems,
        { query = '', filter = 'all', productId = '', tenantId = '', operator = '', activeJobsByEmail = null } = {}
    ) {
        let items = rawItems.map((item) => {
            const activeJobId = activeJobsByEmail instanceof Map
                ? (activeJobsByEmail.get(item.email) || null)
                : (activeJobsByEmail && activeJobsByEmail[item.email]) || null;
            if (!activeJobId && !item.device?.activeJobId) return item;
            return {
                ...item,
                device: {
                    ...item.device,
                    activeJobId
                }
            };
        });

        const wantProduct = String(productId || '').trim();
        if (wantProduct && wantProduct !== 'all') {
            items = items.filter((x) => (pickNonEmptyString(x.productId) || 'platform-studio') === wantProduct);
        }
        const wantTenant = String(tenantId || '').trim();
        if (wantTenant && wantTenant !== 'all') {
            items = items.filter((x) => (pickNonEmptyString(x.tenantId) || 'default') === wantTenant);
        }
        const wantOperator = String(operator || '').trim().toLowerCase();
        if (wantOperator && wantOperator !== 'all') {
            items = items.filter((x) => String(x.sourceOperator || '').trim().toLowerCase() === wantOperator);
        }

        const q = String(query || '').trim().toLowerCase();
        if (q) {
            items = items.filter((x) => {
                const exitKindKeywords = x.exit?.kind === 'phone_tunnel'
                    ? ['手机代理', '手机隧道', 'phone_tunnel']
                    : x.exit?.kind === 'custom_proxy'
                        ? ['自定义代理', '手动代理', 'custom_proxy']
                        : [];
                return (
                    x.email.includes(q) ||
                    x.acctId.includes(q) ||
                    String(x.productId || 'platform-studio').toLowerCase().includes(q) ||
                    String(x.tenantId || 'default').toLowerCase().includes(q) ||
                    String(x.sourceOperator || '').toLowerCase().includes(q) ||
                    String(x.platformType || '').toLowerCase().includes(q) ||
                    String(x.sourcePayload?.note || '').toLowerCase().includes(q) ||
                    String(x.device?.primaryNativeProfileId || '').toLowerCase().includes(q) ||
                    String(x.exit?.sn || '').toLowerCase().includes(q) ||
                    String(x.exit?.ip || '').toLowerCase().includes(q) ||
                    String(x.exit?.org || '').toLowerCase().includes(q) ||
                    String(x.exit?.city || '').toLowerCase().includes(q) ||
                    exitKindKeywords.some((kw) => kw.includes(q)) ||
                    String(x.recoveryPhone || '').toLowerCase().includes(q) ||
                    String(x.stage || '').toLowerCase().includes(q)
                );
            });
        }

        const f = String(filter || 'all').trim().toLowerCase();
        if (f === 'has_2fa') items = items.filter((x) => x.has2fa);
        else if (f === 'has_rt') items = items.filter((x) => x.hasRt);
        else if (f === 'external_import') items = items.filter((x) => Boolean(x.externalImported));
        else if (f === 'unused') items = items.filter((x) => !x.used);
        else if (f === 'has_rt_unused') items = items.filter((x) => Boolean(x.hasRt) && !x.used);
        else if (f === 'has_device') items = items.filter((x) => Boolean(x.device?.primaryNativeProfileId));
        else if (f === 'good_login') items = items.filter((x) => x.device?.hasGoodState || (x.device?.loginCookieCount || 0) >= 6);
        else if (f === 'risk') items = items.filter((x) => Boolean(x.risk || x.inCooldown));
        else if (f === 'tunnel_lost') items = items.filter((x) => x.exit?.tunnelLost);
        else if (f === 'running') {
            items = items.filter((x) =>
                x.device?.leaseStatus === 'active' ||
                Boolean(x.device?.activeJobId) ||
                x.remoteLease?.status === 'active'
            );
        }

        return items;
    }

    function enrichServerItemsWithLocalState(rawItems, { profilesDir, pendingUploads = [] } = {}) {
        const usedMarks = readUsedMarks();
        const pendingMap = new Map();
        for (const p of pendingUploads) {
            if (p?.deviceId) pendingMap.set(p.deviceId, p);
        }
        const nowMs = Date.now();
        return (Array.isArray(rawItems) ? rawItems : []).map((raw) => {
            const email = normalizeEmail(raw?.email);
            const acctId = String(raw?.acctId || profileIdForAccount(email)).trim();
            const devId = raw?.device?.primaryNativeProfileId || raw?.primaryDeviceId || null;
            const localLease = (devId && profilesDir)
                ? inspectProfileLease(devId, profilesDir)
                : { status: 'idle', pid: null };
            const devDir = (devId && profilesDir) ? path.join(profilesDir, devId) : null;
            const dirtyOffline = devDir ? readOfflineDirtyMarker(devDir) : null;
            const pendingUpload = devId ? (pendingMap.get(devId) || null) : null;

            const remoteLease = raw?.remoteLease || null;
            const isLocalActive = localLease.status === 'active';
            const isRemoteActive = remoteLease?.status === 'active';
            const effectiveLeaseStatus = isLocalActive
                ? 'active'
                : (isRemoteActive ? 'active' : (localLease.status || raw?.device?.leaseStatus || 'idle'));

            const cooldownUntil = raw?.cooldownUntil || null;
            const cooldownTs = cooldownUntil ? Date.parse(cooldownUntil) : NaN;
            const inCooldown = Boolean(
                raw?.inCooldown || (Number.isFinite(cooldownTs) && cooldownTs > nowMs)
            );
            const cooldownRemainingMs = inCooldown && Number.isFinite(cooldownTs)
                ? Math.max(0, cooldownTs - nowMs)
                : Number(raw?.cooldownRemainingMs || 0);

            const hasDevice = Boolean(devId);
            const has2fa = Boolean(raw?.has2fa);
            const canLaunch = raw?.canLaunch !== undefined ? Boolean(raw.canLaunch) : Boolean(hasDevice || has2fa);
            const usedMark = usedMarks.get(email) || null;
            const createdAt = pickNonEmptyString(raw?.createdAt)
                || pickNonEmptyString(raw?.created_at)
                || pickNonEmptyString(raw?.credentialCreatedAt)
                || null;
            const used = Boolean(raw?.used || usedMark);
            const usedAt = usedMark?.usedAt || pickNonEmptyString(raw?.usedAt) || null;

            const sourcePayload = normalizeSourcePayload(raw?.sourcePayload ?? raw?.payload ?? raw?.payload_jsonb);
            const tenantId = pickNonEmptyString(raw?.tenantId || raw?.tenant_id) || 'default';
            const productId = pickNonEmptyString(raw?.productId || raw?.product_id) || 'platform-studio';
            const platformType = pickNonEmptyString(raw?.platformType || raw?.platform_type) || 'google';
            const sourceOperator = pickNonEmptyString(
                raw?.sourceOperator || raw?.source_operator || sourcePayload?.operatorId || sourcePayload?.promoUsername
            ) || null;

            const rawExitSn = raw?.exit?.sn || null;
            const rawExitIp = raw?.exit?.ip || null;
            const localExitSignals = inspectLocalProfileExitSignals(profilesDir, [devId, acctId], rawExitSn);
            const exitKind = classifyAccountExitKind({
                exitSn: rawExitSn,
                exitIp: rawExitIp,
                ...localExitSignals,
                ledgerManual: typeof raw?.exit?.manual === 'boolean' ? raw.exit.manual : null
            });

            return {
                id: raw?.id || null,
                email,
                acctId,
                tenantId,
                productId,
                platformType,
                sourceOperator,
                sourcePayload,
                stage: raw?.stage || null,
                lastEvent: raw?.lastEvent || null,
                gmailOk: raw?.gmailOk ?? null,
                hasPassword: Boolean(raw?.hasPassword),
                has2fa,
                hasRt: Boolean(raw?.hasRt),
                eligibility: raw?.eligibility || null,
                validationRequired: Boolean(raw?.validationRequired),
                projectId: raw?.projectId || null,
                modelsCount: raw?.modelsCount ?? null,
                recoveryPhone: raw?.recoveryPhone || null,
                recoveryEmail: raw?.recoveryEmail || null,
                externalImported: Boolean(!has2fa && raw?.recoveryEmail),
                device: {
                    primaryNativeProfileId: devId,
                    matchedCount: raw?.device?.matchedCount ?? (hasDevice ? 1 : 0),
                    selectionSource: raw?.device?.selectionSource || 'vault',
                    hasProfileJson: Boolean(raw?.device?.hasProfileJson),
                    hasStorageState: Boolean(raw?.device?.hasStorageState),
                    hasGoodState: Boolean(raw?.device?.hasGoodState),
                    loginCookieCount: Number(raw?.device?.loginCookieCount || 0),
                    goodCookieCount: Number(raw?.device?.goodCookieCount || 0),
                    deviceModel: raw?.device?.deviceModel || null,
                    revision: raw?.device?.revision ?? null,
                    leaseStatus: effectiveLeaseStatus,
                    leasePid: isLocalActive ? localLease.pid : (remoteLease?.holderPid ?? raw?.device?.leasePid ?? null),
                    localLeaseStatus: localLease.status,
                    localLeasePid: localLease.pid ?? null,
                    isLocalActive,
                    activeJobId: raw?.device?.activeJobId || null
                },
                exit: {
                    sn: rawExitSn,
                    ip: rawExitIp,
                    org: raw?.exit?.org || null,
                    city: raw?.exit?.city || null,
                    country: raw?.exit?.country || null,
                    tunnelLost: Boolean(raw?.exit?.tunnelLost),
                    kind: exitKind,
                    isPhoneTunnel: exitKind === 'phone_tunnel',
                    isCustomProxy: exitKind === 'custom_proxy'
                },
                risk: raw?.risk || null,
                cooldownUntil,
                inCooldown,
                cooldownRemainingMs,
                requiresLaunchConfirm: Boolean(raw?.requiresLaunchConfirm || inCooldown || raw?.risk),
                canLaunch,
                launchDisabledReason: canLaunch ? null : (raw?.launchDisabledReason || '该账号既无设备也未绑定 2FA，暂不可直接启动'),
                createdAt,
                used,
                usedAt,
                lastCheckedAt: raw?.lastCheckedAt || null,
                remoteLease,
                dirtyOffline,
                pendingUpload
            };
        });
    }

    async function listAccountsServerMode({
        query = '',
        filter = 'all',
        productId = '',
        tenantId = '',
        operator = '',
        activeJobsByEmail = null
    } = {}) {
        const paths = getResolvedPaths();
        const profilesDir = typeof getProfilesDir === 'function' ? getProfilesDir() : String(getProfilesDir || '');
        const vaultClient = typeof getVaultClient === 'function' ? getVaultClient() : null;
        const pendingUploads = vaultClient && typeof vaultClient.listPendingUploads === 'function'
            ? vaultClient.listPendingUploads()
            : [];

        const emptySummary = {
            total: 0,
            withPassword: 0,
            with2fa: 0,
            withRt: 0,
            readyCount: 0,
            withDevice: 0,
            withRisk: 0,
            tunnelLost: 0,
            activeLeases: 0,
            byProduct: {},
            byTenant: {}
        };

        if (!vaultClient || !vaultClient.isConfigured()) {
            return {
                configured: false,
                mode: 'server',
                offline: false,
                cachedAt: null,
                reason: 'VAULT_NOT_CONFIGURED',
                guide: '当前处于服务端模式，请先配置 Account Vault 服务端地址与机器令牌。',
                farmRoot: paths.farmRoot,
                farmStateDir: paths.farmStateDir,
                repoRoot: paths.repoRoot,
                profilesDir,
                generatedAt: new Date().toISOString(),
                pendingUploadsCount: pendingUploads.length,
                pendingUploads,
                summary: emptySummary,
                items: []
            };
        }

        try {
            const remote = await vaultClient.listAccounts();
            const enriched = enrichServerItemsWithLocalState(remote.items, { profilesDir, pendingUploads });
            const items = applyQueryAndFilter(enriched, { query, filter, productId, tenantId, operator, activeJobsByEmail });
            const sourceCounts = computeSourceSummaryCounts(enriched);
            const mergedSummary = {
                ...emptySummary,
                ...(remote.summary || {}),
                byProduct: remote.summary?.byProduct && typeof remote.summary.byProduct === 'object'
                    ? remote.summary.byProduct
                    : sourceCounts.byProduct,
                byTenant: remote.summary?.byTenant && typeof remote.summary.byTenant === 'object'
                    ? remote.summary.byTenant
                    : sourceCounts.byTenant
            };
            return {
                configured: remote.configured !== false,
                mode: 'server',
                offline: false,
                cachedAt: null,
                reason: remote.reason || null,
                guide: remote.guide || null,
                farmRoot: paths.farmRoot,
                farmStateDir: paths.farmStateDir,
                repoRoot: paths.repoRoot,
                profilesDir,
                generatedAt: remote.generatedAt || new Date().toISOString(),
                pendingUploadsCount: pendingUploads.length,
                pendingUploads,
                summary: mergedSummary,
                items
            };
        } catch (err) {
            const isOffline = typeof vaultClient.isNetworkFailureError === 'function'
                ? vaultClient.isNetworkFailureError(err)
                : false;
            const isUnavailable = isOffline || (err?.status === 503 && err?.code !== 'vault_not_configured');
            if (!isUnavailable) {
                throw err;
            }
            const cached = typeof vaultClient.getOfflineCachedAccounts === 'function'
                ? vaultClient.getOfflineCachedAccounts()
                : null;
            const safeOfflineMsg = redactStoreErrorText(err?.message || '');
            if (!cached) {
                return {
                    configured: false,
                    mode: 'server',
                    offline: true,
                    cachedAt: null,
                    offlineError: safeOfflineMsg || '无法连接服务端 Account Vault',
                    reason: 'VAULT_OFFLINE_NO_CACHE',
                    guide: `当前无法连接服务端 Account Vault（${safeOfflineMsg || '网络不可达'}），且本地尚无缓存快照。`,
                    farmRoot: paths.farmRoot,
                    farmStateDir: paths.farmStateDir,
                    repoRoot: paths.repoRoot,
                    profilesDir,
                    generatedAt: new Date().toISOString(),
                    pendingUploadsCount: pendingUploads.length,
                    pendingUploads,
                    summary: emptySummary,
                    items: []
                };
            }
            const enriched = enrichServerItemsWithLocalState(cached.items, { profilesDir, pendingUploads });
            const items = applyQueryAndFilter(enriched, { query, filter, productId, tenantId, operator, activeJobsByEmail });
            const sourceCounts = computeSourceSummaryCounts(enriched);
            const cachedSummary = {
                ...emptySummary,
                ...(cached.summary || {}),
                byProduct: cached.summary?.byProduct && typeof cached.summary.byProduct === 'object'
                    ? cached.summary.byProduct
                    : sourceCounts.byProduct,
                byTenant: cached.summary?.byTenant && typeof cached.summary.byTenant === 'object'
                    ? cached.summary.byTenant
                    : sourceCounts.byTenant
            };
            return {
                configured: cached.configured !== false,
                mode: 'server',
                offline: true,
                cachedAt: cached.cachedAt || cached.generatedAt || null,
                offlineError: safeOfflineMsg || '无法连接服务端 Account Vault',
                reason: null,
                guide: null,
                farmRoot: paths.farmRoot,
                farmStateDir: paths.farmStateDir,
                repoRoot: paths.repoRoot,
                profilesDir,
                generatedAt: cached.generatedAt || cached.cachedAt || new Date().toISOString(),
                pendingUploadsCount: pendingUploads.length,
                pendingUploads,
                summary: cachedSummary,
                items
            };
        }
    }

    async function listAccounts({
        query = '',
        filter = 'all',
        productId = '',
        tenantId = '',
        operator = '',
        forceRefresh = false,
        activeJobsByEmail = null
    } = {}) {
        if (resolveMode() === 'server') {
            return listAccountsServerMode({ query, filter, productId, tenantId, operator, activeJobsByEmail });
        }

        const snapshot = await buildSnapshot({ forceRefresh });
        if (!snapshot.configured) {
            return {
                ...snapshot,
                mode: 'local',
                offline: false,
                cachedAt: null
            };
        }

        const items = applyQueryAndFilter(snapshot.items, {
            query,
            filter,
            productId,
            tenantId,
            operator,
            activeJobsByEmail
        });

        return {
            ...snapshot,
            mode: 'local',
            offline: false,
            cachedAt: null,
            items
        };
    }

    async function revealSecret({ email, field, confirm = false } = {}) {
        const wantEmail = normalizeEmail(email);
        if (!wantEmail) {
            throw Object.assign(new Error('缺少账号邮箱'), { status: 400, code: 'INVALID_EMAIL' });
        }
        if (confirm !== true) {
            throw Object.assign(new Error('揭示敏感字段需要显式确认 confirm=true'), { status: 400, code: 'CONFIRM_REQUIRED' });
        }
        const allowedFields = new Set(['password', 'totp_code', 'totp_secret', 'refresh_token']);
        const wantField = String(field || '').trim();
        if (!allowedFields.has(wantField)) {
            throw Object.assign(new Error(`不支持的敏感字段: ${wantField}`), { status: 400, code: 'INVALID_FIELD' });
        }

        if (resolveMode() === 'server') {
            const vaultClient = typeof getVaultClient === 'function' ? getVaultClient() : null;
            if (!vaultClient || !vaultClient.isConfigured()) {
                throw Object.assign(new Error('尚未配置 Account Vault 服务端'), { status: 400, code: 'VAULT_NOT_CONFIGURED' });
            }
            const res = await vaultClient.revealSecret(wantEmail, wantField);
            return {
                email: res.email || wantEmail,
                field: res.field || wantField,
                value: res.value,
                secondsRemaining: res.secondsRemaining ?? res.remainingSec ?? undefined,
                expiresInMs: res.expiresInMs ?? DEFAULT_REVEAL_TTL_MS
            };
        }

        const paths = getResolvedPaths();
        if (!paths.configured) {
            throw Object.assign(new Error('尚未配置 farm 数据目录'), { status: 400, code: 'FARM_STATE_DIR_NOT_FOUND' });
        }

        if (wantField === 'refresh_token') {
            const tokensFile = path.join(paths.farmStateDir, 'antigravity-tokens.jsonl');
            let latestRt = '';
            for (const row of readJsonlRaw(tokensFile)) {
                if (normalizeEmail(row?.email) !== wantEmail) continue;
                if (row?.refresh_token) latestRt = String(row.refresh_token);
            }
            if (!latestRt) {
                throw Object.assign(new Error('该账号未找到长期令牌（RT）'), { status: 404, code: 'RT_NOT_FOUND' });
            }
            return {
                email: wantEmail,
                field: 'refresh_token',
                value: latestRt,
                expiresInMs: DEFAULT_REVEAL_TTL_MS
            };
        }

        // password / totp_code / totp_secret MUST read ONLY via farm/core/credentials.mjs
        const credMod = await loadCredentialsModule(paths);
        const credFile = path.join(paths.farmStateDir, 'accounts-2fa.jsonl');
        const cred = credMod.loadCredentials(wantEmail, credFile);
        if (!cred) {
            throw Object.assign(new Error('凭据保险柜中未找到该账号'), { status: 404, code: 'CRED_NOT_FOUND' });
        }

        if (wantField === 'password') {
            if (!cred.password) {
                throw Object.assign(new Error('该账号未保存密码'), { status: 404, code: 'PASSWORD_NOT_FOUND' });
            }
            return {
                email: wantEmail,
                field: 'password',
                value: cred.password,
                expiresInMs: DEFAULT_REVEAL_TTL_MS
            };
        }

        const secretSource = cred.totpSecret || cred.otpauthUri || '';
        const rawSecret = extractTotpSecret(secretSource);
        if (!rawSecret) {
            throw Object.assign(new Error('该账号未绑定 2FA 密钥'), { status: 404, code: 'TOTP_NOT_FOUND' });
        }

        if (wantField === 'totp_secret') {
            return {
                email: wantEmail,
                field: 'totp_secret',
                value: rawSecret,
                expiresInMs: DEFAULT_REVEAL_TTL_MS
            };
        }

        // totp_code
        const secondsRemaining = 30 - (Math.floor(Date.now() / 1000) % 30);
        const code = generateTotp(secretSource, 0);
        return {
            email: wantEmail,
            field: 'totp_code',
            value: code,
            secondsRemaining,
            expiresInMs: DEFAULT_REVEAL_TTL_MS
        };
    }

    return {
        getMode: resolveMode,
        getResolvedPaths,
        invalidateCache,
        listAccounts,
        revealSecret,
        setUsed
    };
}
