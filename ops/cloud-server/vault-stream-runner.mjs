// SPDX-License-Identifier: AGPL-3.0-or-later
// Account Vault Cloud Stream Runner:
// Launches isolated per-session Xvnc + openbox + Camoufox instances strictly locked
// to each account's pulled ProfileSpecV2 viewport and PG account/resource leases.
//
// Critical invariants:
//   - Subaccounts get FULL browser operation permissions inside the cloud browser
//     (no DevTools/download/page/clipboard restrictions; Xvnc keeps CutText enabled).
//   - Xvnc -geometry is locked strictly to ProfileSpecV2 screen/window dimensions
//     (client width/height overrides are ignored).
//   - NEVER SIGKILL an active Camoufox browser (AGENTS.md §5): always flush
//     storage-state.json via graceful stop and push snapshot with leaseToken + fencingToken
//     before releasing PG resource/account leases and tearing down Xvnc/openbox/workdir.
//   - NEVER writes to desktop-state.json (Line A) or external state directories.

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
    computeProfileIdentitySha256,
    VAULT_ERROR_CODES
} from './account-vault-contract.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function loadCloudBrowserRuntimeModule() {
    const candidates = [
        path.resolve(__dirname, 'core', 'cloud-browser-runtime.mjs'),
        path.resolve(process.cwd(), 'ops', 'cloud-server', 'core', 'cloud-browser-runtime.mjs'),
        path.resolve(process.cwd(), 'cloud-server', 'core', 'cloud-browser-runtime.mjs')
    ];
    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
            return import(pathToFileURL(candidate).href);
        }
    }
    throw new Error(`Unable to locate core/cloud-browser-runtime.mjs from ${__dirname}`);
}

const {
    allocateDisplaySlot,
    buildXvncArgs,
    createOpenboxConfig,
    isTcpPortFree,
    stopXvncAndOpenbox,
    terminateChildProcess,
    waitForEndpointOpen
} = await loadCloudBrowserRuntimeModule();

let _cachedL0ProfileSpecMod = undefined;
async function loadL0ProfileSpecModule() {
    if (_cachedL0ProfileSpecMod !== undefined) return _cachedL0ProfileSpecMod;
    const candidates = [
        process.env.CAMOUFOX_CORE_ROOT
            ? path.resolve(process.env.CAMOUFOX_CORE_ROOT, 'src', 'camoufox', 'profile-spec-v2.mjs')
            : null,
        path.resolve(__dirname, '..', 'src', 'camoufox', 'profile-spec-v2.mjs'),
        path.resolve(__dirname, '..', '..', 'src', 'camoufox', 'profile-spec-v2.mjs'),
        path.resolve(__dirname, '..', '..', 'fingerprint', 'src', 'camoufox', 'profile-spec-v2.mjs')
    ].filter(Boolean);
    for (const candidate of candidates) {
        if (!fs.existsSync(candidate)) continue;
        try {
            _cachedL0ProfileSpecMod = await import(pathToFileURL(candidate).href);
            return _cachedL0ProfileSpecMod;
        } catch {
            // Try next candidate or self-contained fallback
        }
    }
    _cachedL0ProfileSpecMod = null;
    return null;
}

async function defaultValidateSpecBeforeLaunch(opts = {}) {
    const l0Mod = await loadL0ProfileSpecModule();
    if (l0Mod && typeof l0Mod.validateSpecBeforeLaunch === 'function') {
        return l0Mod.validateSpecBeforeLaunch(opts);
    }
    // Self-contained flat cloud release fallback (zero dependency on external dirs)
    const { profileSpec, expectedIdentitySha256 = null, throwOnError = true } = opts;
    if (!profileSpec || typeof profileSpec !== 'object') {
        const err = new Error('Missing or invalid ProfileSpecV2');
        err.status = 409;
        err.statusCode = 409;
        err.code = VAULT_ERROR_CODES.IDENTITY_DRIFT;
        if (throwOnError) throw err;
        return { ok: false, errors: [err.message] };
    }
    const actualSha = computeProfileIdentitySha256(profileSpec);
    if (expectedIdentitySha256) {
        const expectedNorm = String(expectedIdentitySha256).trim().toLowerCase();
        if (expectedNorm && actualSha !== expectedNorm) {
            const err = new Error(`ProfileSpec identity mismatch: expected ${expectedNorm}, got ${actualSha}`);
            err.status = 409;
            err.statusCode = 409;
            err.code = VAULT_ERROR_CODES.IDENTITY_DRIFT;
            err.expectedIdentitySha256 = expectedNorm;
            err.incomingIdentitySha256 = actualSha;
            if (throwOnError) throw err;
            return { ok: false, errors: [err.message], actualIdentitySha256: actualSha };
        }
    }
    return { ok: true, actualIdentitySha256: actualSha, errors: [] };
}

const DEFAULT_DISPLAY_START = 40;
const DEFAULT_DISPLAY_END = 199;
const DEFAULT_VIEWPORT_WIDTH = 1440;
const DEFAULT_VIEWPORT_HEIGHT = 900;
const LEGACY_ACCOUNT_VIEWPORT_WIDTH = 1360;
const LEGACY_ACCOUNT_VIEWPORT_HEIGHT = 900;
const MIN_VIEWPORT_WIDTH = 800;
const MAX_VIEWPORT_WIDTH = 3840;
const MIN_VIEWPORT_HEIGHT = 600;
const MAX_VIEWPORT_HEIGHT = 2160;
const DEFAULT_IDLE_TIMEOUT_MS = Number(process.env.VAULT_STREAM_IDLE_TIMEOUT_MS) || 10 * 60 * 1000;
const DEFAULT_NEVER_CONNECTED_TIMEOUT_MS = Number(process.env.VAULT_STREAM_NEVER_CONNECTED_TIMEOUT_MS) || 2 * 60 * 1000;
const DEFAULT_HEARTBEAT_INTERVAL_MS = 30_000;
const DEFAULT_REAPER_INTERVAL_MS = 15_000;
const DEFAULT_LEASE_TTL_SEC = 180;
const DEFAULT_TERMINATE_TIMEOUT_MS = 1500;
const DEFAULT_OPENBOX_SETTLE_MS = 250;
const DEFAULT_WAIT_TIMEOUT_MS = 8000;
const DEFAULT_RPC_TIMEOUT_MS = 15_000;
const PROBE_RPC_TIMEOUT_MS = 20_000;
const ROTATE_RPC_TIMEOUT_MS = 15_000;
const LAUNCH_RPC_TIMEOUT_MS = 60_000;
const STOP_RPC_TIMEOUT_MS = 30_000;
const DEFAULT_MACHINE_ID = 'cloud-stream';
const DEFAULT_LINUX_WORK_ROOT = '/var/lib/camoufox-vault-sessions';
const GOOD_STATE_MIN_COOKIES = 3;
const VAULT_WIREGUARD_UNSUPPORTED_MESSAGE = '当前云端节点暂不支持 WireGuard 代理（缺少 Linux WireGuard 桥接与 CAP_NET_ADMIN），请将 WireGuard 转为 SOCKS5/HTTP/HTTPS 入口后再填写';

function isPlainObject(value) {
    return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function makeVaultError(message, status, code, extra = {}) {
    const err = new Error(message);
    err.status = status;
    err.statusCode = status;
    err.code = code;
    return Object.assign(err, extra);
}

function isPrivateOrBlockedRotateIpv4(ip) {
    const parts = String(ip || '').split('.').map((p) => Number(p));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8 RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
    if (a >= 224) return true; // multicast & reserved
    return false;
}

function isPrivateOrBlockedRotateIpv6(rawIp) {
    const clean = String(rawIp || '').trim().toLowerCase().split('%')[0];
    if (!net.isIPv6(clean)) return true;
    const halves = clean.split('::');
    if (halves.length > 2) return true;
    const parseGroups = (part) => {
        if (!part) return [];
        const segs = part.split(':');
        const out = [];
        for (let i = 0; i < segs.length; i += 1) {
            const s = segs[i];
            if (s.includes('.') && i === segs.length - 1) {
                const v4 = s.split('.').map((p) => Number(p));
                if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
                const v4Int = (((v4[0] << 24) | (v4[1] << 16) | (v4[2] << 8) | v4[3]) >>> 0);
                out.push((v4Int >>> 16) & 0xffff, v4Int & 0xffff);
            } else {
                if (!/^[0-9a-f]{1,4}$/.test(s)) return null;
                out.push(parseInt(s, 16));
            }
        }
        return out;
    };
    const left = parseGroups(halves[0]);
    const right = halves.length === 2 ? parseGroups(halves[1]) : [];
    if (!left || !right) return true;
    let groups;
    if (halves.length === 2) {
        const missing = 8 - (left.length + right.length);
        if (missing < 0) return true;
        groups = [...left, ...new Array(missing).fill(0), ...right];
    } else {
        if (left.length !== 8) return true;
        groups = left;
    }
    let val = 0n;
    for (const g of groups) {
        val = (val << 16n) | BigInt(g);
    }
    if (val === 0n || val === 1n) return true; // :: and ::1
    const upper96 = val >> 32n;
    if (upper96 === 0xffffn || upper96 === 0n || upper96 === 0x0064ff9b0000000000000000n) {
        const low32 = Number(val & 0xffffffffn);
        const mappedV4 = `${(low32 >>> 24) & 0xff}.${(low32 >>> 16) & 0xff}.${(low32 >>> 8) & 0xff}.${low32 & 0xff}`;
        return isPrivateOrBlockedRotateIpv4(mappedV4);
    }
    if ((val >> 121n) === 0x7en) return true; // fc00::/7 ULA
    if ((val >> 118n) === 0x3fan) return true; // fe80::/10 link-local
    if ((val >> 120n) === 0xffn) return true; // ff00::/8 multicast
    return false;
}

function assertValidRotateUrl(rawUrl, { allowPrivateHosts = false } = {}) {
    const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : '';
    if (!trimmed) {
        throw makeVaultError(
            '当前代理覆盖未配置 IP 轮换 URL',
            400,
            VAULT_ERROR_CODES.NO_ROTATE_URL || 'vault_no_rotate_url'
        );
    }
    if (/[\r\n\0]/.test(trimmed) || trimmed.length > 2048) {
        throw makeVaultError(
            'IP 轮换 URL 格式无效',
            400,
            VAULT_ERROR_CODES.PROXY_INVALID || 'vault_proxy_invalid'
        );
    }
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw makeVaultError(
            'IP 轮换 URL 必须是合法的 http:// 或 https:// 地址',
            400,
            VAULT_ERROR_CODES.PROXY_INVALID || 'vault_proxy_invalid'
        );
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw makeVaultError(
            `IP 轮换 URL 协议 "${parsed.protocol}" 被禁止，仅允许 http(s)`,
            403,
            VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked'
        );
    }
    if (!allowPrivateHosts) {
        let host = String(parsed.hostname || '').trim().toLowerCase().replace(/\.+$/, '');
        if (host.startsWith('[') && host.endsWith(']')) {
            host = host.slice(1, -1);
        }
        if (!host) {
            throw makeVaultError(
                'IP 轮换 URL 缺少有效主机名',
                400,
                VAULT_ERROR_CODES.PROXY_INVALID || 'vault_proxy_invalid'
            );
        }
        if (net.isIPv4(host)) {
            if (isPrivateOrBlockedRotateIpv4(host)) {
                throw makeVaultError(
                    'IP 轮换 URL 指向私有/回环/保留 IPv4 地址，已拦截以防 SSRF',
                    403,
                    VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked'
                );
            }
        } else if (net.isIPv6(host)) {
            if (isPrivateOrBlockedRotateIpv6(host)) {
                throw makeVaultError(
                    'IP 轮换 URL 指向私有/回环/保留 IPv6 地址，已拦截以防 SSRF',
                    403,
                    VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked'
                );
            }
        } else if (
            host === 'localhost'
            || host.endsWith('.localhost')
            || host === 'localhost.localdomain'
            || host.endsWith('.localhost.localdomain')
            || host === 'ip6-localhost'
            || host === 'ip6-loopback'
            || host === 'metadata'
            || host === 'metadata.google.internal'
            || host.endsWith('.local')
            || host.endsWith('.internal')
        ) {
            throw makeVaultError(
                'IP 轮换 URL 指向本地或内网域名，已拦截以防 SSRF',
                403,
                VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked'
            );
        }
    }
    return trimmed;
}

function isSafeDeviceId(deviceId) {
    if (typeof deviceId !== 'string') return false;
    const trimmed = deviceId.trim();
    if (!trimmed || trimmed !== deviceId) return false;
    if (trimmed === '.' || trimmed === '..') return false;
    if (trimmed.includes('/') || trimmed.includes('\\') || trimmed.includes('\0') || trimmed.includes('..')) {
        return false;
    }
    return true;
}

function clampInt(val, min, max) {
    const n = Math.trunc(Number(val));
    if (!Number.isFinite(n)) return null;
    return Math.max(min, Math.min(max, n));
}

function extractRawDimensions(candidate) {
    if (candidate === null || candidate === undefined) return null;
    if (Array.isArray(candidate) && candidate.length >= 2) {
        const w = Number(candidate[0]);
        const h = Number(candidate[1]);
        if (Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0) {
            return { width: w, height: h };
        }
        return null;
    }
    if (typeof candidate === 'string') {
        const m = /^\s*(\d+)\s*[xX*×]\s*(\d+)\s*$/.exec(candidate);
        if (m) {
            const w = Number(m[1]);
            const h = Number(m[2]);
            if (Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0) {
                return { width: w, height: h };
            }
        }
        return null;
    }
    if (isPlainObject(candidate)) {
        const pairs = [
            [candidate.width, candidate.height],
            [candidate.outerWidth, candidate.outerHeight],
            [candidate.availWidth, candidate.availHeight],
            [candidate.innerWidth, candidate.innerHeight],
            [candidate.maxWidth, candidate.maxHeight],
            [candidate.minWidth, candidate.minHeight],
            [candidate.w, candidate.h]
        ];
        for (const [rw, rh] of pairs) {
            const w = Number(rw);
            const h = Number(rh);
            if (Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0) {
                return { width: w, height: h };
            }
        }
    }
    return null;
}

/**
 * Resolve the locked Xvnc viewport dimensions strictly from a pulled ProfileSpecV2.
 * Extraction priority:
 *   spec.immutable.screen -> spec.immutable.window -> spec.screen -> spec.window
 *   -> spec.immutable.hardwareProfile.screen -> spec.hardwareProfile.screen
 *   -> legacy acct-* signup default 1360x900 (matches Mac/tp5 account reuse fallback)
 *   -> fallback 1440x900
 */
export function resolveLockedViewportFromSpec(profileSpec, options = {}) {
    if (!isPlainObject(profileSpec)) {
        const devId = typeof options?.deviceId === 'string' ? options.deviceId.trim() : '';
        if (/^acct-/i.test(devId)) {
            return { width: LEGACY_ACCOUNT_VIEWPORT_WIDTH, height: LEGACY_ACCOUNT_VIEWPORT_HEIGHT };
        }
        return { width: DEFAULT_VIEWPORT_WIDTH, height: DEFAULT_VIEWPORT_HEIGHT };
    }
    const candidates = [
        profileSpec.immutable?.screen,
        profileSpec.immutable?.window,
        profileSpec.screen,
        profileSpec.window,
        profileSpec.immutable?.hardwareProfile?.screen,
        profileSpec.hardwareProfile?.screen
    ];
    for (const candidate of candidates) {
        const raw = extractRawDimensions(candidate);
        if (raw) {
            const width = clampInt(raw.width, MIN_VIEWPORT_WIDTH, MAX_VIEWPORT_WIDTH);
            const height = clampInt(raw.height, MIN_VIEWPORT_HEIGHT, MAX_VIEWPORT_HEIGHT);
            if (width && height) {
                return { width, height };
            }
        }
    }
    const specId = String(profileSpec.id || profileSpec.profileId || options?.deviceId || '').trim();
    const specTitle = String(profileSpec.title || '').trim();
    if (/^acct-/i.test(specId) || /^acct[-_]/i.test(specTitle)) {
        return { width: LEGACY_ACCOUNT_VIEWPORT_WIDTH, height: LEGACY_ACCOUNT_VIEWPORT_HEIGHT };
    }
    return { width: DEFAULT_VIEWPORT_WIDTH, height: DEFAULT_VIEWPORT_HEIGHT };
}

function normalizeAccountMeta(rawAccount) {
    if (!isPlainObject(rawAccount)) return null;
    const id = rawAccount.id || rawAccount.accountId || null;
    if (!id) return null;
    return {
        id: String(id),
        email: String(rawAccount.email || ''),
        acctId: String(rawAccount.acctId || rawAccount.acct_id || ''),
        primaryDeviceId:
            rawAccount.primaryDeviceId
            || rawAccount.primary_device_id
            || rawAccount.device?.primaryNativeProfileId
            || null,
        exitSn: rawAccount.exitSn || rawAccount.exit_sn || rawAccount.exit?.sn || null,
        exitIp: rawAccount.exitIp || rawAccount.exit_ip || rawAccount.exit?.ip || null,
        exitCountry: rawAccount.exitCountry || rawAccount.exit_country || rawAccount.exit?.country || null,
        exitCity: rawAccount.exitCity || rawAccount.exit_city || rawAccount.exit?.city || null,
        exitOrg: rawAccount.exitOrg || rawAccount.exit_org || rawAccount.exit?.org || null,
        stage: rawAccount.stage || null,
        cooldownUntil: rawAccount.cooldownUntil || rawAccount.cooldown_until || null
    };
}

function parseExitSnFromProxy(proxy) {
    if (!proxy) return null;
    let username = '';
    if (typeof proxy === 'string') {
        try {
            const u = new URL(proxy);
            username = decodeURIComponent(u.username || '');
        } catch {
            username = proxy;
        }
    } else if (isPlainObject(proxy)) {
        if (proxy.username) {
            username = String(proxy.username);
        } else if (typeof proxy.server === 'string') {
            try {
                const u = new URL(proxy.server);
                username = decodeURIComponent(u.username || '');
            } catch {
                username = proxy.server;
            }
        }
    }
    const m = /scanner\+([A-Za-z0-9._-]+)/i.exec(username);
    return m ? m[1] : null;
}

function readTunnelsJsonReadOnly(explicitRegistryPath = null) {
    const explicitPath = typeof explicitRegistryPath === 'string'
        ? explicitRegistryPath.trim()
        : '';
    const envRegistryPath = typeof process.env.CAMOUFOX_TUNNEL_REGISTRY_PATH === 'string'
        ? process.env.CAMOUFOX_TUNNEL_REGISTRY_PATH.trim()
        : '';
    const envTunnelsJson = typeof process.env.CAMOUFOX_TUNNELS_JSON === 'string'
        ? process.env.CAMOUFOX_TUNNELS_JSON.trim()
        : '';
    const candidates = [
        explicitPath || null,
        envRegistryPath || null,
        envTunnelsJson || null
    ].filter(Boolean);
    for (const fp of candidates) {
        try {
            if (!fs.existsSync(fp)) continue;
            const parsed = JSON.parse(fs.readFileSync(fp, 'utf8'));
            if (isPlainObject(parsed?.groups)) {
                return parsed.groups;
            }
        } catch {
            // Read-only best-effort fallback
        }
    }
    return {};
}

function extractExpectedCountryFromSpec(profileSpec, account) {
    const candidates = [
        profileSpec?.immutable?.country,
        profileSpec?.country,
        profileSpec?.resolvedGeolocation?.country,
        account?.exitCountry
    ];
    for (const c of candidates) {
        const norm = typeof c === 'string' ? c.trim().toUpperCase() : '';
        if (/^[A-Z]{2}$/.test(norm)) return norm;
    }
    return null;
}

function normalizeIsoCountryCode(raw) {
    const norm = typeof raw === 'string' ? raw.trim().toUpperCase() : '';
    return /^[A-Z]{2}$/.test(norm) ? norm : null;
}

function formatProxyEndpointLabel(proxyCfg) {
    if (!isPlainObject(proxyCfg)) return null;
    const rawType = String(proxyCfg.type || proxyCfg.kind || '').trim().toLowerCase();
    const scheme = rawType === 'socks5h' ? 'socks5' : rawType;
    if (!scheme) return null;
    const host = typeof proxyCfg.host === 'string' ? proxyCfg.host.trim().replace(/^\[|\]$/g, '') : '';
    const port = Number(proxyCfg.port);
    if (host && Number.isInteger(port) && port >= 1 && port <= 65535) {
        const bracketed = host.includes(':') ? `[${host}]` : host;
        return `${scheme}://${bracketed}:${port}`;
    }
    return scheme === 'wireguard' ? 'wireguard://config' : null;
}

function formatProxyForLaunch(proxyCfg) {
    if (!isPlainObject(proxyCfg)) return null;
    const rawType = String(proxyCfg.type || proxyCfg.kind || '').trim().toLowerCase();
    if (rawType === 'wireguard') {
        return {
            type: 'wireguard',
            host: typeof proxyCfg.host === 'string' && proxyCfg.host.trim() ? proxyCfg.host.trim() : null,
            port: Number.isInteger(Number(proxyCfg.port)) && Number(proxyCfg.port) > 0 ? Number(proxyCfg.port) : null,
            wireguardConfig: typeof proxyCfg.wireguardConfig === 'string' ? proxyCfg.wireguardConfig : ''
        };
    }
    const scheme = rawType === 'socks5h' ? 'socks5' : rawType;
    if (!['socks5', 'http', 'https'].includes(scheme)) return null;
    const host = typeof proxyCfg.host === 'string' ? proxyCfg.host.trim().replace(/^\[|\]$/g, '') : '';
    const port = Number(proxyCfg.port);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    const bracketed = host.includes(':') ? `[${host}]` : host;
    const hasUser = proxyCfg.username !== undefined && proxyCfg.username !== null && String(proxyCfg.username) !== '';
    const hasPass = proxyCfg.password !== undefined && proxyCfg.password !== null && String(proxyCfg.password) !== '';
    if (hasUser || hasPass) {
        const u = encodeURIComponent(String(proxyCfg.username ?? ''));
        const p = encodeURIComponent(String(proxyCfg.password ?? ''));
        return `${scheme}://${u}:${p}@${bracketed}:${port}`;
    }
    return `${scheme}://${bracketed}:${port}`;
}

function defaultResolveExitProxy({ account, profileSpec, tunnelsRegistryPath = null } = {}) {
    let proxy = profileSpec?.proxy || null;
    let exitSn = account?.exitSn || profileSpec?.exitSn || profileSpec?.exit || parseExitSnFromProxy(proxy) || null;
    let exitIp = account?.exitIp || profileSpec?.exitIp || null;

    if (!proxy && exitSn) {
        const groups = readTunnelsJsonReadOnly(tunnelsRegistryPath);
        const entry = groups[exitSn];
        if (entry && entry.proxy) {
            proxy = String(entry.proxy);
            if (!exitIp) {
                exitIp = entry.lastProbe?.ip || entry.ip || null;
            }
        }
    }

    if (!proxy && !exitSn && !exitIp) {
        return null;
    }
    return {
        proxy: proxy || null,
        exitSn: exitSn ? String(exitSn).trim() : null,
        exitIp: exitIp ? String(exitIp).trim() : null
    };
}

function selectInitialStorageState(bundle) {
    const latest = bundle?.storageState || null;
    const good = bundle?.goodStorageState || null;
    const latestCookies = Number(bundle?.loginCookieCount || 0);
    const goodCookies = Number(bundle?.goodCookieCount || 0);

    if (good && (!latest || (goodCookies >= GOOD_STATE_MIN_COOKIES && latestCookies < goodCookies))) {
        return good;
    }
    return latest || good || null;
}

function ensureSessionWorkRoot(configuredRoot) {
    if (configuredRoot && typeof configuredRoot === 'string' && configuredRoot.trim()) {
        const target = configuredRoot.trim();
        fs.mkdirSync(target, { recursive: true, mode: 0o700 });
        return target;
    }
    if (process.platform === 'linux') {
        try {
            fs.mkdirSync(DEFAULT_LINUX_WORK_ROOT, { recursive: true, mode: 0o700 });
            fs.accessSync(DEFAULT_LINUX_WORK_ROOT, fs.constants.W_OK);
            return DEFAULT_LINUX_WORK_ROOT;
        } catch {
            // Fall back to os.tmpdir() when /var/lib is not writable
        }
    }
    const fallback = path.join(os.tmpdir(), 'camoufox-vault-sessions');
    fs.mkdirSync(fallback, { recursive: true, mode: 0o700 });
    return fallback;
}

function readStorageStateFromDisk(storageStatePath) {
    if (!storageStatePath) return null;
    try {
        if (!fs.existsSync(storageStatePath)) return null;
        const raw = fs.readFileSync(storageStatePath, 'utf8').trim();
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        return isPlainObject(parsed) || Array.isArray(parsed) ? parsed : null;
    } catch {
        return null;
    }
}

function isStorageStateEmpty(state) {
    if (!state) return true;
    const cookies = Array.isArray(state) ? state : (Array.isArray(state.cookies) ? state.cookies : []);
    return cookies.length === 0;
}

let _cachedL0SessionEngineMod = undefined;
async function loadL0BrowserSessionEngineModule() {
    if (_cachedL0SessionEngineMod !== undefined) return _cachedL0SessionEngineMod;
    const candidates = [
        process.env.CAMOUFOX_CORE_ROOT
            ? path.resolve(process.env.CAMOUFOX_CORE_ROOT, 'src', 'camoufox', 'browser-session-engine.mjs')
            : null,
        path.resolve(__dirname, '..', 'src', 'camoufox', 'browser-session-engine.mjs'),
        path.resolve(__dirname, '..', '..', 'src', 'camoufox', 'browser-session-engine.mjs'),
        path.resolve(__dirname, '..', '..', 'fingerprint', 'src', 'camoufox', 'browser-session-engine.mjs')
    ].filter(Boolean);
    for (const candidate of candidates) {
        if (!fs.existsSync(candidate)) continue;
        try {
            _cachedL0SessionEngineMod = await import(pathToFileURL(candidate).href);
            return _cachedL0SessionEngineMod;
        } catch {
            // Try next candidate
        }
    }
    _cachedL0SessionEngineMod = null;
    return null;
}

async function defaultLaunchBrowser(ctx) {
    const engineMod = await loadL0BrowserSessionEngineModule();
    const openFn = typeof engineMod?.openAccountProfile === 'function'
        ? engineMod.openAccountProfile
        : (typeof engineMod?.openPersistentSession === 'function' ? engineMod.openPersistentSession : null);
    if (!openFn) {
        const err = new Error('L0 browser session engine (src/camoufox/browser-session-engine.mjs) not found; set CAMOUFOX_CORE_ROOT on flat cloud hosts.');
        err.status = 503;
        err.statusCode = 503;
        err.code = VAULT_ERROR_CODES.NOT_CONFIGURED;
        throw err;
    }
    // Launch Camoufox on isolated DISPLAY with full user permissions (no DevTools/download/page restrictions)
    const opened = await openFn({
        key: ctx.email || ctx.accountId,
        profileId: ctx.deviceId,
        proxy: ctx.proxy || null,
        options: {
            profileId: ctx.deviceId,
            profilesDir: ctx.profilesDir,
            headless: false,
            geoip: false,
            expectedIdentitySha256: ctx.expectedIdentitySha256 || null,
            enforceCamoufoxVersion: true,
            allowIdentityMigration: false,
            env: {
                ...process.env,
                DISPLAY: ctx.display
            }
        }
    });

    const browserSession = opened?.session || opened;
    const saveFn = typeof engineMod?.saveLoginState === 'function'
        ? engineMod.saveLoginState
        : (typeof engineMod?.saveStorageState === 'function' ? engineMod.saveStorageState : null);
    const gracefulStopFn = typeof engineMod?.gracefulStopSession === 'function'
        ? engineMod.gracefulStopSession
        : null;

    return {
        session: browserSession,
        profileId: opened?.profileId || ctx.deviceId,
        async saveLoginState() {
            if (typeof opened?.saveLoginState === 'function') {
                return opened.saveLoginState({ profilesDir: ctx.profilesDir });
            }
            if (browserSession?.context && saveFn) {
                return saveFn(browserSession, { profilesDir: ctx.profilesDir });
            }
            return null;
        },
        async stop() {
            // Flush cookies cleanly to storage-state.json before closing browser (AGENTS.md §5)
            if (typeof opened?.gracefulStop === 'function') {
                await opened.gracefulStop('cloud_stream_stop', { profilesDir: ctx.profilesDir });
                return;
            }
            if (gracefulStopFn && browserSession) {
                await gracefulStopFn(browserSession, { profilesDir: ctx.profilesDir, reason: 'cloud_stream_stop' });
                return;
            }
            if (browserSession?.context && saveFn) {
                try {
                    await saveFn(browserSession, { profilesDir: ctx.profilesDir });
                } catch {
                    // Best-effort pre-stop save; browserSession.stop() also persists storage state
                }
            }
            if (typeof browserSession?.stop === 'function') {
                await browserSession.stop();
            } else if (typeof browserSession?.close === 'function') {
                await browserSession.close();
            }
        },
        isAlive() {
            if (typeof opened?.isAlive === 'function') {
                return Boolean(opened.isAlive());
            }
            if (!browserSession) return false;
            if (typeof browserSession.isRunning === 'function') {
                return Boolean(browserSession.isRunning());
            }
            if (browserSession.browser && typeof browserSession.browser.isConnected === 'function') {
                return Boolean(browserSession.browser.isConnected());
            }
            return true;
        }
    };
}

async function stopBrowserGracefully(browserHandle) {
    if (!browserHandle) return;
    // Never SIGKILL an active Camoufox browser (AGENTS.md §5)
    if (typeof browserHandle.saveLoginState === 'function') {
        try {
            await browserHandle.saveLoginState();
        } catch {
            // Continue into graceful stop even if pre-save fails
        }
    }
    if (typeof browserHandle.stop === 'function') {
        await browserHandle.stop();
        return;
    }
    if (typeof browserHandle.session?.stop === 'function') {
        await browserHandle.session.stop();
        return;
    }
    if (typeof browserHandle.close === 'function') {
        await browserHandle.close();
    }
}

export function createVaultStreamRunner({
    vaultStore = null,
    getVaultStore = null,
    backendBaseUrl = null,
    backendRpc = null,
    internalToken = '',
    usedDisplays: providedUsedDisplays = null,
    useUnixSocket = process.platform === 'linux',
    displayStart = DEFAULT_DISPLAY_START,
    displayEnd = DEFAULT_DISPLAY_END,
    sessionWorkRoot = null,
    tmpDirMode = 0o700,
    idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
    neverConnectedTimeoutMs = DEFAULT_NEVER_CONNECTED_TIMEOUT_MS,
    heartbeatIntervalMs = DEFAULT_HEARTBEAT_INTERVAL_MS,
    reaperIntervalMs = DEFAULT_REAPER_INTERVAL_MS,
    leaseTtlSec = DEFAULT_LEASE_TTL_SEC,
    machineId = DEFAULT_MACHINE_ID,
    terminateTimeoutMs = DEFAULT_TERMINATE_TIMEOUT_MS,
    openboxSettleMs = DEFAULT_OPENBOX_SETTLE_MS,
    waitTimeoutMs = DEFAULT_WAIT_TIMEOUT_MS,
    resolveExitProxy = null,
    tunnelsRegistryPath = null,
    probeProxyImpl = null,
    rotateProxyImpl = null,
    allowPrivateProxyHosts = false,
    launchBrowserImpl = null,
    validateSpecImpl = defaultValidateSpecBeforeLaunch,
    installedCamoufoxVersion = null,
    enforceCrossHostParity = undefined,
    spawnImpl = spawn,
    waitForEndpointImpl = waitForEndpointOpen,
    checkPortFreeImpl = isTcpPortFree,
    pathExistsImpl = fs.existsSync,
    nowImpl = () => Date.now(),
    onAudit = () => {},
    onSessionCountChange = () => {},
    disableDirectEgress = false
} = {}) {
    const displayPool = providedUsedDisplays instanceof Set ? providedUsedDisplays : new Set();
    const normalizedBackendBaseUrl = typeof backendBaseUrl === 'string' && backendBaseUrl.trim()
        ? backendBaseUrl.trim().replace(/\/+$/, '')
        : null;
    const effectiveInternalToken = String(internalToken || '').trim();
    const hasBackendRpcDelegate = typeof backendRpc === 'function' || Boolean(normalizedBackendBaseUrl);

    // accountId -> session
    const sessions = new Map();
    // sessionId -> session
    const sessionsById = new Map();
    // accountId -> { promise, userId, username, cancelled, cancelReason, actor }
    const pendingStarts = new Map();

    let reaperTimer = null;
    let reaperRunning = false;
    let isShuttingDown = false;

    async function callBackendRpc(method, params = {}, customTimeoutMs = null) {
        const timeoutMs = Number.isFinite(Number(customTimeoutMs)) && Number(customTimeoutMs) > 0
            ? Number(customTimeoutMs)
            : (method === 'vault_session_launch'
                ? LAUNCH_RPC_TIMEOUT_MS
                : (method === 'vault_session_stop'
                    ? STOP_RPC_TIMEOUT_MS
                    : (method === 'vault_proxy_probe'
                        ? PROBE_RPC_TIMEOUT_MS
                        : (method === 'vault_proxy_rotate' ? ROTATE_RPC_TIMEOUT_MS : DEFAULT_RPC_TIMEOUT_MS))));
        if (typeof backendRpc === 'function') {
            return backendRpc(method, params, { timeoutMs });
        }
        if (!normalizedBackendBaseUrl) {
            throw makeVaultError('未配置 Studio 后端 RPC 地址', 503, VAULT_ERROR_CODES.NOT_CONFIGURED);
        }
        const headers = { 'Content-Type': 'application/json' };
        if (effectiveInternalToken) {
            headers['X-Camoufox-Internal-Token'] = effectiveInternalToken;
        }
        const res = await fetch(`${normalizedBackendBaseUrl}/rpc`, {
            method: 'POST',
            headers,
            body: JSON.stringify({ method, params }),
            signal: AbortSignal.timeout(timeoutMs)
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            const err = new Error(data?.message || data?.error || `Backend RPC ${method} failed (${res.status})`);
            err.status = res.status;
            err.statusCode = res.status;
            err.code = data?.code || null;
            throw err;
        }
        return data?.result;
    }

    async function probeProxy(proxyConfig, probeOpts = {}) {
        if (!isPlainObject(proxyConfig)) {
            throw makeVaultError('代理配置无效', 400, VAULT_ERROR_CODES.PROXY_INVALID || 'vault_proxy_invalid');
        }
        const rawType = String(proxyConfig.type || proxyConfig.kind || '').trim().toLowerCase();
        if (rawType === 'wireguard') {
            throw makeVaultError(
                VAULT_WIREGUARD_UNSUPPORTED_MESSAGE,
                422,
                VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported'
            );
        }
        const extraOpts = isPlainObject(probeOpts) ? probeOpts : {};
        if (typeof probeProxyImpl === 'function') {
            return probeProxyImpl(proxyConfig, {
                allowPrivateHosts: Boolean(allowPrivateProxyHosts),
                ...extraOpts
            });
        }
        if (!hasBackendRpcDelegate) {
            throw makeVaultError('未配置代理探测后端', 503, VAULT_ERROR_CODES.NOT_CONFIGURED);
        }
        const rpcTimeoutMs = (extraOpts.includeReputation || extraOpts.includeReport)
            ? Math.max(PROBE_RPC_TIMEOUT_MS, 45_000)
            : PROBE_RPC_TIMEOUT_MS;
        return callBackendRpc(
            'vault_proxy_probe',
            {
                ...extraOpts,
                proxy: proxyConfig,
                allowPrivateHosts: Boolean(allowPrivateProxyHosts)
            },
            rpcTimeoutMs
        );
    }

    async function diagnoseExitIp(ipParams = {}) {
        const cleanIp = typeof ipParams?.ip === 'string' ? ipParams.ip.trim() : '';
        if (!cleanIp) {
            throw makeVaultError('该账号尚未记录默认出口 IP，请先配置自定义代理覆盖', 400, VAULT_ERROR_CODES.PROXY_INVALID || 'vault_proxy_invalid');
        }
        if (!hasBackendRpcDelegate) {
            if (typeof probeProxyImpl === 'function') {
                return {
                    ok: true,
                    ip: cleanIp,
                    country: ipParams?.country || null,
                    city: ipParams?.city || null,
                    region: ipParams?.region || null,
                    timezone: ipParams?.exitTimezone || null,
                    org: ipParams?.org || null,
                    latencyMs: 1,
                    checkedAt: new Date().toISOString(),
                    error: null,
                    reputation: null
                };
            }
            throw makeVaultError('未配置代理探测后端', 503, VAULT_ERROR_CODES.NOT_CONFIGURED);
        }
        return callBackendRpc(
            'vault_proxy_probe',
            {
                ...ipParams,
                ip: cleanIp,
                proxy: null,
                includeReputation: true,
                includeReport: true,
                allowPrivateHosts: Boolean(allowPrivateProxyHosts)
            },
            Math.max(PROBE_RPC_TIMEOUT_MS, 45_000)
        );
    }

    async function rotateProxy(ipRotationUrl, { timeoutMs = 8000 } = {}) {
        const cleanUrl = assertValidRotateUrl(ipRotationUrl, {
            allowPrivateHosts: Boolean(allowPrivateProxyHosts)
        });
        if (typeof rotateProxyImpl === 'function') {
            return rotateProxyImpl(cleanUrl, {
                allowPrivateHosts: Boolean(allowPrivateProxyHosts),
                timeoutMs
            });
        }
        if (!hasBackendRpcDelegate) {
            throw makeVaultError('未配置代理 IP 轮换后端', 503, VAULT_ERROR_CODES.NOT_CONFIGURED);
        }
        return callBackendRpc(
            'vault_proxy_rotate',
            {
                ipRotationUrl: cleanUrl,
                allowPrivateHosts: Boolean(allowPrivateProxyHosts),
                timeoutMs
            },
            ROTATE_RPC_TIMEOUT_MS
        );
    }

    async function launchBrowserViaBackendRpc(ctx) {
        const launchResult = await callBackendRpc('vault_session_launch', {
            sessionId: ctx.sessionId,
            accountId: ctx.accountId,
            deviceId: ctx.deviceId,
            email: ctx.email,
            display: ctx.display,
            profileSpec: ctx.profileSpec,
            storageState: ctx.storageState,
            goodStorageState: ctx.goodStorageState,
            expectedIdentitySha256: ctx.expectedIdentitySha256,
            proxy: ctx.proxy,
            ...(ctx.proxyGeo ? { proxyGeo: ctx.proxyGeo } : {}),
            width: ctx.width,
            height: ctx.height
        });

        let stopped = false;
        let stopPromise = null;
        let lastStorageState = null;

        return {
            backendDelegated: true,
            sessionId: ctx.sessionId,
            profileId: launchResult?.deviceId || ctx.deviceId,
            async saveLoginState() {
                // Backend vault_session_stop atomically flushes storage-state.json before closing browser
                return null;
            },
            async stop() {
                if (stopPromise) return stopPromise;
                stopPromise = (async () => {
                    try {
                        const res = await callBackendRpc('vault_session_stop', {
                            sessionId: ctx.sessionId
                        });
                        if (res && res.storageState !== undefined && res.storageState !== null) {
                            lastStorageState = res.storageState;
                        }
                        return res;
                    } finally {
                        stopped = true;
                    }
                })();
                return stopPromise;
            },
            getStorageState() {
                return lastStorageState;
            },
            async isAlive() {
                if (stopped) return false;
                try {
                    const status = await callBackendRpc('vault_session_status', {
                        sessionId: ctx.sessionId
                    });
                    if (status && typeof status.running === 'boolean') {
                        return status.running;
                    }
                    return true;
                } catch {
                    // Ignore transient backend RPC errors during periodic liveness checks
                    return true;
                }
            }
        };
    }

    function resolveVaultStoreOrThrow() {
        const store = typeof getVaultStore === 'function' ? getVaultStore() : vaultStore;
        if (!store) {
            throw makeVaultError('Account Vault 服务未配置', 503, 'vault_not_configured');
        }
        return store;
    }

    function notifySessionCount() {
        try {
            let activeCount = 0;
            for (const s of sessions.values()) {
                if (!s.closing) activeCount += 1;
            }
            onSessionCountChange(activeCount);
        } catch {
            // ignore callback errors
        }
    }

    function formatSessionSummary(s) {
        return {
            sessionId: s.sessionId,
            accountId: s.accountId,
            deviceId: s.deviceId,
            email: s.email,
            userId: s.userId,
            username: s.username,
            display: s.display,
            displayNum: s.displayNum,
            rfbPort: s.rfbPort,
            rfbUnixPath: s.rfbUnixPath,
            width: s.width,
            height: s.height,
            startedAt: s.startedAt,
            expiresAt: s.expiresAt,
            proxySource: s.proxySource || 'account_default',
            proxyEndpoint: s.proxyEndpoint || null,
            exitIp: s.exitIp || null,
            exitCountry: s.exitCountry || null,
            viewers: s.wsClients.size
        };
    }

    function isAccountBusy(accountId) {
        if (!accountId) return false;
        const key = String(accountId).trim();
        if (!key) return false;
        if (sessions.has(key) || pendingStarts.has(key)) return true;
        const lower = key.toLowerCase();
        for (const s of sessions.values()) {
            if (s.email && s.email.toLowerCase() === lower) {
                return true;
            }
        }
        return false;
    }

    function getSession(accountId) {
        if (!accountId) return null;
        const key = String(accountId).trim();
        const direct = sessions.get(key);
        if (direct) return !direct.closing ? direct : null;
        const lower = key.toLowerCase();
        for (const s of sessions.values()) {
            if (!s.closing && s.email && s.email.toLowerCase() === lower) {
                return s;
            }
        }
        return null;
    }

    function getSessionById(sessionId) {
        if (!sessionId) return null;
        const s = sessionsById.get(String(sessionId));
        return s && !s.closing ? s : null;
    }

    function listSessions() {
        const out = [];
        for (const s of sessions.values()) {
            if (s.closing) continue;
            out.push(formatSessionSummary(s));
        }
        return out;
    }

    function getActiveStreamsMap() {
        const map = new Map();
        for (const s of sessions.values()) {
            if (s.closing) continue;
            map.set(s.accountId, formatSessionSummary(s));
        }
        return map;
    }

    function registerWsClient(sessionId, clientOrWs) {
        const s = sessionsById.get(String(sessionId)) || sessions.get(String(sessionId));
        if (!s || s.closing || !clientOrWs) return false;
        const isWrapper = Boolean(
            typeof clientOrWs === 'object'
            && clientOrWs.ws
            && typeof clientOrWs.ws === 'object'
        );
        const ws = isWrapper ? clientOrWs.ws : clientOrWs;
        const entry = {
            ws,
            userId: isWrapper ? (clientOrWs.userId ?? s.userId) : s.userId,
            sessionId: isWrapper ? (clientOrWs.sessionId ?? null) : null
        };
        s.wsClients.add(entry);
        s.hasHadViewer = true;
        s.lastViewerLeftAtMs = null;

        const onDetach = () => {
            if (!s.wsClients.delete(entry)) return;
            if (s.wsClients.size === 0 && !s.closing) {
                s.lastViewerLeftAtMs = nowImpl();
            }
        };
        ws.once?.('close', onDetach);
        ws.once?.('error', onDetach);
        return true;
    }

    function disconnectUserSockets(
        userId,
        accountId = null,
        reason = '权限已撤销或会话结束',
        { excludeSessionId = null } = {}
    ) {
        let disconnected = 0;
        const targetAcct = accountId ? String(accountId) : null;
        for (const s of sessions.values()) {
            if (targetAcct && s.accountId !== targetAcct && s.sessionId !== targetAcct) continue;
            for (const entry of [...s.wsClients]) {
                if (userId && entry.userId !== userId) continue;
                if (excludeSessionId && entry.sessionId && entry.sessionId === excludeSessionId) continue;
                s.wsClients.delete(entry);
                disconnected += 1;
                try {
                    entry.ws.close?.(4003, reason);
                } catch {}
                try {
                    entry.ws.terminate?.();
                } catch {}
            }
            if (s.wsClients.size === 0 && !s.closing && s.lastViewerLeftAtMs === null) {
                s.lastViewerLeftAtMs = nowImpl();
            }
        }
        return disconnected;
    }

    function ensureReaperRunning() {
        if (isShuttingDown || reaperTimer || !(reaperIntervalMs > 0)) return;
        reaperTimer = setInterval(() => {
            void runReaperTick();
        }, reaperIntervalMs);
        reaperTimer.unref?.();
    }

    function stopReaperTimer() {
        if (reaperTimer) {
            clearInterval(reaperTimer);
            reaperTimer = null;
        }
    }

    async function checkSessionTimeoutOrLiveness(s) {
        if (!s || s.closing || sessions.get(s.accountId) !== s) return false;
        const now = nowImpl();

        if (s.grantExpiresAtMs && now >= s.grantExpiresAtMs) {
            await stopAccountSession(s.accountId, { reason: 'grant_expired' });
            return true;
        }
        if (s.sessionHardExpiresAtMs && now >= s.sessionHardExpiresAtMs) {
            await stopAccountSession(s.accountId, { reason: 'max_session_timeout' });
            return true;
        }
        if (s.wsClients.size === 0) {
            const idleSince = s.hasHadViewer
                ? (s.lastViewerLeftAtMs ?? s.startedAtMs)
                : s.startedAtMs;
            const limitMs = s.hasHadViewer ? idleTimeoutMs : neverConnectedTimeoutMs;
            if (limitMs > 0 && (now - idleSince) >= limitMs) {
                await stopAccountSession(s.accountId, {
                    reason: s.hasHadViewer ? 'idle_timeout' : 'never_connected_timeout'
                });
                return true;
            }
        }
        if (typeof s.browserHandle?.isAlive === 'function') {
            try {
                const alive = await s.browserHandle.isAlive();
                if (alive === false) {
                    await stopAccountSession(s.accountId, { reason: 'browser_exited' });
                    return true;
                }
            } catch {
                // ignore transient liveness check error
            }
        }
        return false;
    }

    async function runReaperTick() {
        if (reaperRunning || isShuttingDown) return;
        const active = [...sessions.values()].filter((s) => !s.closing);
        if (active.length === 0) return;

        reaperRunning = true;
        try {
            for (const s of active) {
                await checkSessionTimeoutOrLiveness(s);
            }
        } finally {
            reaperRunning = false;
        }
    }

    async function runSessionHeartbeat(s) {
        if (!s || s.closing || s.heartbeatRunning || sessions.get(s.accountId) !== s) return;
        s.heartbeatRunning = true;
        try {
            const stopped = await checkSessionTimeoutOrLiveness(s);
            if (stopped || s.closing) return;

            const store = typeof getVaultStore === 'function' ? getVaultStore() : vaultStore;
            if (!store) return;

            // 1) Re-check grant for non-admin sessions
            if (!s.isAdmin && typeof store.checkUserAccountGrant === 'function') {
                const check = await store.checkUserAccountGrant({
                    userId: s.userId,
                    accountId: s.accountId,
                    requiredPerm: 'launch_cloud'
                });
                if (!check?.allowed) {
                    await stopAccountSession(s.accountId, {
                        reason: check?.reason === 'expired' ? 'grant_expired' : 'grant_revoked'
                    });
                    return;
                }
            }

            // 2) Renew PG account lease
            if (typeof store.heartbeatLease === 'function') {
                const renewed = await store.heartbeatLease({
                    accountIdOrEmail: s.accountId,
                    accountId: s.accountId,
                    leaseToken: s.leaseToken,
                    fencingToken: s.fencingToken,
                    pid: process.pid,
                    machineId,
                    ttlSec: leaseTtlSec
                });
                if (renewed?.expiresAt) {
                    s.leaseExpiresAt = renewed.expiresAt;
                }
            }

            // 3) Renew PG resource leases
            if (s.resourceLeases.length > 0 && typeof store.heartbeatResourceLeases === 'function') {
                await store.heartbeatResourceLeases({
                    leases: s.resourceLeases.map((r) => ({
                        resourceKey: r.resourceKey,
                        leaseToken: r.leaseToken,
                        fencingToken: r.fencingToken
                    })),
                    ttlSec: leaseTtlSec,
                    holderMachineId: machineId,
                    machineId
                });
            }
        } catch (err) {
            const code = String(err?.code || '');
            const status = Number(err?.status || err?.statusCode || 0);
            if (
                status === 409
                || status === 403
                || status === 410
                || code === 'vault_lease_revoked'
                || code === 'vault_grant_revoked'
                || code === 'vault_grant_expired'
                || code === 'vault_grant_forbidden'
            ) {
                await stopAccountSession(s.accountId, { reason: code || 'lease_revoked' });
            }
        } finally {
            s.heartbeatRunning = false;
        }
    }

    function startSessionHeartbeatTimer(s) {
        if (!(heartbeatIntervalMs > 0) || s.heartbeatTimer) return;
        s.heartbeatTimer = setInterval(() => {
            void runSessionHeartbeat(s);
        }, heartbeatIntervalMs);
        s.heartbeatTimer.unref?.();
    }

    async function releaseLeasesBestEffort(store, { accountId, lease, resourceLeases, actor, ip }) {
        if (!store) return;
        if (Array.isArray(resourceLeases) && resourceLeases.length > 0 && typeof store.releaseResourceLeases === 'function') {
            try {
                await store.releaseResourceLeases({
                    leases: resourceLeases.map((r) => ({
                        resourceKey: r.resourceKey,
                        leaseToken: r.leaseToken,
                        fencingToken: r.fencingToken
                    })),
                    holderMachineId: machineId,
                    machineId,
                    holderActor: actor || 'system',
                    actor: actor || 'system',
                    ip: ip || null
                });
            } catch {
                // Best-effort cleanup; never block account lease or Xvnc teardown
            }
        }
        if (lease?.leaseToken && typeof store.releaseLease === 'function') {
            try {
                await store.releaseLease({
                    accountIdOrEmail: accountId,
                    accountId,
                    leaseToken: lease.leaseToken,
                    fencingToken: lease.fencingToken,
                    machineId,
                    actor: actor || 'system',
                    ip: ip || null
                });
            } catch {
                // Best-effort cleanup (lease may already be revoked/force-released)
            }
        }
    }

    async function startAccountSession({
        accountId,
        user,
        isAdmin = false,
        ip = null
    } = {}) {
        if (isShuttingDown) {
            throw makeVaultError('服务正在关闭，暂无法启动云端会话', 503, 'gateway_shutdown');
        }
        if (!accountId || !String(accountId).trim()) {
            throw makeVaultError('缺少账号标识 accountId', 400, 'vault_invalid_input');
        }
        if (!user || !user.id) {
            throw makeVaultError('缺少用户信息', 401, 'vault_unauthorized');
        }

        const store = resolveVaultStoreOrThrow();

        // 1) Resolve account & verify grant (fail-closed for non-admins)
        let grant = null;
        let rawAccount = null;
        if (!isAdmin) {
            if (typeof store.checkUserAccountGrant !== 'function') {
                throw makeVaultError('Vault 存储未实现授权校验', 503, 'vault_not_configured');
            }
            const check = await store.checkUserAccountGrant({
                userId: user.id,
                accountId,
                requiredPerm: 'launch_cloud'
            });
            if (!check?.allowed) {
                const isExpired = check?.code === 'vault_grant_expired' || check?.reason === 'expired';
                throw makeVaultError(
                    isExpired ? '该账号的授权已过期' : '无权启动该账号的云端浏览器',
                    isExpired ? 410 : 403,
                    check?.code || (isExpired ? 'vault_grant_expired' : 'vault_grant_forbidden')
                );
            }
            grant = check.grant || null;
            rawAccount = check.account || null;
        } else {
            if (typeof store.getAccount !== 'function') {
                throw makeVaultError('Vault 存储未实现账号查询', 503, 'vault_not_configured');
            }
            rawAccount = await store.getAccount(accountId);
            if (!rawAccount) {
                throw makeVaultError('账号不存在', 404, 'vault_not_found');
            }
        }

        const account = normalizeAccountMeta(rawAccount);
        if (!account?.id) {
            throw makeVaultError('账号不存在', 404, 'vault_not_found');
        }
        const canonicalAccountId = account.id;

        // If a previous session for this account is currently stopping, wait for its graceful teardown first
        const closingSession = sessions.get(canonicalAccountId);
        if (closingSession && closingSession.closing && closingSession.stopPromise) {
            await closingSession.stopPromise.catch(() => {});
        }

        // 2) Check existing active / pending session for canonicalAccountId
        const existing = sessions.get(canonicalAccountId);
        if (existing && !existing.closing) {
            if (existing.userId === user.id) {
                return existing;
            }
            throw makeVaultError(
                `该账号正由 ${existing.username || '其他用户'} 在云端使用中`,
                409,
                'vault_lease_conflict',
                {
                    holder: {
                        userId: existing.userId,
                        username: existing.username
                    }
                }
            );
        }

        const inflight = pendingStarts.get(canonicalAccountId);
        if (inflight) {
            if (inflight.userId === user.id) {
                return inflight.promise;
            }
            throw makeVaultError(
                `该账号正由 ${inflight.username || '其他用户'} 启动中`,
                409,
                'vault_lease_conflict',
                {
                    holder: {
                        userId: inflight.userId,
                        username: inflight.username
                    }
                }
            );
        }

        // 3) Validate account.primaryDeviceId exists (auto-provision deterministic device for device-less imported accounts)
        let deviceId = account.primaryDeviceId ? String(account.primaryDeviceId).trim() : '';
        if ((!deviceId || !isSafeDeviceId(deviceId)) && typeof store.ensureAccountDevice === 'function') {
            try {
                const ensured = await store.ensureAccountDevice({
                    accountIdOrEmail: canonicalAccountId,
                    actor: String(user.username || user.id),
                    ip
                });
                if (ensured?.deviceId && isSafeDeviceId(String(ensured.deviceId).trim())) {
                    deviceId = String(ensured.deviceId).trim();
                    account.primaryDeviceId = deviceId;
                }
            } catch {
                // Fall through to device_missing error below
            }
        }
        if (!deviceId || !isSafeDeviceId(deviceId)) {
            throw makeVaultError('该账号尚未绑定有效的浏览器设备，无法启动云端环境', 409, 'device_missing');
        }

        const sessionId = crypto.randomUUID();
        const pendingEntry = {
            sessionId,
            promise: null,
            accountId: canonicalAccountId,
            userId: user.id,
            username: user.username || '',
            cancelled: false,
            cancelReason: null,
            actor: null
        };

        const startPromise = (async () => {
            let lease = null;
            let resourceLeases = [];
            let slot = null;
            let reservedDisplay = false;
            let workDir = null;
            let xvncProc = null;
            let openboxProc = null;
            let browserHandle = null;
            let dbSessionCreated = false;
            let startupCompleted = false;
            let xvncStderr = '';
            let xvncSpawnError = null;
            let openboxSpawnError = null;

            const assertNotCancelled = () => {
                if (pendingEntry.cancelled || isShuttingDown) {
                    throw makeVaultError(
                        `启动已取消 (${pendingEntry.cancelReason || 'cancelled'})`,
                        409,
                        'session_cancelled'
                    );
                }
            };

            try {
                assertNotCancelled();

                // 4) Acquire PG account lease
                lease = await store.acquireLease({
                    accountIdOrEmail: canonicalAccountId,
                    accountId: canonicalAccountId,
                    deviceId,
                    machineId,
                    hostname: os.hostname(),
                    holderHostname: os.hostname(),
                    pid: process.pid,
                    holderPid: process.pid,
                    actor: user.username || user.id,
                    holderActor: user.username || user.id,
                    ttlSec: leaseTtlSec,
                    ip
                });

                assertNotCancelled();

                // 5) Pull device bundle (ProfileSpecV2 + latest/good storageState)
                const bundle = await store.pullDeviceBundle({
                    accountIdOrEmail: canonicalAccountId,
                    deviceId,
                    includeGoodState: true,
                    machineId,
                    actor: user.username || user.id,
                    ip
                });
                const profileSpec = bundle?.profileSpec || bundle?.device?.profileSpec || null;
                if (!isPlainObject(profileSpec)) {
                    throw makeVaultError('设备缺少有效的 ProfileSpec 配置', 409, 'device_missing');
                }
                const expectedIdentitySha256 =
                    bundle?.identitySha256
                    || bundle?.device?.identitySha256
                    || null;
                const snapshotRevisionIn =
                    bundle?.revision !== undefined && bundle?.revision !== null
                        ? Number(bundle.revision)
                        : null;

                assertNotCancelled();

                // 6) Fail-closed pre-launch ProfileSpecV2 identity & parity validation
                const validateFn = typeof validateSpecImpl === 'function' ? validateSpecImpl : defaultValidateSpecBeforeLaunch;
                await validateFn({
                    profileSpec,
                    expectedIdentitySha256,
                    ...(installedCamoufoxVersion !== undefined && installedCamoufoxVersion !== null
                        ? { installedCamoufoxVersion }
                        : {}),
                    ...(enforceCrossHostParity !== undefined
                        ? { enforceCrossHostParity }
                        : {}),
                    throwOnError: true
                });

                assertNotCancelled();

                // 7) Resolve exit proxy (per-grant override OR account default) & acquire PG resource leases
                let overrideRecord = null;
                if (!isAdmin && typeof store.getGrantProxyOverrideDecrypted === 'function') {
                    overrideRecord = await store.getGrantProxyOverrideDecrypted({
                        userId: user.id,
                        accountId: canonicalAccountId,
                        grantId: grant?.id || null
                    });
                }
                const overrideProxy = isPlainObject(overrideRecord?.proxy)
                    ? overrideRecord.proxy
                    : (isPlainObject(overrideRecord) && (overrideRecord.type || overrideRecord.kind) ? overrideRecord : null);

                let proxy = null;
                let proxyGeo = null;
                let exitSn = null;
                let exitIp = null;
                let exitCountry = null;
                let proxySource = 'account_default';
                let proxyEndpoint = null;
                const resourceKeys = [];

                if (overrideProxy) {
                    const overrideType = String(overrideProxy.type || overrideProxy.kind || '').trim().toLowerCase();
                    if (overrideType === 'wireguard') {
                        throw makeVaultError(
                            VAULT_WIREGUARD_UNSUPPORTED_MESSAGE,
                            422,
                            VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported'
                        );
                    }

                    const allowGeoMismatch = Boolean(
                        overrideRecord?.allowProxyGeoMismatch
                        ?? grant?.allowProxyGeoMismatch
                        ?? false
                    );

                    // Strictly manual IP rotation (NEVER auto-rotate ipRotationUrl on launch!).
                    // Always probe the proxy before launch so after any manual rotation the next launch
                    // picks up and locks exit-ip:<new_ip> in PG resource_leases.
                    let probeResult = null;
                    try {
                        probeResult = await probeProxy(overrideProxy);
                    } catch (probeErr) {
                        if (
                            probeErr?.status === 503
                            || probeErr?.code === VAULT_ERROR_CODES.NOT_CONFIGURED
                            || probeErr?.code === (VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported')
                        ) {
                            throw probeErr;
                        }
                        throw makeVaultError(
                            probeErr?.message || '自定义代理连通性探测失败，已阻止启动浏览器',
                            422,
                            VAULT_ERROR_CODES.PROXY_UNREACHABLE || 'vault_proxy_unreachable',
                            { probe: null }
                        );
                    }
                    if (!probeResult?.ok || !probeResult?.ip) {
                        throw makeVaultError(
                            probeResult?.error || '自定义代理不可达或未返回出口 IP，已阻止启动浏览器',
                            422,
                            VAULT_ERROR_CODES.PROXY_UNREACHABLE || 'vault_proxy_unreachable',
                            { probe: probeResult || null }
                        );
                    }

                    // Fail-closed geo/region consistency check (ProfileSpecV2 stays 100% immutable)
                    const expectedCountry = extractExpectedCountryFromSpec(profileSpec, account);
                    const actualCountry = normalizeIsoCountryCode(probeResult.country);
                    if (expectedCountry && actualCountry && actualCountry !== expectedCountry && !allowGeoMismatch) {
                        throw makeVaultError(
                            `自定义代理出口国家 (${actualCountry}) 与账号归属国家 (${expectedCountry}) 不一致，已阻止启动`,
                            409,
                            VAULT_ERROR_CODES.PROXY_GEO_MISMATCH || 'vault_proxy_geo_mismatch',
                            {
                                expectedCountry,
                                actualCountry,
                                actualIp: String(probeResult.ip).trim(),
                                probe: probeResult
                            }
                        );
                    }

                    proxy = formatProxyForLaunch(overrideProxy);
                    if (!proxy) {
                        throw makeVaultError(
                            '自定义代理配置格式无效，无法构建启动参数',
                            400,
                            VAULT_ERROR_CODES.PROXY_INVALID || 'vault_proxy_invalid'
                        );
                    }
                    exitSn = null;
                    exitIp = String(probeResult.ip).trim();
                    exitCountry = actualCountry || null;
                    proxyGeo = {
                        ip: exitIp,
                        country: exitCountry,
                        timezone: probeResult.timezone ? String(probeResult.timezone).trim() : null,
                        city: probeResult.city ? String(probeResult.city).trim() : null,
                        region: probeResult.region ? String(probeResult.region).trim() : null,
                        org: probeResult.org ? String(probeResult.org).trim() : null
                    };
                    proxySource = 'grant_override';
                    proxyEndpoint = formatProxyEndpointLabel(overrideProxy);

                    if (exitIp) resourceKeys.push(`exit-ip:${exitIp}`);
                    if (proxyEndpoint && proxyEndpoint !== 'wireguard://config') {
                        resourceKeys.push(`proxy-endpoint:${proxyEndpoint}`);
                    }
                } else {
                    const exitInfo = typeof resolveExitProxy === 'function'
                        ? await resolveExitProxy({ account, profileSpec })
                        : defaultResolveExitProxy({ account, profileSpec, tunnelsRegistryPath });
                    proxy = exitInfo?.proxy || null;
                    exitSn = exitInfo?.exitSn || account.exitSn || null;
                    exitIp = exitInfo?.exitIp || account.exitIp || null;
                    exitCountry = normalizeIsoCountryCode(exitInfo?.exitCountry || account.exitCountry)
                        || extractExpectedCountryFromSpec(profileSpec, account);
                    if (exitIp || exitCountry) {
                        proxyGeo = {
                            ip: exitIp ? String(exitIp).trim() : null,
                            country: exitCountry || null,
                            timezone: exitInfo?.timezone ? String(exitInfo.timezone).trim() : null,
                            city: (exitInfo?.exitCity || account.exitCity) ? String(exitInfo?.exitCity || account.exitCity).trim() : null,
                            region: null,
                            org: (exitInfo?.exitOrg || account.exitOrg) ? String(exitInfo?.exitOrg || account.exitOrg).trim() : null
                        };
                    }

                    if (disableDirectEgress && !proxy) {
                        throw makeVaultError('禁止直连出口：该账号未配置可用代理出口', 409, 'vault_proxy_required');
                    }

                    if (exitSn) resourceKeys.push(`tunnel:${String(exitSn).trim()}`);
                    if (exitIp) resourceKeys.push(`exit-ip:${String(exitIp).trim()}`);
                }

                if (resourceKeys.length > 0 && typeof store.acquireResourceLeases === 'function') {
                    const resLeaseOut = await store.acquireResourceLeases({
                        keys: resourceKeys,
                        ttlSec: leaseTtlSec,
                        holderMachineId: machineId,
                        machineId,
                        holderHostname: os.hostname(),
                        hostname: os.hostname(),
                        holderPid: process.pid,
                        pid: process.pid,
                        holderActor: user.username || user.id,
                        actor: user.username || user.id,
                        meta: {
                            accountId: canonicalAccountId,
                            sessionId,
                            userId: user.id,
                            proxySource
                        },
                        ip
                    });
                    resourceLeases = Array.isArray(resLeaseOut?.leases) ? resLeaseOut.leases : [];
                }

                assertNotCancelled();

                // 8) Lock Xvnc viewport strictly to ProfileSpecV2 screen/window dimensions
                const { width, height } = resolveLockedViewportFromSpec(profileSpec, { deviceId });

                // 9) Allocate display slot, create isolated 0700 workdir, spawn Xvnc + openbox
                slot = await allocateDisplaySlot(displayPool, {
                    startNum: displayStart,
                    endNum: displayEnd,
                    useUnixSocket,
                    checkPortFree: checkPortFreeImpl,
                    pathExists: pathExistsImpl
                });
                reservedDisplay = true;

                assertNotCancelled();

                const workRoot = ensureSessionWorkRoot(sessionWorkRoot);
                workDir = path.join(workRoot, sessionId);
                fs.mkdirSync(workDir, { recursive: true, mode: tmpDirMode });
                fs.chmodSync(workDir, tmpDirMode);

                const { rcPath } = createOpenboxConfig(workDir);
                const rfbUnixPath = useUnixSocket ? path.join(workDir, 'vnc.sock') : null;

                // Xvnc keeps -AcceptCutText=1 and -SendCutText=1 so subaccount clipboard works freely
                const xvncArgs = buildXvncArgs({
                    display: slot.display,
                    width,
                    height,
                    useUnixSocket,
                    rfbUnixPath,
                    rfbPort: slot.rfbPort,
                    allowClipboard: true
                });

                xvncProc = spawnImpl('Xvnc', xvncArgs, {
                    stdio: ['ignore', 'ignore', 'pipe']
                });
                xvncProc.on?.('error', (err) => {
                    xvncSpawnError = err;
                });
                xvncProc.stderr?.on('data', (chunk) => {
                    xvncStderr = (xvncStderr + chunk.toString('utf8')).slice(-2000);
                });

                const endpoint = useUnixSocket
                    ? { path: rfbUnixPath }
                    : { host: '127.0.0.1', port: slot.rfbPort };

                await waitForEndpointImpl(endpoint, waitTimeoutMs);
                if (xvncSpawnError) throw xvncSpawnError;

                assertNotCancelled();

                openboxProc = spawnImpl('openbox', ['--config-file', rcPath, '--startup', '/bin/true'], {
                    env: { ...process.env, DISPLAY: slot.display },
                    stdio: 'ignore'
                });
                openboxProc.on?.('error', (err) => {
                    openboxSpawnError = err;
                });

                if (openboxSettleMs > 0) {
                    await new Promise((r) => setTimeout(r, openboxSettleMs));
                }
                if (openboxSpawnError) throw openboxSpawnError;

                assertNotCancelled();

                // 10) Materialize isolated profile.json & storage-state.json (0600) when launching locally,
                // or delegate ephemeral materialization to studio backend RPC; record DB session ('starting')
                const useBackendRpcLaunch = typeof launchBrowserImpl !== 'function' && hasBackendRpcDelegate;
                const initialStorageState = selectInitialStorageState(bundle);

                let profilesDir = null;
                let profileDir = null;
                let profileJsonPath = null;
                let storageStatePath = null;
                let goodStorageStatePath = null;

                if (!useBackendRpcLaunch) {
                    profilesDir = path.join(workDir, 'profiles');
                    profileDir = path.join(profilesDir, deviceId);
                    fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });

                    profileJsonPath = path.join(profileDir, 'profile.json');
                    storageStatePath = path.join(profileDir, 'storage-state.json');
                    goodStorageStatePath = path.join(profileDir, 'storage-state.good.json');

                    const localProfileSpec = {
                        ...profileSpec,
                        id: profileSpec.id || deviceId,
                        profileDir,
                        storageStatePath
                    };
                    fs.writeFileSync(profileJsonPath, JSON.stringify(localProfileSpec, null, 2), { mode: 0o600 });

                    if (initialStorageState) {
                        fs.writeFileSync(storageStatePath, JSON.stringify(initialStorageState, null, 2), { mode: 0o600 });
                    }
                    if (bundle?.goodStorageState) {
                        fs.writeFileSync(goodStorageStatePath, JSON.stringify(bundle.goodStorageState, null, 2), { mode: 0o600 });
                    }
                }

                if (typeof store.createCloudStreamSession === 'function') {
                    await store.createCloudStreamSession({
                        sessionId,
                        accountId: canonicalAccountId,
                        deviceId,
                        userId: user.id,
                        username: user.username || '',
                        displayNum: slot.displayNum,
                        leaseFencingToken: lease.fencingToken,
                        snapshotRevisionIn
                    });
                    dbSessionCreated = true;
                }

                assertNotCancelled();

                // 11) Launch Camoufox browser on DISPLAY=:N (full permissions, NO DevTools/download/page restrictions)
                const launchFn = typeof launchBrowserImpl === 'function'
                    ? launchBrowserImpl
                    : (hasBackendRpcDelegate ? launchBrowserViaBackendRpc : defaultLaunchBrowser);
                browserHandle = await launchFn({
                    sessionId,
                    accountId: canonicalAccountId,
                    deviceId,
                    email: account.email,
                    display: slot.display,
                    displayNum: slot.displayNum,
                    width,
                    height,
                    workDir,
                    profilesDir,
                    profileDir,
                    profileJsonPath,
                    storageStatePath,
                    goodStorageStatePath,
                    profileSpec,
                    storageState: initialStorageState,
                    goodStorageState: bundle?.goodStorageState || null,
                    expectedIdentitySha256,
                    proxy,
                    proxyGeo,
                    proxySource,
                    proxyEndpoint,
                    exitSn,
                    exitIp,
                    exitCountry,
                    user: { id: user.id, username: user.username || '' },
                    browserOptions: {
                        profileId: deviceId,
                        profilesDir,
                        headless: false,
                        geoip: false,
                        expectedIdentitySha256,
                        enforceCamoufoxVersion: true,
                        allowIdentityMigration: false,
                        env: { DISPLAY: slot.display }
                    }
                });

                assertNotCancelled();

                // 12) Mark cloud_stream_sessions -> 'running', register session & start heartbeat/reaper
                const startedAtMs = nowImpl();
                const maxSessionMinutes = Number(grant?.maxSessionMinutes);
                const maxSessionExpiresMs = (Number.isFinite(maxSessionMinutes) && maxSessionMinutes > 0)
                    ? startedAtMs + maxSessionMinutes * 60_000
                    : null;
                const parsedGrantExpiresMs = grant?.expiresAt ? Date.parse(grant.expiresAt) : NaN;
                const grantExpiresAtMs = Number.isFinite(parsedGrantExpiresMs) ? parsedGrantExpiresMs : null;

                let sessionHardExpiresAtMs = null;
                if (maxSessionExpiresMs !== null && grantExpiresAtMs !== null) {
                    sessionHardExpiresAtMs = Math.min(maxSessionExpiresMs, grantExpiresAtMs);
                } else {
                    sessionHardExpiresAtMs = maxSessionExpiresMs ?? grantExpiresAtMs;
                }

                const expiresAt = sessionHardExpiresAtMs !== null
                    ? new Date(sessionHardExpiresAtMs).toISOString()
                    : (lease.expiresAt || null);

                if (dbSessionCreated && typeof store.updateCloudStreamSession === 'function') {
                    await store.updateCloudStreamSession({
                        sessionId,
                        status: 'running'
                    });
                }

                const session = {
                    sessionId,
                    accountId: canonicalAccountId,
                    deviceId,
                    email: account.email,
                    userId: user.id,
                    username: user.username || '',
                    isAdmin: Boolean(isAdmin),
                    display: slot.display,
                    displayNum: slot.displayNum,
                    rfbPort: useUnixSocket ? null : slot.rfbPort,
                    rfbUnixPath,
                    width,
                    height,
                    startedAt: new Date(startedAtMs).toISOString(),
                    startedAtMs,
                    expiresAt,
                    sessionHardExpiresAtMs,
                    grantExpiresAtMs,
                    maxSessionMinutes: Number.isFinite(maxSessionMinutes) && maxSessionMinutes > 0 ? maxSessionMinutes : null,
                    leaseToken: lease.leaseToken,
                    fencingToken: lease.fencingToken,
                    leaseExpiresAt: lease.expiresAt || null,
                    resourceLeases,
                    proxySource,
                    proxyEndpoint,
                    exitSn,
                    exitIp,
                    exitCountry,
                    snapshotRevisionIn,
                    workDir,
                    profilesDir,
                    profileDir,
                    storageStatePath,
                    xvncProc,
                    openboxProc,
                    browserHandle,
                    wsClients: new Set(),
                    hasHadViewer: false,
                    lastViewerLeftAtMs: null,
                    heartbeatTimer: null,
                    heartbeatRunning: false,
                    closing: false,
                    stopPromise: null,
                    ip
                };

                xvncProc.once?.('exit', () => {
                    if (!startupCompleted) return;
                    if (sessions.get(canonicalAccountId) !== session || session.closing) return;
                    void stopAccountSession(canonicalAccountId, { reason: 'xvnc_exited' });
                });

                sessions.set(canonicalAccountId, session);
                sessionsById.set(sessionId, session);
                startupCompleted = true;

                startSessionHeartbeatTimer(session);
                ensureReaperRunning();
                notifySessionCount();

                onAudit({
                    userId: user.id,
                    username: user.username || '',
                    action: 'vault.stream.start',
                    target: canonicalAccountId,
                    detail: {
                        sessionId,
                        deviceId,
                        email: account.email,
                        display: slot.display,
                        width,
                        height,
                        proxySource,
                        proxyEndpoint,
                        exitSn,
                        exitIp,
                        exitCountry,
                        transport: useUnixSocket ? 'unix' : 'tcp'
                    }
                });

                return session;
            } catch (err) {
                if (sessions.get(canonicalAccountId)?.sessionId === sessionId) {
                    sessions.delete(canonicalAccountId);
                }
                if (sessionsById.get(sessionId)?.sessionId === sessionId) {
                    sessionsById.delete(sessionId);
                }

                // Graceful browser stop if it already started (NEVER SIGKILL!)
                if (browserHandle) {
                    try {
                        await stopBrowserGracefully(browserHandle);
                    } catch {
                        // Best-effort rollback
                    }
                }

                if (dbSessionCreated && typeof store.updateCloudStreamSession === 'function') {
                    try {
                        await store.updateCloudStreamSession({
                            sessionId,
                            status: 'failed',
                            stopReason: String(err?.code || err?.message || 'start_failed').slice(0, 200),
                            stoppedAt: new Date(nowImpl()).toISOString()
                        });
                    } catch {
                        // Best-effort DB status update
                    }
                }

                await stopXvncAndOpenbox({
                    xvncProc,
                    openboxProc,
                    workDir,
                    displayNum: reservedDisplay && slot ? slot.displayNum : null,
                    usedDisplays: displayPool,
                    terminateTimeoutMs,
                    removeWorkDir: Boolean(workDir)
                });

                await releaseLeasesBestEffort(store, {
                    accountId: canonicalAccountId,
                    lease,
                    resourceLeases,
                    actor: user.username || user.id,
                    ip
                });

                if (xvncStderr && err && typeof err === 'object' && !String(err.message || '').includes('Xvnc')) {
                    err.xvncStderr = xvncStderr;
                }
                throw err;
            } finally {
                if (pendingStarts.get(canonicalAccountId) === pendingEntry) {
                    pendingStarts.delete(canonicalAccountId);
                }
            }
        })();

        pendingEntry.promise = startPromise;
        pendingStarts.set(canonicalAccountId, pendingEntry);
        return startPromise;
    }

    async function stopAccountSession(
        accountIdOrSessionId,
        { reason = 'user_stopped', actor = null, skipPushOnEmpty = false } = {}
    ) {
        const key = String(accountIdOrSessionId || '').trim();
        if (!key) {
            return { stopped: true, hadSession: false };
        }

        // Cancel inflight startup for this account or sessionId if any
        let pending = pendingStarts.get(key) || null;
        if (!pending) {
            for (const entry of pendingStarts.values()) {
                if (entry.sessionId === key) {
                    pending = entry;
                    break;
                }
            }
        }
        if (pending) {
            pending.cancelled = true;
            pending.cancelReason = reason;
            pending.actor = actor;
            try {
                await pending.promise;
            } catch {
                // Expected cancellation / rollback during startup
            }
        }

        let session = sessions.get(key) || sessionsById.get(key) || null;
        if (!session) {
            const lower = key.toLowerCase();
            for (const s of sessions.values()) {
                if (s.email && s.email.toLowerCase() === lower) {
                    session = s;
                    break;
                }
            }
        }
        if (!session) {
            return { stopped: true, hadSession: Boolean(pending) };
        }

        // Idempotent & serialized per session
        if (session.stopPromise) {
            return session.stopPromise;
        }

        session.closing = true;
        if (session.heartbeatTimer) {
            clearInterval(session.heartbeatTimer);
            session.heartbeatTimer = null;
        }
        notifySessionCount();

        session.stopPromise = (async () => {
            const store = typeof getVaultStore === 'function' ? getVaultStore() : vaultStore;
            const actorName = actor?.username || actor?.id || (typeof actor === 'string' ? actor : null) || session.username || session.userId;
            let pushResult = null;
            let pushError = null;

            try {
                if (store && typeof store.updateCloudStreamSession === 'function') {
                    try {
                        await store.updateCloudStreamSession({
                            sessionId: session.sessionId,
                            status: 'stopping',
                            stopReason: reason
                        });
                    } catch {
                        // Best-effort transition
                    }
                }

                // 1) Immediately disconnect all attached VNC WebSockets
                for (const entry of [...session.wsClients]) {
                    try { entry.ws.close?.(4003, reason); } catch {}
                    try { entry.ws.terminate?.(); } catch {}
                }
                session.wsClients.clear();

                // 2) Stop browser cleanly (NEVER SIGKILL!) so cookies flush to storage-state.json
                try {
                    await stopBrowserGracefully(session.browserHandle);
                } catch {
                    // Continue snapshot push & lease release even if browser had already exited
                }

                // 3) Push updated snapshot WITH leaseToken + fencingToken
                let updatedStorageState = null;
                if (typeof session.browserHandle?.getStorageState === 'function') {
                    try {
                        updatedStorageState = await session.browserHandle.getStorageState();
                    } catch {
                        updatedStorageState = null;
                    }
                }
                if (!updatedStorageState && !session.browserHandle?.backendDelegated) {
                    updatedStorageState = readStorageStateFromDisk(session.storageStatePath);
                }

                const shouldPush = Boolean(
                    store
                    && typeof store.pushDeviceBundle === 'function'
                    && updatedStorageState
                    && !(skipPushOnEmpty && isStorageStateEmpty(updatedStorageState))
                );

                if (shouldPush) {
                    try {
                        pushResult = await store.pushDeviceBundle({
                            accountIdOrEmail: session.accountId,
                            deviceId: session.deviceId,
                            profileSpec: null,
                            storageState: updatedStorageState,
                            leaseToken: session.leaseToken,
                            fencingToken: session.fencingToken,
                            requireLease: true,
                            rejectOnGoodDowngrade: false,
                            machineId,
                            actor: actorName,
                            ip: session.ip
                        });
                    } catch (err) {
                        // Gracefully record fencing/downgrade errors without leaking leases or Xvnc
                        pushError = {
                            code: err?.code || 'push_failed',
                            message: err?.message || String(err)
                        };
                    }
                }

                // 4) Update vault.cloud_stream_sessions status -> 'stopped'
                if (store && typeof store.updateCloudStreamSession === 'function') {
                    try {
                        await store.updateCloudStreamSession({
                            sessionId: session.sessionId,
                            status: 'stopped',
                            stopReason: reason,
                            snapshotRevisionOut: pushResult?.revision ?? null,
                            stoppedAt: new Date(nowImpl()).toISOString()
                        });
                    } catch {
                        // Best-effort DB status update
                    }
                }

                // 5) Release PG resource_leases and PG account_leases
                await releaseLeasesBestEffort(store, {
                    accountId: session.accountId,
                    lease: {
                        leaseToken: session.leaseToken,
                        fencingToken: session.fencingToken
                    },
                    resourceLeases: session.resourceLeases,
                    actor: actorName,
                    ip: session.ip
                });
            } finally {
                // 6) Terminate openbox & Xvnc, delete isolated workdir, release display slot
                await stopXvncAndOpenbox({
                    xvncProc: session.xvncProc,
                    openboxProc: session.openboxProc,
                    workDir: session.workDir,
                    displayNum: session.displayNum,
                    usedDisplays: displayPool,
                    terminateTimeoutMs,
                    removeWorkDir: Boolean(session.workDir)
                });

                if (sessions.get(session.accountId) === session) {
                    sessions.delete(session.accountId);
                }
                if (sessionsById.get(session.sessionId) === session) {
                    sessionsById.delete(session.sessionId);
                }
                notifySessionCount();

                onAudit({
                    userId: actor?.id || session.userId,
                    username: actorName,
                    action: 'vault.stream.stop',
                    target: session.accountId,
                    detail: {
                        sessionId: session.sessionId,
                        deviceId: session.deviceId,
                        email: session.email,
                        reason,
                        ownerUser: session.username,
                        snapshotRevisionOut: pushResult?.revision ?? null,
                        preservedGoodSnapshot: Boolean(pushResult?.preservedGoodSnapshot),
                        pushWarning: pushResult?.warning || pushError?.code || null
                    }
                });
            }

            return {
                stopped: true,
                hadSession: true,
                sessionId: session.sessionId,
                accountId: session.accountId,
                pushResult,
                pushError
            };
        })();

        return session.stopPromise;
    }

    async function revokeUserSessions(
        userId,
        { accountId = null, reason = 'grant_revoked', actor = null } = {}
    ) {
        if (!userId) return [];
        const targetAcct = accountId ? String(accountId).trim() : null;
        const targetAcctLower = targetAcct ? targetAcct.toLowerCase() : null;

        // Immediately close all matching viewer WebSockets so remote screens go dark instantaneously
        disconnectUserSockets(userId, targetAcct, reason);

        const targetAccountIds = new Set();
        for (const s of sessions.values()) {
            if (s.userId !== userId) continue;
            if (
                targetAcct
                && s.accountId !== targetAcct
                && s.sessionId !== targetAcct
                && (!s.email || s.email.toLowerCase() !== targetAcctLower)
            ) {
                continue;
            }
            targetAccountIds.add(s.accountId);
        }

        for (const [acctId, pending] of pendingStarts.entries()) {
            if (pending.userId !== userId) continue;
            if (targetAcct && acctId !== targetAcct) continue;
            pending.cancelled = true;
            pending.cancelReason = reason;
            pending.actor = actor;
            targetAccountIds.add(acctId);
        }

        const targets = [...targetAccountIds];
        await Promise.allSettled(
            targets.map((acctId) => stopAccountSession(acctId, { reason, actor }))
        );
        return targets;
    }

    async function shutdownAll() {
        isShuttingDown = true;
        stopReaperTimer();

        for (const pending of pendingStarts.values()) {
            pending.cancelled = true;
            pending.cancelReason = 'gateway_shutdown';
        }
        const ids = new Set([...sessions.keys(), ...pendingStarts.keys()]);
        await Promise.allSettled(
            [...ids].map((acctId) => stopAccountSession(acctId, { reason: 'gateway_shutdown' }))
        );
    }

    return {
        startAccountSession,
        stopAccountSession,
        probeProxy,
        diagnoseExitIp,
        rotateProxy,
        isAccountBusy,
        getSession,
        getSessionById,
        listSessions,
        getActiveStreamsMap,
        registerWsClient,
        disconnectUserSockets,
        revokeUserSessions,
        shutdownAll,
        // Exposed for deterministic testing & diagnostics
        _runReaperTick: runReaperTick,
        _runSessionHeartbeat: (accountId) => {
            const s = sessions.get(String(accountId));
            return s ? runSessionHeartbeat(s) : Promise.resolve();
        }
    };
}
