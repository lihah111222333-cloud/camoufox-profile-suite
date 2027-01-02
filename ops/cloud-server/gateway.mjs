import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { PassThrough, Readable, Transform, pipeline } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import zlib from 'node:zlib';
import { WebSocketServer } from 'ws';
import {
    ALL_PERMS,
    ROLE_TEMPLATES,
    createCloudDb,
    generateAdminUsername,
    generateStrongPassword,
    normalizeClientIp
} from './auth-db.mjs';
import { createCloudStreamManager } from './stream-manager.mjs';
import { createVaultStreamRunner } from './vault-stream-runner.mjs';
import {
    VAULT_ERROR_CODES,
    normalizeAndValidateProxyOverride,
    redactUrlForAudit,
    sanitizeSafeIpReputation
} from './account-vault-contract.mjs';
import {
    DEFAULT_MAX_ARCHIVE_BYTES,
    DEFAULT_MAX_CLIENT_ASSET_BYTES,
    createCloudUpdater
} from './updater.mjs';
import { createAccountVaultRouteHandler } from './account-vault-routes.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function loadZstdDuplexModule() {
    const candidates = [
        path.resolve(__dirname, '..', 'shared', 'zstd-duplex-dict.mjs'),
        path.resolve(__dirname, '..', '..', 'shared', 'zstd-duplex-dict.mjs'),
        path.resolve(__dirname, '..', '..', 'fingerprint', 'shared', 'zstd-duplex-dict.mjs')
    ];
    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
            return import(pathToFileURL(candidate).href);
        }
    }
    throw new Error(`Unable to locate shared/zstd-duplex-dict.mjs from ${__dirname}`);
}

const {
    AUTO_DICT_MAX_BYTES,
    SYNC_FRAME_CONTENT_TYPE,
    createZstdDuplexManager,
    decodeSyncBinaryFrame,
    encodeSyncBinaryFrame
} = await loadZstdDuplexModule();

async function loadZstdStreamSyncModule() {
    const candidates = [
        path.resolve(__dirname, '..', 'shared', 'zstd-stream-sync.mjs'),
        path.resolve(__dirname, '..', '..', 'shared', 'zstd-stream-sync.mjs'),
        path.resolve(__dirname, '..', '..', 'fingerprint', 'shared', 'zstd-stream-sync.mjs')
    ];
    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
            return import(pathToFileURL(candidate).href);
        }
    }
    throw new Error(`Unable to locate shared/zstd-stream-sync.mjs from ${__dirname}`);
}

const {
    SYNC_LDM_WINDOW_LOG,
    SYNC_STREAM_CONTENT_TYPE,
    buildSyncZstdCompressParams,
    createByteLimitTransform,
    createRatePacedTransform,
    createSyncDictCatalog,
    createSyncEnvelopeReadStream,
    createSyncZstdCompressStream,
    createSyncZstdDecompressStream,
    encodeSyncStreamHeader,
    normalizeDictSha256,
    readSyncStreamHeader
} = await loadZstdStreamSyncModule();

let cloudBaasSessionsModule = null;
try {
    const baasSessionsPath = path.join(__dirname, 'core', 'cloud-baas-sessions.mjs');
    if (fs.existsSync(baasSessionsPath)) {
        cloudBaasSessionsModule = await import(pathToFileURL(baasSessionsPath).href);
    }
} catch {
    cloudBaasSessionsModule = null;
}

function parseGatewayFrameAncestors(raw) {
    if (cloudBaasSessionsModule && typeof cloudBaasSessionsModule.parseFrameAncestorsAllowlist === 'function') {
        return cloudBaasSessionsModule.parseFrameAncestorsAllowlist(raw);
    }
    const items = Array.isArray(raw) ? raw : String(raw || '').split(/[\s,]+/);
    const out = [];
    const seen = new Set();
    for (const item of items) {
        const norm = normalizeOrigin(item);
        if (norm && !seen.has(norm)) {
            seen.add(norm);
            out.push(norm);
        }
    }
    return out;
}

function buildDynamicViewerCsp(frameAncestors = [], { isPublicBaas = false } = {}) {
    if (cloudBaasSessionsModule && typeof cloudBaasSessionsModule.buildViewerCspHeader === 'function') {
        return cloudBaasSessionsModule.buildViewerCspHeader(frameAncestors, { isPublicBaas });
    }
    const ancestors = parseGatewayFrameAncestors(frameAncestors);
    const frameDirective = ancestors.length > 0
        ? `frame-ancestors 'self' ${ancestors.join(' ')}`
        : "frame-ancestors 'self'";
    return {
        csp: `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data: blob:; ${frameDirective}`,
        frameAncestors: ancestors,
        omitXFrameOptions: Boolean(isPublicBaas || ancestors.length > 0)
    };
}

const DEFAULT_PLUGIN_DIR_NAME = 'extensions';

function parseDisabledExtensionsSet(explicitDisabled = undefined) {
    const raw = explicitDisabled !== undefined && explicitDisabled !== null
        ? (Array.isArray(explicitDisabled) ? explicitDisabled.join(',') : String(explicitDisabled))
        : String(process.env.CAMOUFOX_DISABLED_EXTENSIONS || '');
    return new Set(
        raw
            .split(',')
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean)
    );
}

function fallbackRedactSecrets(input) {
    return String(input || '')
        .replace(/((?:socks5h?|socks4a?|https?):\/\/)([^/\s"'<>]+)@/gi, '$1[REDACTED]@')
        .replace(/1\/\/[A-Za-z0-9_\-]+/g, '1//<rt>')
        .replace(/ya29\.[A-Za-z0-9_\-.]+/g, 'ya29.<at>')
        .replace(/GOCSPX-[A-Za-z0-9_\-]+/g, 'GOCSPX-<secret>')
        .replace(/[A-Z2-7]{32,}/g, '<b32>');
}

function fallbackNormalizeProxyForCurl(rawProxy, { requireProxy = false } = {}) {
    if (rawProxy && typeof rawProxy === 'object' && !Array.isArray(rawProxy)) {
        const rawType = String(rawProxy.type || rawProxy.kind || '').trim().toLowerCase();
        if (rawType === 'wireguard') {
            const err = new Error('当前节点不支持 WireGuard 代理配置，已阻断物理出口直连');
            err.status = 422;
            err.statusCode = 422;
            err.code = 'vault_wireguard_unsupported';
            throw err;
        }
        if (typeof rawProxy.server === 'string' && rawProxy.server.trim()) {
            return fallbackNormalizeProxyForCurl(rawProxy.server.trim(), { requireProxy });
        }
        const host = typeof rawProxy.host === 'string' ? rawProxy.host.trim().replace(/^\[|\]$/g, '') : '';
        const port = Number(rawProxy.port);
        if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
            const err = new Error('账号代理主机或端口格式无效，已阻断物理出口直连');
            err.status = 400;
            err.statusCode = 400;
            err.code = 'vault_proxy_invalid';
            throw err;
        }
        const scheme = (rawType === 'socks5' || rawType === 'socks5h' || !rawType)
            ? 'socks5h'
            : (rawType === 'socks4' || rawType === 'socks4a' ? 'socks4a' : rawType);
        const bracketed = host.includes(':') ? `[${host}]` : host;
        const hasUser = rawProxy.username !== undefined && rawProxy.username !== null && String(rawProxy.username) !== '';
        const hasPass = rawProxy.password !== undefined && rawProxy.password !== null && String(rawProxy.password) !== '';
        const authPart = (hasUser || hasPass)
            ? `${encodeURIComponent(String(rawProxy.username ?? ''))}:${encodeURIComponent(String(rawProxy.password ?? ''))}@`
            : '';
        return `${scheme}://${authPart}${bracketed}:${port}`;
    }
    const trimmed = typeof rawProxy === 'string' ? rawProxy.trim() : '';
    if (!trimmed) {
        if (requireProxy) {
            const err = new Error('禁止无代理直连物理出口：该账号未绑定可用代理或代理未就绪');
            err.status = 409;
            err.statusCode = 409;
            err.code = 'vault_proxy_required';
            throw err;
        }
        return '';
    }
    if (/^socks5:\/\//i.test(trimmed)) return trimmed.replace(/^socks5:\/\//i, 'socks5h://');
    if (/^socks4:\/\//i.test(trimmed)) return trimmed.replace(/^socks4:\/\//i, 'socks4a://');
    return trimmed;
}

function resolveDefaultCloudPluginRoots() {
    const envDirsRaw = String(process.env.CAMOUFOX_CLOUD_PLUGIN_DIRS || '').trim();
    if (envDirsRaw) {
        return envDirsRaw
            .split(path.delimiter)
            .flatMap((part) => part.split(','))
            .map((s) => s.trim())
            .filter(Boolean)
            .map((p) => path.resolve(p));
    }
    const dirName = String(process.env.CAMOUFOX_PLUGIN_ROOT_DIR || DEFAULT_PLUGIN_DIR_NAME).trim() || DEFAULT_PLUGIN_DIR_NAME;
    const sharedCandidates = [
        path.resolve(__dirname, '..', 'shared'),
        path.resolve(__dirname, '..', '..', 'shared'),
        path.resolve(__dirname, '..', '..', 'fingerprint', 'shared')
    ];
    const parents = [
        path.resolve(__dirname, '..'),
        path.resolve(__dirname, '..', '..'),
        ...sharedCandidates
    ];
    const roots = [];
    const seen = new Set();
    for (const base of parents) {
        const candidate = path.join(base, dirName);
        if (!seen.has(candidate)) {
            seen.add(candidate);
            roots.push(candidate);
        }
    }
    return roots;
}

async function discoverCloudPluginsFromRoots(roots, { disabledSet = new Set() } = {}) {
    const loaded = [];
    const seenIds = new Set();
    for (const root of roots) {
        if (!root || !fs.existsSync(root)) continue;
        let entries;
        try {
            entries = fs.readdirSync(root, { withFileTypes: true });
        } catch {
            continue;
        }
        entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        for (const ent of entries) {
            if (!ent.isDirectory()) continue;
            const dirId = ent.name.toLowerCase();
            if (disabledSet.has(dirId)) continue;
            const entryFile = path.join(root, ent.name, 'cloud-plugin.mjs');
            if (!fs.existsSync(entryFile)) continue;
            try {
                const mod = await import(pathToFileURL(entryFile).href);
                const plugin = mod?.cloudPlugin
                    || mod?.default
                    || (typeof mod?.createCloudPlugin === 'function' ? mod.createCloudPlugin() : null);
                if (!plugin || typeof plugin !== 'object' || !plugin.id) continue;
                const pid = String(plugin.id).trim().toLowerCase();
                if (!pid || disabledSet.has(pid) || seenIds.has(pid)) continue;
                seenIds.add(pid);
                loaded.push(plugin);
            } catch {
                // Optional plugin load failure degrades silently without blocking gateway startup
            }
        }
    }
    return loaded;
}

const DEFAULT_DISCOVERED_CLOUD_PLUGINS = await discoverCloudPluginsFromRoots(resolveDefaultCloudPluginRoots());

const LISTEN_HOST = process.env.CLOUD_HOST || '0.0.0.0';
const LISTEN_PORT = Number(process.env.CLOUD_PORT || 8443);
const DEFAULT_UPDATE_PORT = LISTEN_PORT === 8443 ? 8444 : (LISTEN_PORT === 9443 ? 9444 : 0);
const UPDATE_LISTEN_PORT = process.env.CLOUD_UPDATE_PORT !== undefined
    ? Number(process.env.CLOUD_UPDATE_PORT)
    : DEFAULT_UPDATE_PORT;
const RELEASE_UPDATE_TOKEN_TTL_MS = 30 * 60 * 1000;
const BACKEND_URL = process.env.STUDIO_BACKEND_URL || 'http://127.0.0.1:5274';
const DATA_DIR = process.env.CLOUD_DATA_DIR || path.join(__dirname, 'data');
const DB_PATH = process.env.CLOUD_DB_PATH || path.join(DATA_DIR, 'cloud-gateway.sqlite');
const CREDENTIALS_FILE = process.env.CLOUD_INIT_CREDS_FILE || path.join(DATA_DIR, 'initial-admin.json');
const TLS_CERT_PATH = process.env.CLOUD_TLS_CERT || '';
const TLS_KEY_PATH = process.env.CLOUD_TLS_KEY || '';
const NOVNC_DIR = process.env.CLOUD_NOVNC_DIR || '/usr/share/novnc';
const PUBLIC_DIR = path.join(__dirname, 'public');
const SHARED_DIR = [
    path.resolve(__dirname, '..', 'shared'),
    path.resolve(__dirname, '..', '..', 'shared'),
    path.resolve(__dirname, '..', '..', 'fingerprint', 'shared')
].find((d) => fs.existsSync(d)) || path.resolve(__dirname, '..', 'shared');
const DISABLE_DIRECT_EGRESS = process.env.CAMOUFOX_DISABLE_DIRECT_EGRESS !== '0';
const TRUST_PROXY = process.env.CLOUD_TRUST_PROXY === '1';
const STUDIO_INTERNAL_TOKEN = String(process.env.STUDIO_INTERNAL_TOKEN || '').trim();
const ALLOWED_ORIGINS = new Set(
    String(process.env.CLOUD_ALLOWED_ORIGINS || '')
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
);
const HTML_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data: blob:; frame-ancestors 'none'";
const VIEWER_HTML_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data: blob:; frame-ancestors 'self'";

const WS_HIGH_WATERMARK = 512 * 1024;
const WS_LOW_WATERMARK = 128 * 1024;
const WS_HEARTBEAT_INTERVAL_MS = 30_000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_MAP_KEYS = 5000;
const PROFILE_CACHE_TTL_MS = 10_000;
const HEALTH_CACHE_TTL_MS = 5_000;
const SYNC_MAX_BODY_BYTES = 192 * 1024 * 1024;
const SYNC_MAX_ARCHIVE_BYTES = 128 * 1024 * 1024;
const SYNC_RPC_TIMEOUT_MS = 120_000;
const SYNC_STREAM_TIMEOUT_MS = 600_000;

const EDIT_PROFILE_FIELDS = ['name', 'notes', 'status', 'tags', 'account_email'];
const REVEAL_SECRET_FIELDS = ['account_password', 'account_totp', 'account_rt'];
const EDIT_FINGERPRINT_FIELDS = ['persona_id', 'overrides', 'fp_seed', 'timezone', 'languages', 'start_urls', 'blocklists'];
const EDIT_PROXY_FIELDS = ['proxy_id'];

const PROFILE_SECRET_MASK = '••••••••';
const PROFILE_MAX_ACCOUNT_ENTRIES = 50;
const PROFILE_REVEAL_SUPPORTED_FIELDS = new Set([
    'password',
    'totp_code',
    'totp_secret',
    'otpauth_uri',
    'rt',
    'refresh_token',
    'vt'
]);
const TOTP_BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const TOTP_INVALID_FORMAT_ERROR = '2FA 密钥格式无效，请输入有效的 Base32 种子或 otpauth:// 链接';
const TOTP_CORRUPT_SAVED_ERROR = '该环境保存的 2FA 密钥格式无效，请重新编辑保存';

function cleanProfileEntryText(raw, maxLen = 320, { trim = true } = {}) {
    if (raw === null || raw === undefined) return '';
    const stripped = String(raw).replace(/\0/g, '');
    const normalized = trim ? stripped.trim() : stripped;
    return normalized.slice(0, maxLen);
}

function extractProfileAccountEntries(profile) {
    if (!profile || typeof profile !== 'object') return [];
    const usedIds = new Set();
    const allocEntryId = (rawId, idx) => {
        const fallback = idx === 0 ? 'primary' : `acct-${idx + 1}`;
        let base = cleanProfileEntryText(rawId, 64) || fallback;
        let candidate = base;
        let suffix = 2;
        while (usedIds.has(candidate)) {
            candidate = `${base.slice(0, 56)}-${suffix}`;
            suffix += 1;
        }
        usedIds.add(candidate);
        return candidate;
    };

    if (Array.isArray(profile.account_entries) && profile.account_entries.length > 0) {
        const normalized = [];
        for (let i = 0; i < profile.account_entries.length; i += 1) {
            const item = profile.account_entries[i];
            if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
            const platform = cleanProfileEntryText(item.platform, 64);
            const email = cleanProfileEntryText(item.email, 320);
            const password = item.password === PROFILE_SECRET_MASK
                ? ''
                : cleanProfileEntryText(item.password, 2048, { trim: false });
            const totp = item.totp === PROFILE_SECRET_MASK
                ? ''
                : cleanProfileEntryText(item.totp, 2048);
            const rt = item.rt === PROFILE_SECRET_MASK
                ? ''
                : cleanProfileEntryText(item.rt, 16384);
            if (!email && !password && !totp && !rt) continue;
            const id = allocEntryId(item.id || (i === 0 ? 'acct-1' : `acct-${i + 1}`), normalized.length);
            normalized.push({ id, platform, email, password, totp, rt });
        }
        if (normalized.length > 0) {
            return normalized;
        }
    }

    const legacyEmail = cleanProfileEntryText(profile.account_email, 320);
    const legacyPassword = profile.account_password === PROFILE_SECRET_MASK
        ? ''
        : cleanProfileEntryText(profile.account_password, 2048, { trim: false });
    const legacyTotp = profile.account_totp === PROFILE_SECRET_MASK
        ? ''
        : cleanProfileEntryText(profile.account_totp, 2048);
    const legacyRt = profile.account_rt === PROFILE_SECRET_MASK
        ? ''
        : cleanProfileEntryText(profile.account_rt, 16384);
    if (legacyEmail || legacyPassword || legacyTotp || legacyRt) {
        return [{
            id: 'primary',
            platform: '',
            email: legacyEmail,
            password: legacyPassword,
            totp: legacyTotp,
            rt: legacyRt
        }];
    }
    return [];
}

function matchExistingProfileAccountEntry(existingEntries, rawId, idx) {
    if (!Array.isArray(existingEntries) || existingEntries.length === 0) return null;
    const cleanId = cleanProfileEntryText(rawId, 64);
    if (cleanId) {
        const direct = existingEntries.find((e) => e.id === cleanId);
        if (direct) return direct;
        if (cleanId === 'primary' && existingEntries[0]) return existingEntries[0];
    }
    if (idx === 0 && existingEntries.length === 1 && existingEntries[0].id === 'primary') {
        return existingEntries[0];
    }
    return null;
}

function stripProfileBundleSecrets(profileObj) {
    if (!profileObj || typeof profileObj !== 'object') return profileObj;
    const next = {
        ...profileObj,
        account_password: '',
        account_totp: '',
        account_rt: ''
    };
    if (Array.isArray(profileObj.account_entries)) {
        next.account_entries = profileObj.account_entries.map((entry) => (
            entry && typeof entry === 'object' && !Array.isArray(entry)
                ? { ...entry, password: '', totp: '', rt: '' }
                : entry
        ));
    }
    return next;
}

function mergeSyncPushProfileCredentials(incomingProfile, existingProfile, { canEditProfile = true, canRevealSecrets = true } = {}) {
    const incoming = (incomingProfile && typeof incomingProfile === 'object') ? incomingProfile : {};
    if (!existingProfile) {
        const baseEntries = extractProfileAccountEntries(incoming);
        const finalEntries = canRevealSecrets
            ? baseEntries
            : baseEntries
                .map((e) => ({ ...e, password: '', totp: '', rt: '' }))
                .filter((e) => Boolean(e.email));
        const first = finalEntries[0] || null;
        return {
            account_email: first ? first.email : cleanProfileEntryText(incoming.account_email, 320),
            account_password: canRevealSecrets ? (first ? first.password : '') : '',
            account_totp: canRevealSecrets ? (first ? first.totp : '') : '',
            account_rt: canRevealSecrets ? (first ? first.rt : '') : '',
            account_entries: finalEntries
        };
    }

    const existingEntries = extractProfileAccountEntries(existingProfile);
    if (!canEditProfile) {
        const first = existingEntries[0] || null;
        return {
            account_email: existingProfile.account_email ?? (first ? first.email : ''),
            account_password: existingProfile.account_password ?? (first ? first.password : ''),
            account_totp: existingProfile.account_totp ?? (first ? first.totp : ''),
            account_rt: existingProfile.account_rt ?? (first ? first.rt : ''),
            account_entries: existingEntries
        };
    }

    if (Array.isArray(incoming.account_entries)) {
        const usedIds = new Set();
        const mergedEntries = [];
        const matchedExistingIds = new Set();
        for (let i = 0; i < Math.min(incoming.account_entries.length, PROFILE_MAX_ACCOUNT_ENTRIES); i += 1) {
            const rawItem = incoming.account_entries[i];
            if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) continue;
            const matched = matchExistingProfileAccountEntry(existingEntries, rawItem.id, i);
            if (matched) matchedExistingIds.add(matched.id);
            let id = cleanProfileEntryText(rawItem.id, 64) || matched?.id || `acct-${i + 1}`;
            if (usedIds.has(id)) id = `${id.slice(0, 56)}-${i + 1}`;
            usedIds.add(id);
            const platform = cleanProfileEntryText(rawItem.platform, 64);
            const email = cleanProfileEntryText(rawItem.email, 320);
            const rawPw = rawItem.password === PROFILE_SECRET_MASK ? '' : cleanProfileEntryText(rawItem.password, 2048, { trim: false });
            const rawTotp = rawItem.totp === PROFILE_SECRET_MASK ? '' : cleanProfileEntryText(rawItem.totp, 2048);
            const rawRt = rawItem.rt === PROFILE_SECRET_MASK ? '' : cleanProfileEntryText(rawItem.rt, 16384);
            const password = canRevealSecrets
                ? (rawItem.password === PROFILE_SECRET_MASK ? (matched?.password || '') : (rawPw || matched?.password || ''))
                : (matched?.password || '');
            const totp = canRevealSecrets
                ? (rawItem.totp === PROFILE_SECRET_MASK ? (matched?.totp || '') : (rawTotp || matched?.totp || ''))
                : (matched?.totp || '');
            const rt = canRevealSecrets
                ? (rawItem.rt === PROFILE_SECRET_MASK ? (matched?.rt || '') : (rawRt || matched?.rt || ''))
                : (matched?.rt || '');
            if (!email && !password && !totp && !rt) continue;
            mergedEntries.push({ id, platform, email, password, totp, rt });
        }
        if (!canRevealSecrets) {
            for (const oldEntry of existingEntries) {
                if (!matchedExistingIds.has(oldEntry.id) && (oldEntry.password || oldEntry.totp || oldEntry.rt)) {
                    let id = oldEntry.id;
                    if (usedIds.has(id)) id = `${id.slice(0, 56)}-keep`;
                    usedIds.add(id);
                    mergedEntries.push({ ...oldEntry, id });
                }
            }
        }
        const first = mergedEntries[0] || null;
        return {
            account_email: first ? first.email : '',
            account_password: first ? first.password : '',
            account_totp: first ? first.totp : '',
            account_rt: first ? first.rt : '',
            account_entries: mergedEntries
        };
    }

    const nextEmail = incoming.account_email !== undefined
        ? cleanProfileEntryText(incoming.account_email, 320)
        : (existingProfile.account_email ?? existingEntries[0]?.email ?? '');
    const inPw = incoming.account_password === PROFILE_SECRET_MASK ? '' : cleanProfileEntryText(incoming.account_password, 2048, { trim: false });
    const inTotp = incoming.account_totp === PROFILE_SECRET_MASK ? '' : cleanProfileEntryText(incoming.account_totp, 2048);
    const inRt = incoming.account_rt === PROFILE_SECRET_MASK ? '' : cleanProfileEntryText(incoming.account_rt, 16384);
    const prevPw = existingProfile.account_password ?? existingEntries[0]?.password ?? '';
    const prevTotp = existingProfile.account_totp ?? existingEntries[0]?.totp ?? '';
    const prevRt = existingProfile.account_rt ?? existingEntries[0]?.rt ?? '';
    const nextPassword = canRevealSecrets && inPw ? inPw : prevPw;
    const nextTotp = canRevealSecrets && inTotp ? inTotp : prevTotp;
    const nextRt = canRevealSecrets && inRt ? inRt : prevRt;

    const restEntries = existingEntries.slice(1);
    const mergedEntries = (nextEmail || nextPassword || nextTotp || nextRt)
        ? [{
            id: existingEntries[0]?.id || 'primary',
            platform: existingEntries[0]?.platform || '',
            email: nextEmail,
            password: nextPassword,
            totp: nextTotp,
            rt: nextRt
        }, ...restEntries]
        : restEntries;
    const first = mergedEntries[0] || null;
    return {
        account_email: first ? first.email : '',
        account_password: first ? first.password : '',
        account_totp: first ? first.totp : '',
        account_rt: first ? first.rt : '',
        account_entries: mergedEntries
    };
}

function decodeProfileBase32Seed(rawSeed) {
    if (typeof rawSeed !== 'string') return null;
    const stripped = rawSeed.replace(/\0/g, '').trim();
    if (!stripped) return null;
    const compact = stripped.replace(/[\s-]+/g, '').toUpperCase();
    if (!/^[A-Z2-7]+=*$/.test(compact)) return null;
    const cleanSecret = compact.replace(/=+$/, '');
    if (!cleanSecret) return null;
    let bits = '';
    for (const ch of cleanSecret) {
        const idx = TOTP_BASE32_ALPHABET.indexOf(ch);
        if (idx < 0) return null;
        bits += idx.toString(2).padStart(5, '0');
    }
    const bytes = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) {
        bytes.push(Number.parseInt(bits.slice(i, i + 8), 2));
    }
    if (bytes.length === 0) return null;
    return {
        cleanSecret,
        keyBuf: Buffer.from(bytes)
    };
}

export function parseAndValidateProfileTotp(rawInput, { labelFallback = '' } = {}) {
    if (typeof rawInput !== 'string') {
        return { ok: false, error: TOTP_INVALID_FORMAT_ERROR };
    }
    const trimmed = rawInput.replace(/\0/g, '').trim();
    if (!trimmed) {
        return {
            ok: true,
            empty: true,
            normalized: '',
            cleanSecret: '',
            otpauthUri: '',
            digits: 6,
            period: 30,
            algorithm: 'sha1',
            keyBuf: null
        };
    }
    if (/^otpauth:\/\//i.test(trimmed)) {
        let parsedUrl;
        try {
            parsedUrl = new URL(trimmed);
        } catch {
            return { ok: false, error: TOTP_INVALID_FORMAT_ERROR };
        }
        if (parsedUrl.protocol.toLowerCase() !== 'otpauth:' || parsedUrl.hostname.toLowerCase() !== 'totp') {
            return { ok: false, error: TOTP_INVALID_FORMAT_ERROR };
        }
        const rawSecretParam = parsedUrl.searchParams.get('secret') || '';
        const decoded = decodeProfileBase32Seed(rawSecretParam);
        if (!decoded) {
            return { ok: false, error: TOTP_INVALID_FORMAT_ERROR };
        }
        let digits = 6;
        if (parsedUrl.searchParams.has('digits')) {
            const rawDigits = String(parsedUrl.searchParams.get('digits') || '').trim();
            const parsedDigits = Number(rawDigits);
            if (!/^\d+$/.test(rawDigits) || !Number.isInteger(parsedDigits) || parsedDigits < 4 || parsedDigits > 10) {
                return { ok: false, error: TOTP_INVALID_FORMAT_ERROR };
            }
            digits = parsedDigits;
        }
        let period = 30;
        if (parsedUrl.searchParams.has('period')) {
            const rawPeriod = String(parsedUrl.searchParams.get('period') || '').trim();
            const parsedPeriod = Number(rawPeriod);
            if (!/^\d+$/.test(rawPeriod) || !Number.isInteger(parsedPeriod) || parsedPeriod < 1 || parsedPeriod > 300) {
                return { ok: false, error: TOTP_INVALID_FORMAT_ERROR };
            }
            period = parsedPeriod;
        }
        let algorithm = 'sha1';
        if (parsedUrl.searchParams.has('algorithm')) {
            const rawAlg = String(parsedUrl.searchParams.get('algorithm') || '').trim().toUpperCase().replace(/-/g, '');
            if (rawAlg === 'SHA1') algorithm = 'sha1';
            else if (rawAlg === 'SHA256') algorithm = 'sha256';
            else if (rawAlg === 'SHA512') algorithm = 'sha512';
            else return { ok: false, error: TOTP_INVALID_FORMAT_ERROR };
        }
        parsedUrl.searchParams.set('secret', decoded.cleanSecret);
        const normalizedUri = /\s/.test(trimmed) ? parsedUrl.toString() : trimmed;
        return {
            ok: true,
            empty: false,
            isUri: true,
            normalized: normalizedUri,
            cleanSecret: decoded.cleanSecret,
            otpauthUri: normalizedUri,
            digits,
            period,
            algorithm,
            keyBuf: decoded.keyBuf
        };
    }
    const decoded = decodeProfileBase32Seed(trimmed);
    if (!decoded) {
        return { ok: false, error: TOTP_INVALID_FORMAT_ERROR };
    }
    const label = String(labelFallback || 'Account').trim() || 'Account';
    const synthesizedUri = `otpauth://totp/${encodeURIComponent(label)}?secret=${decoded.cleanSecret}&issuer=Camoufox`;
    return {
        ok: true,
        empty: false,
        isUri: false,
        normalized: decoded.cleanSecret,
        cleanSecret: decoded.cleanSecret,
        otpauthUri: synthesizedUri,
        digits: 6,
        period: 30,
        algorithm: 'sha1',
        keyBuf: decoded.keyBuf
    };
}

export function computeRfc6238Totp(
    keyBuf,
    { digits = 6, period = 30, algorithm = 'sha1', nowMs = Date.now() } = {}
) {
    if (!Buffer.isBuffer(keyBuf) || keyBuf.length === 0) {
        throw new Error('Invalid TOTP key buffer');
    }
    const safePeriod = Math.max(1, Math.trunc(Number(period) || 30));
    const safeDigits = Math.max(4, Math.min(10, Math.trunc(Number(digits) || 6)));
    const safeAlg = ['sha1', 'sha256', 'sha512'].includes(String(algorithm || '').toLowerCase())
        ? String(algorithm).toLowerCase()
        : 'sha1';
    const epochSec = Math.floor(Number(nowMs) / 1000);
    const counter = Math.floor(epochSec / safePeriod);
    const totpSecondsRemaining = safePeriod - (((epochSec % safePeriod) + safePeriod) % safePeriod);

    const counterBuf = Buffer.alloc(8);
    counterBuf.writeBigUInt64BE(BigInt(counter));
    const hmac = crypto.createHmac(safeAlg, keyBuf).update(counterBuf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary =
        ((hmac[offset] & 0x7f) << 24) |
        ((hmac[offset + 1] & 0xff) << 16) |
        ((hmac[offset + 2] & 0xff) << 8) |
        (hmac[offset + 3] & 0xff);
    const code = String(binary % (10 ** safeDigits)).padStart(safeDigits, '0');
    return {
        code,
        totpSecondsRemaining,
        period: safePeriod,
        digits: safeDigits,
        algorithm: safeAlg
    };
}

function normalizePreferredOsHint(rawOs) {
    const norm = String(rawOs || '').trim().toLowerCase();
    if (norm === 'macos' || norm === 'mac' || norm === 'darwin') return 'macos';
    if (norm === 'windows' || norm === 'win' || norm === 'win32') return 'windows';
    if (norm === 'linux' || norm === 'lin') return 'linux';
    return null;
}

function inferPreferredOsFromUserAgent(rawUa) {
    const ua = String(rawUa || '');
    if (/Macintosh|Mac OS X/i.test(ua)) return 'macos';
    if (/Windows NT|Win64|WOW64/i.test(ua)) return 'windows';
    if (/\bLinux\b/i.test(ua) && !/Android/i.test(ua)) return 'linux';
    return null;
}

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.mjs': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.ico': 'image/x-icon',
    '.woff': 'font/woff',
    '.woff2': 'font/woff2',
    '.ttf': 'font/ttf',
    '.mp3': 'audio/mpeg',
    '.ogg': 'audio/ogg'
};

function parseClientIpHop(rawHop) {
    if (typeof rawHop !== 'string') return null;
    const token = rawHop.trim();
    if (!token || token.length > 80) return null;
    const direct = normalizeClientIp(token);
    if (direct) return direct;
    const bracketMatch = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(token);
    if (bracketMatch) {
        if (bracketMatch[2] !== undefined) {
            const p = Number(bracketMatch[2]);
            if (!Number.isInteger(p) || p < 1 || p > 65535) return null;
        }
        return normalizeClientIp(bracketMatch[1]);
    }
    const v4PortMatch = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(token);
    if (v4PortMatch) {
        const p = Number(v4PortMatch[2]);
        if (!Number.isInteger(p) || p < 1 || p > 65535) return null;
        return normalizeClientIp(v4PortMatch[1]);
    }
    return null;
}

function getClientIp(req, trustProxy = TRUST_PROXY) {
    if (trustProxy) {
        const rawXff = req.headers['x-forwarded-for'];
        const xffStr = Array.isArray(rawXff) ? rawXff.join(',') : String(rawXff || '');
        if (xffStr) {
            const parts = xffStr.split(',');
            const maxHops = Math.min(parts.length, 16);
            for (let i = 0; i < maxHops; i++) {
                const parsedHop = parseClientIpHop(parts[i]);
                if (parsedHop) return parsedHop.ip;
            }
        }
    }
    const sockRaw = req.socket?.remoteAddress || '';
    const parsedSock = normalizeClientIp(sockRaw);
    return parsedSock ? parsedSock.ip : 'unknown';
}

function decodeRouteParam(raw, label = '路径参数') {
    try {
        return decodeURIComponent(raw);
    } catch {
        throw Object.assign(new Error(`无效的${label}编码`), { status: 400, code: 'INVALID_URI_ENCODING' });
    }
}

function normalizeOrigin(rawOrigin) {
    if (!rawOrigin || typeof rawOrigin !== 'string') return null;
    const trimmed = rawOrigin.trim();
    if (!trimmed || trimmed.toLowerCase() === 'null') return null;
    try {
        const u = new URL(trimmed);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
        return u.origin.toLowerCase();
    } catch {
        return null;
    }
}

function isOriginAllowed(req, { requireOrigin = false, allowedOrigins = ALLOWED_ORIGINS } = {}) {
    const fetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
    if (fetchSite === 'cross-site') {
        return false;
    }
    const rawOrigin = req.headers.origin;
    if (rawOrigin === undefined || rawOrigin === '') {
        if (!requireOrigin) return true;
        // For WebSocket upgrades, browsers always send Origin; non-browser clients might omit it unless Sec-Fetch-Site says cross-site.
        // If Sec-Fetch-Mode/Sec-Fetch-Site indicates browser context without Origin, reject.
        if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') return false;
        return false;
    }
    const normalized = normalizeOrigin(rawOrigin);
    if (!normalized) return false;
    if (allowedOrigins && allowedOrigins.has(normalized)) return true;
    const hostHeader = String(req.headers.host || '').trim().toLowerCase();
    if (!hostHeader) return false;
    try {
        const parsedOrigin = new URL(normalized);
        return parsedOrigin.host.toLowerCase() === hostHeader;
    } catch {
        return false;
    }
}

function hasJsonContentType(req) {
    const ct = String(req.headers['content-type'] || '').trim().toLowerCase();
    return ct === 'application/json' || ct.startsWith('application/json;');
}

function hasBinaryUploadContentType(req) {
    const ct = String(req.headers['content-type'] || '').trim().toLowerCase();
    return ct === 'application/gzip'
        || ct.startsWith('application/gzip;')
        || ct === 'application/x-gzip'
        || ct.startsWith('application/x-gzip;')
        || ct === 'application/octet-stream'
        || ct.startsWith('application/octet-stream;')
        || hasJsonContentType(req);
}

function hasSyncStreamContentType(req) {
    const ct = String(req.headers['content-type'] || '').trim().toLowerCase();
    return ct === SYNC_STREAM_CONTENT_TYPE || ct.startsWith(`${SYNC_STREAM_CONTENT_TYPE};`);
}

function acceptsSyncStream(req) {
    const acceptHeader = String(req.headers.accept || '').toLowerCase();
    return acceptHeader
        .split(',')
        .some((part) => part.split(';')[0].trim() === SYNC_STREAM_CONTENT_TYPE);
}

function hasSyncBinaryContentType(req) {
    if (hasSyncStreamContentType(req)) return true;
    const ct = String(req.headers['content-type'] || '').trim().toLowerCase();
    return ct === SYNC_FRAME_CONTENT_TYPE
        || ct.startsWith(`${SYNC_FRAME_CONTENT_TYPE};`)
        || ct === 'application/octet-stream'
        || ct.startsWith('application/octet-stream;');
}

function detectSyncArchiveCodecMagic(buf) {
    if (!Buffer.isBuffer(buf) || buf.length < 2) return null;
    if (buf.length >= 4 && buf[0] === 0x28 && buf[1] === 0xb5 && buf[2] === 0x2f && buf[3] === 0xfd) {
        return 'tar.zst';
    }
    if (buf[0] === 0x1f && buf[1] === 0x8b) {
        return 'tar.gz';
    }
    return null;
}

const DEFAULT_BANDWIDTH_UP_MBPS = Math.max(1, Number(process.env.CAMOUFOX_BANDWIDTH_UP_MBPS) || 12);
const DEFAULT_BANDWIDTH_DOWN_MBPS = Math.max(1, Number(process.env.CAMOUFOX_BANDWIDTH_DOWN_MBPS) || 12);
const DEFAULT_BANDWIDTH_HIGH_WATERMARK = (() => {
    const raw = Number(process.env.CAMOUFOX_BANDWIDTH_HIGH_WATERMARK);
    if (Number.isFinite(raw) && raw > 0) {
        const frac = raw > 1 ? raw / 100 : raw;
        return Math.min(0.95, Math.max(0.4, frac));
    }
    return 0.80;
})();
const DEFAULT_BANDWIDTH_CRITICAL_WATERMARK = (() => {
    const raw = Number(process.env.CAMOUFOX_BANDWIDTH_CRITICAL_WATERMARK);
    if (Number.isFinite(raw) && raw > 0) {
        const frac = raw > 1 ? raw / 100 : raw;
        return Math.min(0.99, Math.max(DEFAULT_BANDWIDTH_HIGH_WATERMARK + 0.05, frac));
    }
    return Math.min(0.98, Math.max(0.92, DEFAULT_BANDWIDTH_HIGH_WATERMARK + 0.12));
})();
const WATERMARK_WINDOW_MS = 3_000;
const NIC_SAMPLE_MIN_INTERVAL_MS = 500;
const VIRTUAL_NIC_PREFIXES = ['lo', 'docker', 'veth', 'br-', 'virbr', 'tailscale', 'wg', 'tun', 'tap', 'cni', 'flannel', 'kube'];

/**
 * Pure watermark rate allocator for constrained VPS links (e.g. 12 Mbps up/down).
 * Always reserves >=20% headroom for control-plane API, auth, heartbeats, SSH and metadataOnly pulls.
 */
export function computeBandwidthWatermarkPolicy({
    upMbps = 12,
    downMbps = 12,
    txBps = 0,
    rxBps = 0,
    activeUploads = 0,
    activeDownloads = 0,
    activeStreams = 0,
    maxConcurrentUploads = 2,
    ewmaUploadMs = 0,
    highWatermark = DEFAULT_BANDWIDTH_HIGH_WATERMARK,
    criticalWatermark = DEFAULT_BANDWIDTH_CRITICAL_WATERMARK
} = {}) {
    const safeUpMbps = Math.max(1, Number(upMbps) || 12);
    const safeDownMbps = Math.max(1, Number(downMbps) || 12);
    const rawHigh = Number(highWatermark);
    const highWm = Number.isFinite(rawHigh) && rawHigh > 0
        ? Math.min(0.95, Math.max(0.4, rawHigh > 1 ? rawHigh / 100 : rawHigh))
        : 0.80;
    const rawCrit = Number(criticalWatermark);
    const critWm = Number.isFinite(rawCrit) && rawCrit > 0
        ? Math.min(0.99, Math.max(highWm + 0.05, rawCrit > 1 ? rawCrit / 100 : rawCrit))
        : Math.min(0.98, Math.max(0.92, highWm + 0.12));
    const upCapBps = Math.round((safeUpMbps * 1_000_000) / 8);
    const downCapBps = Math.round((safeDownMbps * 1_000_000) / 8);
    const curTx = Math.max(0, Number(txBps) || 0);
    const curRx = Math.max(0, Number(rxBps) || 0);
    const rxWatermark = downCapBps > 0 ? (curRx / downCapBps) : 0;
    const txWatermark = upCapBps > 0 ? (curTx / upCapBps) : 0;
    const watermark = Math.max(rxWatermark, txWatermark);

    const uploads = Math.max(0, Number(activeUploads) || 0);
    const downloads = Math.max(0, Number(activeDownloads) || 0);
    const streams = Math.max(0, Number(activeStreams) || 0);
    const maxUploads = Math.max(1, Number(maxConcurrentUploads) || 2);
    const avgMs = Math.max(0, Number(ewmaUploadMs) || 0);

    let level = 'idle';
    if (watermark >= critWm || uploads >= maxUploads + 1) {
        level = 'critical';
    } else if (
        watermark >= highWm ||
        uploads >= maxUploads ||
        downloads >= 3 ||
        streams >= 2 ||
        (avgMs > 120_000 && watermark >= 0.50 && uploads >= 1)
    ) {
        level = 'high';
    } else if (
        watermark >= 0.35 ||
        uploads >= 1 ||
        downloads >= 1 ||
        streams >= 1 ||
        (avgMs > 60_000 && watermark >= 0.25)
    ) {
        level = 'moderate';
    }

    // Per-direction dynamic ratios so a heavy upload doesn't starve downloads and vice versa,
    // while still respecting combined congestion when overall level is high/critical.
    const upRatio = level === 'critical'
        ? 0.12
        : (rxWatermark >= highWm || level === 'high'
            ? 0.22
            : (rxWatermark >= 0.35 || level === 'moderate' ? 0.42 : 0.65));
    const downRatio = level === 'critical'
        ? 0.20
        : (txWatermark >= highWm || level === 'high'
            ? 0.35
            : (txWatermark >= 0.35 || level === 'moderate' ? 0.55 : 0.75));

    const minUploadFloor = Math.min(Math.round(downCapBps * 0.10), 96 * 1024);
    const minDownloadFloor = Math.min(Math.round(upCapBps * 0.12), 128 * 1024);
    const recommendedUploadBps = Math.max(
        Math.max(32 * 1024, minUploadFloor),
        Math.round((downCapBps * upRatio) / Math.max(1, uploads))
    );
    const recommendedDownloadBps = Math.max(
        Math.max(48 * 1024, minDownloadFloor),
        Math.round((upCapBps * downRatio) / Math.max(1, downloads))
    );

    const busy = level === 'high' || level === 'critical';
    const recommendedDelayMs = level === 'critical'
        ? Math.min(15_000, 8_000 + uploads * 2_000 + streams * 1_500)
        : (level === 'high'
            ? Math.min(10_000, 4_500 + uploads * 1_500 + streams * 1_000)
            : (level === 'moderate'
                ? Math.min(4_000, 1_200 + uploads * 800 + streams * 600)
                : 0));

    return {
        level,
        busy,
        upMbps: safeUpMbps,
        downMbps: safeDownMbps,
        upCapBps,
        downCapBps,
        txBps: Math.round(curTx),
        rxBps: Math.round(curRx),
        txWatermarkPct: Math.round(txWatermark * 1000) / 10,
        rxWatermarkPct: Math.round(rxWatermark * 1000) / 10,
        watermarkPct: Math.round(watermark * 1000) / 10,
        highWatermarkPct: Math.round(highWm * 1000) / 10,
        criticalWatermarkPct: Math.round(critWm * 1000) / 10,
        recommendedUploadBps,
        recommendedDownloadBps,
        recommendedDelayMs
    };
}

function readLinuxHostNicTotals() {
    if (process.platform !== 'linux') return null;
    try {
        const text = fs.readFileSync('/proc/net/dev', 'utf8');
        let rxTotal = 0;
        let txTotal = 0;
        let matched = 0;
        for (const rawLine of text.split('\n')) {
            const colonIdx = rawLine.indexOf(':');
            if (colonIdx <= 0) continue;
            const iface = rawLine.slice(0, colonIdx).trim();
            if (!iface) continue;
            if (VIRTUAL_NIC_PREFIXES.some((p) => iface === p || iface.startsWith(p))) continue;
            const fields = rawLine.slice(colonIdx + 1).trim().split(/\s+/);
            if (fields.length < 9) continue;
            const rx = Number(fields[0]);
            const tx = Number(fields[8]);
            if (Number.isFinite(rx) && Number.isFinite(tx)) {
                rxTotal += rx;
                txTotal += tx;
                matched += 1;
            }
        }
        return matched > 0 ? { rxTotal, txTotal, at: Date.now() } : null;
    } catch {
        return null;
    }
}

function createAdaptiveRateThrottleTransform({ getRateBps, onBytes, chunkSize = 32 * 1024 } = {}) {
    let windowStartMs = Date.now();
    let windowBytes = 0;
    let delayTimer = null;

    const tr = new Transform({
        transform(chunk, _encoding, callback) {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            if (buf.length === 0) {
                callback();
                return;
            }
            let offset = 0;
            const pump = () => {
                if (tr.destroyed) {
                    callback();
                    return;
                }
                const slice = buf.length - offset <= chunkSize
                    ? buf.subarray(offset)
                    : buf.subarray(offset, offset + chunkSize);
                offset += slice.length;
                if (typeof onBytes === 'function') {
                    try { onBytes(slice.length); } catch {}
                }
                tr.push(slice);

                const rateBps = typeof getRateBps === 'function' ? Number(getRateBps()) : 0;
                const now = Date.now();
                if (now - windowStartMs > 2000) {
                    windowStartMs = now;
                    windowBytes = 0;
                }
                windowBytes += slice.length;
                let waitMs = 0;
                if (Number.isFinite(rateBps) && rateBps > 0) {
                    const expectedMs = (windowBytes * 1000) / rateBps;
                    const elapsedMs = now - windowStartMs;
                    waitMs = Math.min(1000, Math.max(0, Math.round(expectedMs - elapsedMs)));
                }

                const next = () => {
                    if (offset < buf.length) pump();
                    else callback();
                };
                if (waitMs >= 10) {
                    delayTimer = setTimeout(() => {
                        delayTimer = null;
                        next();
                    }, waitMs);
                    delayTimer.unref?.();
                } else {
                    next();
                }
            };
            pump();
        },
        destroy(err, callback) {
            if (delayTimer) {
                clearTimeout(delayTimer);
                delayTimer = null;
            }
            callback(err);
        }
    });
    return tr;
}

async function sendPacedBuffer(res, buf, { getRateBps, onBytes, chunkSize = 32 * 1024 } = {}) {
    if (!Buffer.isBuffer(buf) || buf.length === 0) {
        res.end();
        return;
    }
    const initialRate = typeof getRateBps === 'function' ? Number(getRateBps()) : 0;
    if (buf.length <= chunkSize || !Number.isFinite(initialRate) || initialRate <= 0) {
        if (typeof onBytes === 'function') {
            try { onBytes(buf.length); } catch {}
        }
        res.end(buf);
        return;
    }
    let windowStartMs = Date.now();
    let windowBytes = 0;
    for (let offset = 0; offset < buf.length; offset += chunkSize) {
        if (res.destroyed || res.writableEnded) return;
        const slice = buf.subarray(offset, Math.min(buf.length, offset + chunkSize));
        if (typeof onBytes === 'function') {
            try { onBytes(slice.length); } catch {}
        }
        const ok = res.write(slice);
        if (!ok && !res.destroyed) {
            await new Promise((resolve) => {
                const done = () => {
                    res.removeListener('drain', done);
                    res.removeListener('close', done);
                    res.removeListener('error', done);
                    resolve();
                };
                res.once('drain', done);
                res.once('close', done);
                res.once('error', done);
            });
        }
        if (res.destroyed || res.writableEnded) return;
        const rateBps = typeof getRateBps === 'function' ? Number(getRateBps()) : initialRate;
        const now = Date.now();
        if (now - windowStartMs > 2000) {
            windowStartMs = now;
            windowBytes = 0;
        }
        windowBytes += slice.length;
        if (Number.isFinite(rateBps) && rateBps > 0 && offset + slice.length < buf.length) {
            const expectedMs = (windowBytes * 1000) / rateBps;
            const elapsedMs = now - windowStartMs;
            const waitMs = Math.min(1000, Math.max(0, Math.round(expectedMs - elapsedMs)));
            if (waitMs >= 10) {
                await new Promise((r) => setTimeout(r, waitMs));
            }
        }
    }
    if (!res.destroyed && !res.writableEnded) {
        res.end();
    }
}

function readRawBody(req, maxBytes = DEFAULT_MAX_ARCHIVE_BYTES, { getRateBps = null, onBytes = null } = {}) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        let settled = false;
        let windowStartMs = Date.now();
        let windowBytes = 0;
        let resumeTimer = null;

        const clearResume = () => {
            if (resumeTimer) {
                clearTimeout(resumeTimer);
                resumeTimer = null;
            }
        };

        req.on('data', (chunk) => {
            if (settled) return;
            total += chunk.length;
            if (typeof onBytes === 'function') {
                try { onBytes(chunk.length); } catch {}
            }
            if (total > maxBytes) {
                settled = true;
                clearResume();
                reject(Object.assign(new Error(`上传内容超过最大限制 (${Math.round(maxBytes / (1024 * 1024))} MB)`), { status: 413 }));
                req.destroy();
                return;
            }
            chunks.push(chunk);

            if (typeof getRateBps === 'function' && total > 32 * 1024) {
                const rateBps = Number(getRateBps());
                const now = Date.now();
                if (now - windowStartMs > 2000) {
                    windowStartMs = now;
                    windowBytes = 0;
                }
                windowBytes += chunk.length;
                if (Number.isFinite(rateBps) && rateBps > 0) {
                    const expectedMs = (windowBytes * 1000) / rateBps;
                    const elapsedMs = now - windowStartMs;
                    const waitMs = Math.min(1000, Math.max(0, Math.round(expectedMs - elapsedMs)));
                    if (waitMs >= 15 && !resumeTimer) {
                        req.pause();
                        resumeTimer = setTimeout(() => {
                            resumeTimer = null;
                            if (!settled && !req.destroyed) req.resume();
                        }, waitMs);
                        resumeTimer.unref?.();
                    }
                }
            }
        });
        req.on('end', () => {
            if (settled) return;
            settled = true;
            clearResume();
            resolve(Buffer.concat(chunks));
        });
        req.on('close', () => {
            clearResume();
        });
        req.on('error', (err) => {
            if (settled) return;
            settled = true;
            clearResume();
            reject(err);
        });
    });
}

function streamRequestToTempFile(req, maxBytes, destDir) {
    return new Promise((resolve, reject) => {
        fs.mkdirSync(destDir, { recursive: true });
        const tmpPath = path.join(destDir, `.upload-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.tmp`);
        const out = fs.createWriteStream(tmpPath, { mode: 0o600 });
        const hash = crypto.createHash('sha256');
        let total = 0;
        let settled = false;

        const fail = (err) => {
            if (settled) return;
            settled = true;
            try { out.destroy(); } catch {}
            try { fs.rmSync(tmpPath, { force: true }); } catch {}
            reject(err);
        };

        out.on('error', fail);
        req.on('error', fail);
        req.on('aborted', () => fail(Object.assign(new Error('上传连接中断'), { status: 499 })));

        req.on('data', (chunk) => {
            if (settled) return;
            total += chunk.length;
            if (total > maxBytes) {
                req.pause();
                fail(Object.assign(new Error('上传文件超过最大限制'), { status: 413, code: 'PAYLOAD_TOO_LARGE' }));
                req.destroy();
                return;
            }
            hash.update(chunk);
            if (!out.write(chunk)) {
                req.pause();
                out.once('drain', () => {
                    if (!settled) req.resume();
                });
            }
        });

        req.on('end', () => {
            if (settled) return;
            out.end(() => {
                if (settled) return;
                settled = true;
                resolve({
                    filePath: tmpPath,
                    size: total,
                    sha256: hash.digest('hex')
                });
            });
        });
    });
}

function parseBoolFlag(raw, defaultValue = false) {
    if (raw === undefined || raw === null || raw === '') return defaultValue;
    const s = String(raw).trim().toLowerCase();
    if (s === '1' || s === 'true' || s === 'yes') return true;
    if (s === '0' || s === 'false' || s === 'no') return false;
    return defaultValue;
}

function parseSemverParts(version) {
    const m = String(version || '').trim().replace(/^v/i, '').match(/^(\d+)\.(\d+)\.(\d+)/);
    return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function compareSemverVersions(a, b) {
    const pa = parseSemverParts(a);
    const pb = parseSemverParts(b);
    if (!pa || !pb) return 1; // Unknown version is never treated as legacy-compatible.
    for (let i = 0; i < 3; i++) {
        if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
    }
    return 0;
}

// One-time upgrade bridge for apps <= 1.1.60, whose updater has no session
// credentials. Off by default; enabled on a server only during fleet rollout,
// and only for releases at or below CAMOUFOX_LEGACY_UPDATER_MAX_VERSION.
function isLegacyUpdaterBootstrapEnabled() {
    if (!parseBoolFlag(process.env.CAMOUFOX_LEGACY_UPDATER_BOOTSTRAP, false)) return false;
    const untilRaw = String(process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL || '').trim();
    if (untilRaw) {
        const untilMs = /^\d+$/.test(untilRaw) ? Number(untilRaw) : Date.parse(untilRaw);
        // Malformed expiry fails closed: never keep the compatibility bridge open by mistake.
        if (!Number.isFinite(untilMs)) return false;
        if (Date.now() >= untilMs) return false;
    }
    return true;
}

function isLegacyUpdaterVersionAllowed(version) {
    if (!isLegacyUpdaterBootstrapEnabled()) return false;
    if (!parseSemverParts(version)) return false;
    const maxVersion = String(process.env.CAMOUFOX_LEGACY_UPDATER_MAX_VERSION || '1.1.62').trim();
    return compareSemverVersions(version, maxVersion) <= 0;
}

// Studio (admin edition) is also installed on member machines that use the
// 用户端 console. Role checks govern server-side admin actions, not the right of
// an authenticated member to update the Studio app they already run.
// Off by default; enable on a server to roll Studio updates out to members.
function isMemberStudioReleaseEnabled() {
    return parseBoolFlag(process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE, false);
}

function parseCookies(req) {
    const out = {};
    const header = String(req.headers.cookie || '');
    for (const part of header.split(';')) {
        const idx = part.indexOf('=');
        if (idx <= 0) continue;
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        try {
            out[k] = decodeURIComponent(v);
        } catch {
            out[k] = v;
        }
    }
    return out;
}

function extractSessionToken(req) {
    const auth = String(req.headers.authorization || '').trim();
    const bearer = /^Bearer\s+(.+)$/i.exec(auth)?.[1]?.trim();
    if (bearer) return bearer;
    const cookies = parseCookies(req);
    return cookies.cfx_cloud_token || '';
}

function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        let settled = false;
        req.on('data', (chunk) => {
            if (settled) return;
            total += chunk.length;
            if (total > maxBytes) {
                settled = true;
                reject(Object.assign(new Error('请求体过大'), { status: 413 }));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            if (settled) return;
            settled = true;
            try {
                const raw = Buffer.concat(chunks).toString('utf8');
                resolve(raw ? JSON.parse(raw) : {});
            } catch {
                reject(Object.assign(new Error('无效的 JSON 请求体'), { status: 400 }));
            }
        });
        req.on('error', (err) => {
            if (settled) return;
            settled = true;
            reject(err);
        });
    });
}

function sendJson(res, status, payload, extraHeaders = {}) {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': String(Buffer.byteLength(body)),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'SAMEORIGIN',
        'Referrer-Policy': 'no-referrer',
        ...extraHeaders
    });
    res.end(body);
}

function serveStaticFile(req, res, baseDir, relPath, { csp = null, omitXFrameOptions = false, cacheControl = null } = {}) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
        sendJson(res, 405, { error: 'Method Not Allowed' });
        return;
    }
    const safeRel = String(relPath || '').replace(/^\/+/, '');
    const resolved = path.resolve(baseDir, safeRel);
    const rootResolved = path.resolve(baseDir);
    if (!resolved.startsWith(rootResolved + path.sep) && resolved !== rootResolved) {
        sendJson(res, 403, { error: 'Forbidden' });
        return;
    }
    let stat;
    try {
        stat = fs.statSync(resolved);
    } catch {
        sendJson(res, 404, { error: 'Not found' });
        return;
    }
    if (stat.isDirectory()) {
        sendJson(res, 404, { error: 'Not found' });
        return;
    }
    const ext = path.extname(resolved).toLowerCase();
    const headers = {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Content-Length': String(stat.size),
        'Cache-Control': cacheControl || ((ext === '.html' || ext === '.mjs') ? 'no-cache' : 'public, max-age=3600'),
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer'
    };
    if (!omitXFrameOptions) {
        headers['X-Frame-Options'] = 'SAMEORIGIN';
    }
    if (ext === '.html') {
        headers['Content-Security-Policy'] = csp || (path.basename(resolved) === 'viewer.html' ? VIEWER_HTML_CSP : HTML_CSP);
    }
    res.writeHead(200, headers);
    if (req.method === 'HEAD') {
        res.end();
        return;
    }
    const stream = fs.createReadStream(resolved);
    pipeline(stream, res, (err) => {
        if (err && !res.destroyed) {
            try { res.destroy(); } catch {}
        }
    });
}

// In-memory login brute-force limiter (per IP + username AND per username) with bounded size & TTL sweep
const loginAttempts = new Map();
function pruneLoginAttempts(now = Date.now()) {
    for (const [k, rec] of loginAttempts.entries()) {
        const expiredLock = !rec.lockedUntil || now >= rec.lockedUntil;
        if (expiredLock && now - rec.windowStart > LOGIN_WINDOW_MS) {
            loginAttempts.delete(k);
        }
    }
    if (loginAttempts.size > LOGIN_MAX_MAP_KEYS) {
        const overflow = loginAttempts.size - LOGIN_MAX_MAP_KEYS;
        let removed = 0;
        for (const k of loginAttempts.keys()) {
            loginAttempts.delete(k);
            removed += 1;
            if (removed >= overflow) break;
        }
    }
}
function checkLoginRateLimit(key) {
    const now = Date.now();
    const rec = loginAttempts.get(key);
    if (!rec) return { ok: true };
    if (rec.lockedUntil && now < rec.lockedUntil) {
        return { ok: false, retryAfterSec: Math.ceil((rec.lockedUntil - now) / 1000) };
    }
    if (now - rec.windowStart > LOGIN_WINDOW_MS) {
        loginAttempts.delete(key);
    }
    return { ok: true };
}
function recordLoginFailure(key, maxFailures = 8) {
    const now = Date.now();
    if (loginAttempts.size >= LOGIN_MAX_MAP_KEYS) {
        pruneLoginAttempts(now);
    }
    const rec = loginAttempts.get(key) || { count: 0, windowStart: now, lockedUntil: 0 };
    if (now - rec.windowStart > LOGIN_WINDOW_MS) {
        rec.count = 0;
        rec.windowStart = now;
    }
    rec.count += 1;
    if (rec.count >= maxFailures) {
        rec.lockedUntil = now + LOGIN_WINDOW_MS;
    }
    loginAttempts.set(key, rec);
}
function clearLoginFailure(key) {
    loginAttempts.delete(key);
}

function redactProfileForUser(profile, perms, activeSession, { redactProxy = true, localLease = null, allowRawSecretReveal = true } = {}) {
    const canReveal = Boolean(allowRawSecretReveal) && perms.includes('reveal_secrets');
    const entries = extractProfileAccountEntries(profile);
    const firstEntry = entries[0] || null;
    const rawAccountEmail = profile.account_email || (firstEntry ? firstEntry.email : '') || '';
    const rawAccountPassword = profile.account_password || (firstEntry ? firstEntry.password : '') || '';
    const rawAccountTotp = profile.account_totp || (firstEntry ? firstEntry.totp : '') || '';
    const rawAccountRt = profile.account_rt || (firstEntry ? firstEntry.rt : '') || '';
    const hasPassword = Boolean(rawAccountPassword || entries.some((e) => Boolean(e.password)));
    const hasTotp = Boolean(rawAccountTotp || entries.some((e) => Boolean(e.totp)));
    const hasRt = Boolean(rawAccountRt || entries.some((e) => Boolean(e.rt)));

    const copy = {
        ...profile,
        account_email: rawAccountEmail,
        account_password: rawAccountPassword,
        account_totp: rawAccountTotp,
        account_rt: rawAccountRt,
        has_password: hasPassword,
        has_totp: hasTotp,
        has_rt: hasRt,
        account_entries: entries.map((e) => ({
            id: e.id,
            platform: e.platform,
            email: e.email,
            has_password: Boolean(e.password),
            has_totp: Boolean(e.totp),
            has_rt: Boolean(e.rt),
            password: canReveal ? (e.password || '') : (e.password ? PROFILE_SECRET_MASK : ''),
            totp: canReveal ? (e.totp || '') : (e.totp ? PROFILE_SECRET_MASK : ''),
            rt: canReveal ? (e.rt || '') : (e.rt ? PROFILE_SECRET_MASK : '')
        })),
        permissions: perms,
        allow_no_proxy: false,
        cloud_session: activeSession
            ? {
                active: true,
                user_id: activeSession.userId,
                username: activeSession.username,
                started_at: activeSession.startedAt,
                viewers: activeSession.wsClients.size
            }
            : null,
        local_session: localLease
            ? {
                active: true,
                user_id: localLease.userId,
                username: localLease.username,
                machine_name: localLease.machineName || null,
                acquired_at: localLease.acquiredAt,
                last_heartbeat_at: localLease.lastHeartbeatAt
            }
            : null
    };
    if (!canReveal) {
        copy.account_password = copy.account_password ? PROFILE_SECRET_MASK : '';
        copy.account_totp = copy.account_totp ? PROFILE_SECRET_MASK : '';
        copy.account_rt = copy.account_rt ? PROFILE_SECRET_MASK : '';
        if ((redactProxy || !allowRawSecretReveal) && copy.proxy && typeof copy.proxy === 'object') {
            copy.proxy = {
                ...copy.proxy,
                ...(copy.proxy.username !== undefined ? { username: '' } : {}),
                ...(copy.proxy.password !== undefined ? { password: '' } : {}),
                display: copy.proxy.host && copy.proxy.port
                    ? `${copy.proxy.kind || 'socks5'}://${copy.proxy.host}:${copy.proxy.port}`
                    : (copy.proxy.display || '')
            };
        }
    }
    return copy;
}

function formatSyncProxyLabel(px) {
    if (!px || typeof px !== 'object') return null;
    const host = String(px.host || '').trim();
    const port = px.port;
    if (host && port !== undefined && port !== null && port !== '') {
        const kind = String(px.kind || 'socks5').trim() || 'socks5';
        return `${kind}://${host}:${port}`;
    }
    return px.name ? String(px.name) : null;
}

function hasAccountVaultEnvConfig() {
    const pgUrl = String(process.env.CAMOUFOX_VAULT_PG_URL || '').trim();
    const pgSocket = String(process.env.CAMOUFOX_VAULT_PG_SOCKET || '').trim();
    const keyFile = String(process.env.CAMOUFOX_VAULT_KEY_FILE || '').trim();
    const blobDir = String(process.env.CAMOUFOX_VAULT_BLOB_DIR || '').trim();
    return Boolean((pgUrl || pgSocket) && keyFile && blobDir);
}

async function initAccountVaultFromEnv() {
    if (!hasAccountVaultEnvConfig()) return null;
    const pgUrl = String(process.env.CAMOUFOX_VAULT_PG_URL || '').trim();
    const pgSocketDir = String(process.env.CAMOUFOX_VAULT_PG_SOCKET || '').trim();
    const keyFile = String(process.env.CAMOUFOX_VAULT_KEY_FILE || '').trim();
    const blobDir = String(process.env.CAMOUFOX_VAULT_BLOB_DIR || '').trim();
    const [
        { createVaultPgPool },
        { loadKekRing },
        { createAccountVaultBlobStore },
        { createAccountVaultStore }
    ] = await Promise.all([
        import('./account-vault-pg.mjs'),
        import('./account-vault-crypto.mjs'),
        import('./account-vault-blobs.mjs'),
        import('./account-vault-store.mjs')
    ]);
    const kekRing = loadKekRing(keyFile);
    const blobStore = createAccountVaultBlobStore({ blobDir });
    const db = createVaultPgPool({
        pgUrl: pgUrl || undefined,
        pgSocketDir: pgSocketDir || undefined,
        pgPort: process.env.CAMOUFOX_VAULT_PG_PORT ? Number(process.env.CAMOUFOX_VAULT_PG_PORT) : undefined,
        pgDatabase: process.env.CAMOUFOX_VAULT_PG_DB || process.env.CAMOUFOX_VAULT_PG_DATABASE || undefined,
        pgUser: process.env.CAMOUFOX_VAULT_PG_USER || undefined,
        pgPassword: process.env.CAMOUFOX_VAULT_PG_PASSWORD || undefined
    });
    const envPolicy = resolveGatewayExecutionPolicy();
    const store = createAccountVaultStore({
        db,
        kekRing,
        blobStore,
        defaultExecutionPolicy: envPolicy,
        defaultTenantId: resolveGatewayTenantId(),
        defaultProductId: resolveGatewayProductId(),
        defaultIncludeRevealCredentials: envPolicy !== 'cloud_only' && resolveGatewayAllowRawSecretReveal(undefined, envPolicy)
    });
    try {
        await store.runMigrations();
    } catch (err) {
        try { await db.close(); } catch {}
        throw err;
    }
    return { db, store };
}

const VALID_GATEWAY_EXECUTION_POLICIES = new Set(['cloud_only', 'local_sync', 'hybrid']);
const VALID_GATEWAY_MODES = new Set(['internal_knock', 'public_baas']);

function resolveGatewayMode(explicitMode) {
    const raw = explicitMode !== undefined && explicitMode !== null
        ? String(explicitMode).trim()
        : String(process.env.CLOUD_MODE || '').trim();
    if (!raw) return 'internal_knock';
    const normalized = raw.toLowerCase();
    if (!VALID_GATEWAY_MODES.has(normalized)) {
        throw new Error(`Invalid CLOUD_MODE: "${raw}" (expected internal_knock | public_baas)`);
    }
    return normalized;
}

function resolveGatewayExecutionPolicy(explicitPolicy) {
    const raw = explicitPolicy !== undefined && explicitPolicy !== null
        ? String(explicitPolicy).trim()
        : String(process.env.CLOUD_EXECUTION_POLICY || '').trim();
    if (!raw) return 'hybrid';
    const normalized = raw.toLowerCase();
    if (!VALID_GATEWAY_EXECUTION_POLICIES.has(normalized)) {
        throw new Error(`Invalid CLOUD_EXECUTION_POLICY: "${raw}" (expected cloud_only | local_sync | hybrid)`);
    }
    return normalized;
}

function resolveGatewayProductId(explicitProductId) {
    const raw = explicitProductId !== undefined && explicitProductId !== null
        ? String(explicitProductId).trim()
        : String(process.env.CLOUD_PRODUCT_ID || '').trim();
    return raw || 'platform-studio';
}

function resolveGatewayTenantId(explicitTenantId) {
    const raw = explicitTenantId !== undefined && explicitTenantId !== null
        ? String(explicitTenantId).trim()
        : String(process.env.CLOUD_TENANT_ID || '').trim();
    return raw || 'default';
}

function resolveGatewayAllowRawSecretReveal(explicitFlag, gatewayPolicy) {
    if (explicitFlag !== undefined && explicitFlag !== null && explicitFlag !== '') {
        if (typeof explicitFlag === 'boolean') return explicitFlag;
        return parseBoolFlag(explicitFlag, false);
    }
    const envRaw = process.env.CLOUD_ALLOW_RAW_SECRET_REVEAL;
    if (envRaw !== undefined && String(envRaw).trim() !== '') {
        return parseBoolFlag(envRaw, false);
    }
    return gatewayPolicy !== 'cloud_only';
}

export function createCloudGateway({
    dbPath = DB_PATH,
    credentialsFile = CREDENTIALS_FILE,
    backendUrl = BACKEND_URL,
    backendRpc = null,
    streamManager = null,
    updater: injectedUpdater = null,
    appRoot = path.resolve(__dirname, '..'),
    dataDir = null,
    useTls = Boolean(TLS_CERT_PATH && TLS_KEY_PATH && fs.existsSync(TLS_CERT_PATH) && fs.existsSync(TLS_KEY_PATH)),
    tlsCertPath = TLS_CERT_PATH,
    tlsKeyPath = TLS_KEY_PATH,
    novncDir = NOVNC_DIR,
    disableDirectEgress = DISABLE_DIRECT_EGRESS,
    trustProxy = TRUST_PROXY,
    internalToken = STUDIO_INTERNAL_TOKEN,
    allowedOrigins = ALLOWED_ORIGINS,
    telemetryDuplexOptions = null,
    bandwidthUpMbps = DEFAULT_BANDWIDTH_UP_MBPS,
    bandwidthDownMbps = DEFAULT_BANDWIDTH_DOWN_MBPS,
    bandwidthHighWatermark = DEFAULT_BANDWIDTH_HIGH_WATERMARK,
    bandwidthCriticalWatermark = DEFAULT_BANDWIDTH_CRITICAL_WATERMARK,
    enableHostNicMeter = true,
    accountVaultStore = null,
    vaultStreamRunner = null,
    probeProxyImpl = null,
    rotateProxyImpl = null,
    probeAntigravityImpl = null,
    resolveAccountExitProxyImpl = null,
    autoRefreshAntigravityOnSync = true,
    allowPrivateProxyHosts = false,
    onIpBlacklistChange = null,
    knockConfigPath = process.env.CLOUD_KNOCK_CONFIG || '',
    enableUpdateServer = false,
    mode = undefined,
    executionPolicy = undefined,
    productId = undefined,
    tenantId = undefined,
    allowRawSecretReveal = undefined,
    allowedFrameAncestors = process.env.CLOUD_ALLOWED_FRAME_ANCESTORS || '',
    webDistDir = process.env.CLOUD_WEB_DIST_DIR || '',
    s2sTokens = process.env.CLOUD_S2S_TOKENS_JSON || null,
    enableCloudBaasApi = undefined,
    cloudBaasOptions = null,
    cloudPlugins = null,
    pluginDirs = null,
    disabledExtensions = undefined,
    tunnelsRegistryPath = undefined
} = {}) {
    const gatewayMode = resolveGatewayMode(mode);
    const isPublicBaasMode = gatewayMode === 'public_baas';
    const gatewayExecutionPolicy = isPublicBaasMode ? 'cloud_only' : resolveGatewayExecutionPolicy(executionPolicy);
    const gatewayProductId = resolveGatewayProductId(productId);
    const gatewayTenantId = resolveGatewayTenantId(tenantId);
    const effectiveAllowRawSecretReveal = isPublicBaasMode
        ? false
        : resolveGatewayAllowRawSecretReveal(allowRawSecretReveal, gatewayExecutionPolicy);
    const effectiveEnableUpdateServer = isPublicBaasMode ? false : enableUpdateServer;
    const gatewayCloudMode = (isPublicBaasMode || gatewayExecutionPolicy === 'cloud_only') ? 'public_baas' : 'internal_knock';
    const globalFrameAncestors = parseGatewayFrameAncestors(allowedFrameAncestors);
    const resolvedPublicWebDistDir = (() => {
        if (webDistDir && fs.existsSync(path.resolve(webDistDir))) {
            return path.resolve(webDistDir);
        }
        const bundledApp = path.join(__dirname, 'public-app');
        if (fs.existsSync(bundledApp)) return bundledApp;
        return null;
    })();
    const effectiveDataDir = dataDir ? path.resolve(dataDir) : path.dirname(path.resolve(dbPath));
    const hasPersistentCloudDataDir = Boolean(dataDir || (dbPath && String(dbPath) !== ':memory:'));
    const usedDisplays = new Set();
    const cloudBaasSessions = (
        cloudBaasSessionsModule
        && typeof cloudBaasSessionsModule.createCloudBaasSessionManager === 'function'
        && (isPublicBaasMode || enableCloudBaasApi === true || Boolean(s2sTokens) || Boolean(cloudBaasOptions))
    )
        ? cloudBaasSessionsModule.createCloudBaasSessionManager({
            productId: gatewayProductId,
            tenantId: gatewayTenantId,
            s2sTokens,
            usedDisplays,
            ...(hasPersistentCloudDataDir ? { dataDir: effectiveDataDir } : {}),
            allowedFrameAncestors: globalFrameAncestors,
            trustProxy,
            ...(cloudBaasOptions && typeof cloudBaasOptions === 'object' ? cloudBaasOptions : {})
        })
        : null;
    const disabledExtensionSet = parseDisabledExtensionsSet(disabledExtensions);
    const loadedPluginsMap = new Map();
    const pluginCapabilities = new Map();
    const pluginRoutes = [];

    const pluginRouter = {
        add(method, pathOrRegex, handler, meta = {}) {
            const cleanMethod = String(method || 'GET').trim().toUpperCase();
            if (typeof handler !== 'function') return;
            pluginRoutes.push({
                method: cleanMethod,
                pathOrRegex,
                handler,
                pluginId: meta.pluginId || null,
                mountPrefix: meta.mountPrefix || null,
                requireAuth: meta.requireAuth === true
            });
        }
    };

    const pluginCtx = {
        productId: gatewayProductId,
        tenantId: gatewayTenantId,
        executionPolicy: gatewayExecutionPolicy,
        cloudMode: gatewayCloudMode,
        sendJson,
        registerCapability(name, impl) {
            const key = String(name || '').trim();
            if (key && impl !== undefined && impl !== null) {
                pluginCapabilities.set(key, impl);
            }
        },
        getCapability(name) {
            return pluginCapabilities.get(String(name || '').trim()) || null;
        },
        registerPolicyHook(fn) {
            if (cloudBaasSessions && typeof cloudBaasSessions.addPolicyHook === 'function') {
                cloudBaasSessions.addPolicyHook(fn);
            }
        }
    };

    function registerCloudPlugin(plugin) {
        if (!plugin || typeof plugin !== 'object' || !plugin.id) return false;
        const pid = String(plugin.id).trim();
        const pidLower = pid.toLowerCase();
        if (!pid || disabledExtensionSet.has(pidLower) || loadedPluginsMap.has(pidLower)) {
            return false;
        }
        if (Array.isArray(plugin.allowedModes) && plugin.allowedModes.length > 0) {
            if (!plugin.allowedModes.includes(gatewayCloudMode)) {
                return false;
            }
        }
        loadedPluginsMap.set(pidLower, plugin);
        if (plugin.capabilities && typeof plugin.capabilities === 'object') {
            for (const [capName, capImpl] of Object.entries(plugin.capabilities)) {
                pluginCtx.registerCapability(capName, capImpl);
            }
        }
        if (typeof plugin.register === 'function') {
            const scopedRouter = {
                add(method, pathOrRegex, handler, meta = {}) {
                    pluginRouter.add(method, pathOrRegex, handler, {
                        ...meta,
                        pluginId: pid,
                        mountPrefix: plugin.mountPrefix || null
                    });
                }
            };
            plugin.register(pluginCtx, scopedRouter);
        }
        return true;
    }

    let customPluginsInitPromise = null;
    if (Array.isArray(cloudPlugins)) {
        for (const p of cloudPlugins) {
            registerCloudPlugin(p);
        }
    } else if (Array.isArray(pluginDirs)) {
        if (pluginDirs.length > 0) {
            customPluginsInitPromise = discoverCloudPluginsFromRoots(
                pluginDirs.map((d) => path.resolve(String(d))),
                { disabledSet: disabledExtensionSet }
            ).then((plugins) => {
                for (const p of plugins) registerCloudPlugin(p);
            }).catch(() => {});
        }
    } else {
        for (const p of DEFAULT_DISCOVERED_CLOUD_PLUGINS) {
            registerCloudPlugin(p);
        }
    }

    async function ensureCloudPluginsReady() {
        if (customPluginsInitPromise) {
            await customPluginsInitPromise;
            customPluginsInitPromise = null;
        }
    }

    function getAntigravityCapability() {
        return pluginCapabilities.get('antigravityEligibility') || null;
    }

    const cloudDb = createCloudDb(dbPath);
    const boot = cloudDb.bootstrapAdmin({ credentialsFile });
    const releaseUpdateKeyPath = path.join(effectiveDataDir, 'release-token.key');
    const releaseUpdateHmacKey = (() => {
        try {
            if (fs.existsSync(releaseUpdateKeyPath)) {
                const existing = fs.readFileSync(releaseUpdateKeyPath);
                if (existing.length >= 32) return existing.subarray(0, 32);
            }
            fs.mkdirSync(effectiveDataDir, { recursive: true });
            const generated = crypto.randomBytes(32);
            fs.writeFileSync(releaseUpdateKeyPath, generated, { mode: 0o600 });
            return generated;
        } catch {
            return crypto.randomBytes(32);
        }
    })();

    function signReleaseUpdateToken(userRow, { ttlMs = RELEASE_UPDATE_TOKEN_TTL_MS } = {}) {
        const maxTtlMs = 7 * 24 * 60 * 60 * 1000;
        const safeTtlMs = Math.min(maxTtlMs, Math.max(60_000, Number(ttlMs) || RELEASE_UPDATE_TOKEN_TTL_MS));
        const expiresAtMs = Date.now() + safeTtlMs;
        const payloadB64 = Buffer.from(JSON.stringify({
            scope: 'release-update',
            sub: String(userRow.id),
            tv: Number(userRow.token_version ?? userRow.tokenVersion ?? 1),
            exp: expiresAtMs
        }), 'utf8').toString('base64url');
        const sig = crypto
            .createHmac('sha256', releaseUpdateHmacKey)
            .update(`cfx_upd_v1.${payloadB64}`)
            .digest('base64url');
        return {
            token: `cfx_upd_v1.${payloadB64}.${sig}`,
            expiresAt: new Date(expiresAtMs).toISOString()
        };
    }

    function verifyReleaseUpdateToken(rawToken, clientIp) {
        if (typeof rawToken !== 'string' || !rawToken.startsWith('cfx_upd_v1.')) return null;
        const parts = rawToken.split('.');
        if (parts.length !== 3 || !parts[1] || !parts[2]) return null;
        const expectedSig = crypto
            .createHmac('sha256', releaseUpdateHmacKey)
            .update(`cfx_upd_v1.${parts[1]}`)
            .digest('base64url');
        const a = Buffer.from(parts[2], 'utf8');
        const b = Buffer.from(expectedSig, 'utf8');
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
        let payload;
        try {
            payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        } catch {
            return null;
        }
        if (!payload || payload.scope !== 'release-update' || !payload.sub) return null;
        if (!Number.isFinite(payload.exp) || Date.now() >= payload.exp) return null;
        const liveUser = cloudDb.getUserById(String(payload.sub));
        if (!liveUser) return null;
        if (liveUser.banned) {
            const bl = blacklistIpForBannedUser(
                clientIp,
                liveUser,
                'banned_account_update_token',
                `被封禁账号 (${liveUser.username}) 携带更新凭证再次请求`
            );
            return { banned: true, user: liveUser, blacklisted: bl };
        }
        if (liveUser.disabled) return null;
        if (Number(liveUser.token_version ?? 1) !== Number(payload.tv)) return null;
        return { user: liveUser, scope: 'release-update' };
    }

    function notifyFirewallIpBlock(action, targetIp, entry = null) {
        const parsed = normalizeClientIp(targetIp);
        if (!parsed || parsed.isLoopback) return;
        if (typeof onIpBlacklistChange === 'function') {
            try {
                Promise.resolve(onIpBlacklistChange({
                    action,
                    ip: parsed.ip,
                    family: parsed.family,
                    entry
                })).catch(() => {});
            } catch {}
            return;
        }
        if (process.env.CLOUD_USE_SUDO_KNOCK_BAN === '1') {
            const flag = action === 'unban' ? '--unban-ip' : '--ban-ip';
            const args = [
                '-n',
                process.execPath,
                path.join(__dirname, 'knockd.mjs'),
                ...(knockConfigPath ? ['--config', knockConfigPath] : []),
                flag,
                parsed.ip
            ];
            try {
                execFile('sudo', args, { timeout: 5000 }, () => {});
            } catch {}
        }
    }

    function blacklistIpForBannedUser(clientIp, bannedUser, source, reason) {
        if (!bannedUser) return null;
        const bl = cloudDb.blacklistIp(clientIp, {
            reason: reason || `被封禁账号 (${bannedUser.username}) 再次发起请求`,
            source,
            triggeredUserId: bannedUser.id,
            triggeredUsername: bannedUser.username
        });
        if (bl) {
            notifyFirewallIpBlock('ban', bl.ip, bl);
        }
        return bl;
    }

    function extractAllCandidateSessionTokens(req) {
        const tokens = [];
        const auth = String(req.headers.authorization || '').trim();
        const bearer = /^Bearer\s+(.+)$/i.exec(auth)?.[1]?.trim();
        if (bearer) tokens.push(bearer);
        const cookies = parseCookies(req);
        const cookieTok = typeof cookies.cfx_cloud_token === 'string' ? cookies.cfx_cloud_token.trim() : '';
        if (cookieTok && !tokens.includes(cookieTok)) {
            tokens.push(cookieTok);
        }
        return tokens;
    }

    function checkRequestFromBannedSessionToken(req, clientIp) {
        const candidates = extractAllCandidateSessionTokens(req);
        for (const rawToken of candidates) {
            const owner = cloudDb.inspectSessionTokenOwner(rawToken);
            if (!owner?.user?.banned) continue;
            const bl = blacklistIpForBannedUser(
                clientIp,
                owner.user,
                'banned_account_token',
                `被封禁账号 (${owner.user.username}) 携带会话凭证再次请求`
            );
            cloudDb.appendAudit({
                userId: owner.user.id,
                username: owner.user.username,
                ip: clientIp,
                action: 'security.banned_user_request',
                target: owner.sessionId || owner.user.id,
                detail: { path: String(req.url || '').slice(0, 160), ipBlacklisted: Boolean(bl) }
            });
            return { user: owner.user, blacklisted: bl };
        }
        return null;
    }

    function findBannedTelemetryUser(topUsername, items = []) {
        const checked = new Set();
        const candidates = [topUsername, ...items.map((it) => it?.username)];
        for (const raw of candidates) {
            const u = typeof raw === 'string' ? raw.trim() : '';
            if (!u || u.length > 64) continue;
            const key = u.toLowerCase();
            if (checked.has(key)) continue;
            checked.add(key);
            const found = cloudDb.getUserWithHashByUsername(u);
            if (found?.banned) return found;
        }
        return null;
    }
    const telemetryDuplex = createZstdDuplexManager({
        role: 'server',
        persistDir: path.join(effectiveDataDir, 'telemetry-dicts'),
        maxRxDicts: 256,
        ...(telemetryDuplexOptions && typeof telemetryDuplexOptions === 'object' ? telemetryDuplexOptions : {})
    });
    const syncDictCatalog = createSyncDictCatalog({
        dir: path.join(effectiveDataDir, 'sync-dicts'),
        maxPrevious: 2
    });
    const largeTelemetryStats = {
        rxLargeDictHits: 0,
        rxRawBytes: 0,
        rxCompressedBytes: 0,
        txLargeDictHits: 0,
        txRawBytes: 0,
        txCompressedBytes: 0
    };

    let dictTrainInFlight = false;

    function applySyncDictResponseHeaders(res) {
        const cur = syncDictCatalog.getCurrent();
        const manifest = syncDictCatalog.getManifest();
        res.setHeader('X-Sync-Stream-Supported', '1');
        res.setHeader('X-Sync-Window-Log', String(SYNC_LDM_WINDOW_LOG));
        res.setHeader('X-Sync-Ldm', '1');
        if (cur) {
            res.setHeader('X-Sync-Dict-Sha256', cur.sha256);
            res.setHeader('X-Sync-Dict-Size', String(cur.size));
            res.setHeader('X-Sync-Dict-Gen', String(manifest.generation || 1));
        }
    }
    const normalizedAllowedOrigins = allowedOrigins instanceof Set
        ? allowedOrigins
        : new Set(
            (Array.isArray(allowedOrigins) ? allowedOrigins : String(allowedOrigins || '').split(','))
                .map((s) => String(s || '').trim().toLowerCase())
                .filter(Boolean)
        );
    const effectiveInternalToken = String(internalToken || '').trim();

    let resolvedVaultStore = accountVaultStore || null;
    let ownedVaultDb = null;
    let vaultInitPromise = null;
    let accountVaultHandler = resolvedVaultStore
        ? createAccountVaultRouteHandler({
            vaultStore: resolvedVaultStore,
            cloudDb,
            sendJson,
            readJsonBody,
            extractSessionToken,
            auditLog: (entry) => cloudDb.appendAudit(entry)
        })
        : null;

    async function getAccountVaultHandler() {
        if (accountVaultHandler) return accountVaultHandler;
        if (!hasAccountVaultEnvConfig()) {
            accountVaultHandler = createAccountVaultRouteHandler({
                vaultStore: null,
                cloudDb,
                sendJson,
                readJsonBody,
                extractSessionToken,
                auditLog: (entry) => cloudDb.appendAudit(entry)
            });
            return accountVaultHandler;
        }
        if (!vaultInitPromise) {
            vaultInitPromise = initAccountVaultFromEnv()
                .then((res) => {
                    if (res) {
                        ownedVaultDb = res.db;
                        resolvedVaultStore = res.store;
                    }
                    accountVaultHandler = createAccountVaultRouteHandler({
                        vaultStore: resolvedVaultStore,
                        cloudDb,
                        sendJson,
                        readJsonBody,
                        extractSessionToken,
                        auditLog: (entry) => cloudDb.appendAudit(entry)
                    });
                    return accountVaultHandler;
                })
                .catch((err) => {
                    vaultInitPromise = null;
                    throw err;
                });
        }
        return await vaultInitPromise;
    }

    async function getVaultStore() {
        if (resolvedVaultStore) return resolvedVaultStore;
        await getAccountVaultHandler();
        return resolvedVaultStore;
    }

    const VAULT_WIREGUARD_UNSUPPORTED_MESSAGE = '当前云端节点暂不支持 WireGuard 代理（缺少 Linux WireGuard 桥接与 CAP_NET_ADMIN），请将 WireGuard 转为 SOCKS5/HTTP/HTTPS 入口后再填写';

    function sendVaultApiError(res, err) {
        if (err?.code === (VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported')) {
            sendJson(res, 422, {
                error: 'wireguard_unsupported',
                code: VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported',
                message: String(err?.message || VAULT_WIREGUARD_UNSUPPORTED_MESSAGE)
            });
            return;
        }
        const status = Number.isInteger(err?.statusCode)
            ? err.statusCode
            : (Number.isInteger(err?.status) ? err.status : 500);
        const isServerErr = status >= 500 && status !== 501 && status !== 503;
        const payload = {
            error: isServerErr ? 'Account Vault 内部错误' : String(err?.message || '请求失败'),
            code: isServerErr ? 'vault_internal_error' : (err?.code || null)
        };
        if (!isServerErr) {
            if (err?.holder !== undefined) payload.holder = err.holder;
            if (err?.conflictKey !== undefined) payload.conflictKey = err.conflictKey;
            if (err?.expectedIdentitySha256 !== undefined) payload.expectedIdentitySha256 = err.expectedIdentitySha256;
            if (err?.incomingIdentitySha256 !== undefined) payload.incomingIdentitySha256 = err.incomingIdentitySha256;
            if (err?.reason !== undefined) payload.reason = err.reason;
            if (err?.expectedCountry !== undefined) payload.expectedCountry = err.expectedCountry;
            if (err?.actualCountry !== undefined) payload.actualCountry = err.actualCountry;
            if (err?.actualIp !== undefined) payload.actualIp = err.actualIp;
            if (err?.probe !== undefined) payload.probe = sanitizeGatewayProbeResult(err.probe);
        }
        sendJson(res, status, payload);
    }

    function sanitizeRotateErrorMessage(rawErr) {
        if (!rawErr) return null;
        return String(rawErr)
            .replace(/((?:socks5h?|https?):\/\/[^:@\s/]+:)([^@\s/]+)(@)/gi, '$1[REDACTED]$3')
            .replace(/(https?:\/\/[^\s"'`?]+)\?[^\s"'`#]+/gi, '$1?[REDACTED]')
            .slice(0, 300);
    }

    function isPrivateOrBlockedGatewayRotateIpv4(ipStr) {
        const parts = String(ipStr || '').split('.').map((p) => Number(p));
        if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
        const [a, b] = parts;
        if (a === 0) return true;
        if (a === 10) return true;
        if (a === 100 && b >= 64 && b <= 127) return true;
        if (a === 127) return true;
        if (a === 169 && b === 254) return true;
        if (a === 172 && b >= 16 && b <= 31) return true;
        if (a === 192 && b === 168) return true;
        if (a >= 224) return true;
        return false;
    }

    function isPrivateOrBlockedGatewayRotateIpv6(rawIp) {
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
        if (val === 0n || val === 1n) return true;
        const upper96 = val >> 32n;
        if (upper96 === 0xffffn || upper96 === 0n || upper96 === 0x0064ff9b0000000000000000n) {
            const low32 = Number(val & 0xffffffffn);
            const mappedV4 = `${(low32 >>> 24) & 0xff}.${(low32 >>> 16) & 0xff}.${(low32 >>> 8) & 0xff}.${low32 & 0xff}`;
            return isPrivateOrBlockedGatewayRotateIpv4(mappedV4);
        }
        if ((val >> 121n) === 0x7en) return true;
        if ((val >> 118n) === 0x3fan) return true;
        if ((val >> 120n) === 0xffn) return true;
        return false;
    }

    function assertRotateUrlAllowedForGateway(rawUrl, { allowPrivateHosts = false } = {}) {
        const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : '';
        if (!trimmed) {
            throw Object.assign(new Error('当前代理覆盖未配置 IP 轮换 URL'), {
                status: 400,
                statusCode: 400,
                code: VAULT_ERROR_CODES.NO_ROTATE_URL || 'vault_no_rotate_url'
            });
        }
        if (/[\r\n\0]/.test(trimmed) || trimmed.length > 2048) {
            throw Object.assign(new Error('IP 轮换 URL 格式无效'), {
                status: 400,
                statusCode: 400,
                code: VAULT_ERROR_CODES.PROXY_INVALID || 'vault_proxy_invalid'
            });
        }
        let parsed;
        try {
            parsed = new URL(trimmed);
        } catch {
            throw Object.assign(new Error('IP 轮换 URL 必须是合法的 http:// 或 https:// 地址'), {
                status: 400,
                statusCode: 400,
                code: VAULT_ERROR_CODES.PROXY_INVALID || 'vault_proxy_invalid'
            });
        }
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            throw Object.assign(new Error(`IP 轮换 URL 协议 "${parsed.protocol}" 被禁止，仅允许 http(s)`), {
                status: 403,
                statusCode: 403,
                code: VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked'
            });
        }
        if (!allowPrivateHosts) {
            let host = String(parsed.hostname || '').trim().toLowerCase().replace(/\.+$/, '');
            if (host.startsWith('[') && host.endsWith(']')) {
                host = host.slice(1, -1);
            }
            if (!host) {
                throw Object.assign(new Error('IP 轮换 URL 缺少有效主机名'), {
                    status: 400,
                    statusCode: 400,
                    code: VAULT_ERROR_CODES.PROXY_INVALID || 'vault_proxy_invalid'
                });
            }
            if (net.isIPv4(host)) {
                if (isPrivateOrBlockedGatewayRotateIpv4(host)) {
                    throw Object.assign(new Error('IP 轮换 URL 指向私有/回环/保留 IPv4 地址，已拦截以防 SSRF'), {
                        status: 403,
                        statusCode: 403,
                        code: VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked'
                    });
                }
            } else if (net.isIPv6(host)) {
                if (isPrivateOrBlockedGatewayRotateIpv6(host)) {
                    throw Object.assign(new Error('IP 轮换 URL 指向私有/回环/保留 IPv6 地址，已拦截以防 SSRF'), {
                        status: 403,
                        statusCode: 403,
                        code: VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked'
                    });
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
                throw Object.assign(new Error('IP 轮换 URL 指向本地或内网域名，已拦截以防 SSRF'), {
                    status: 403,
                    statusCode: 403,
                    code: VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked'
                });
            }
        }
        return trimmed;
    }

    async function executeGrantProxyRotation({
        res,
        vaultStore,
        vaultRunner,
        user,
        ip,
        isAdmin = false,
        grantId = null,
        targetUserId = null,
        canonicalAccountId,
        accountSummary = null,
        grant = null,
        auditAction
    }) {
        // 1) Running-session guard (pre-rotate)
        if (canonicalAccountId && typeof vaultRunner?.isAccountBusy === 'function' && vaultRunner.isAccountBusy(canonicalAccountId)) {
            sendJson(res, 409, {
                error: 'session_running',
                code: VAULT_ERROR_CODES.SESSION_RUNNING,
                message: '该账号云端会话运行中，请先停止后再轮换 IP；轮换后将在下次启动生效'
            });
            return;
        }

        // 2) Load decrypted override
        if (typeof vaultStore.getGrantProxyOverrideDecrypted !== 'function') {
            sendJson(res, 503, { error: 'Account Vault 代理覆写读取接口未就绪', code: VAULT_ERROR_CODES.NOT_CONFIGURED });
            return;
        }
        const overrideRec = await vaultStore.getGrantProxyOverrideDecrypted({
            userId: targetUserId,
            accountId: canonicalAccountId,
            grantId: grantId || grant?.id || null
        });
        const overrideProxy = extractOverrideProxyFromRecord(overrideRec);
        const effectiveGrantId = grantId || overrideRec?.grantId || grant?.id || null;
        const effectiveAccountId = overrideRec?.accountId || canonicalAccountId;
        const effectiveUserId = overrideRec?.userId || targetUserId;
        const previousIp = overrideRec?.meta?.lastProbe?.ip
            || grant?.proxyOverride?.lastProbe?.ip
            || null;

        if (overrideProxy && String(overrideProxy.type || overrideProxy.kind || '').trim().toLowerCase() === 'wireguard') {
            sendJson(res, 422, {
                error: 'wireguard_unsupported',
                code: VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported',
                message: VAULT_WIREGUARD_UNSUPPORTED_MESSAGE
            });
            return;
        }

        const rawRotateUrl = typeof overrideProxy?.ipRotationUrl === 'string'
            ? overrideProxy.ipRotationUrl.trim()
            : '';
        if (!overrideProxy || !rawRotateUrl) {
            sendJson(res, 400, {
                error: 'no_rotate_url',
                code: VAULT_ERROR_CODES.NO_ROTATE_URL || 'vault_no_rotate_url',
                message: '当前代理覆盖未配置 IP 轮换 URL'
            });
            return;
        }

        const redactedRotateUrl = redactUrlForAudit(rawRotateUrl);
        const auditTarget = isAdmin ? (effectiveGrantId || effectiveAccountId) : effectiveAccountId;

        const recordFailedRotationBestEffort = async (httpStatus, errorMsg) => {
            if (typeof vaultStore.recordGrantProxyRotation !== 'function') return;
            try {
                await vaultStore.recordGrantProxyRotation({
                    userId: effectiveUserId,
                    accountId: effectiveAccountId,
                    grantId: effectiveGrantId,
                    probeResult: null,
                    rotationResult: {
                        ok: false,
                        status: httpStatus,
                        rotatedAt: new Date().toISOString(),
                        previousIp,
                        error: sanitizeRotateErrorMessage(errorMsg)
                    },
                    geoCompatible: null,
                    actor: user.username || user.id,
                    ip,
                    isAdmin
                });
            } catch {
                // Never mask the rotation failure HTTP response
            }
        };

        // 3) Strict SSRF check on ipRotationUrl
        try {
            assertRotateUrlAllowedForGateway(rawRotateUrl, {
                allowPrivateHosts: Boolean(allowPrivateProxyHosts)
            });
        } catch (ssrfErr) {
            const isSsrf = ssrfErr?.status === 403 || ssrfErr?.code === (VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked');
            const errMsg = sanitizeRotateErrorMessage(ssrfErr?.message || (isSsrf ? 'IP 轮换 URL 命中 SSRF 安全策略，已拦截' : 'IP 轮换 URL 格式无效'));
            const errCode = isSsrf
                ? (VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked')
                : (VAULT_ERROR_CODES.PROXY_INVALID || 'vault_proxy_invalid');
            await recordFailedRotationBestEffort(isSsrf ? 403 : 400, errMsg);
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: auditAction,
                target: auditTarget,
                detail: {
                    grantId: effectiveGrantId,
                    userId: effectiveUserId,
                    accountId: effectiveAccountId,
                    previousIp,
                    newIp: null,
                    newCountry: null,
                    ok: false,
                    httpStatus: isSsrf ? 403 : 400,
                    geoCompatible: null,
                    errorCode: errCode,
                    redactedRotateUrl
                }
            });
            sendJson(res, isSsrf ? 403 : 400, {
                error: isSsrf ? 'ssrf_blocked' : 'proxy_invalid',
                code: errCode,
                message: errMsg
            });
            return;
        }

        // 4) Execute manual proxy IP rotation via runner
        if (typeof vaultRunner?.rotateProxy !== 'function') {
            sendJson(res, 503, { error: 'Account Vault IP 轮换运行器未就绪', code: VAULT_ERROR_CODES.NOT_CONFIGURED });
            return;
        }
        let rawRot = null;
        try {
            rawRot = await vaultRunner.rotateProxy(rawRotateUrl);
        } catch (rotErr) {
            if (rotErr?.status === 503 || rotErr?.code === VAULT_ERROR_CODES.NOT_CONFIGURED) {
                sendVaultApiError(res, rotErr);
                return;
            }
            const isSsrf = (
                rotErr?.status === 403
                || rotErr?.statusCode === 403
                || rotErr?.code === (VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked')
                || rotErr?.code === 'ssrf_blocked'
            );
            const rotHttpStatus = Number.isInteger(rotErr?.httpStatus)
                ? rotErr.httpStatus
                : (isSsrf ? 403 : null);
            const sanitizedMsg = sanitizeRotateErrorMessage(
                rotErr?.message || (isSsrf ? 'IP 轮换 URL 命中 SSRF 安全策略，已拦截' : 'IP 轮换请求失败')
            );
            const errCode = isSsrf
                ? (VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked')
                : (VAULT_ERROR_CODES.PROXY_ROTATE_FAILED || 'vault_proxy_rotate_failed');
            await recordFailedRotationBestEffort(rotHttpStatus, sanitizedMsg);
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: auditAction,
                target: auditTarget,
                detail: {
                    grantId: effectiveGrantId,
                    userId: effectiveUserId,
                    accountId: effectiveAccountId,
                    previousIp,
                    newIp: null,
                    newCountry: null,
                    ok: false,
                    httpStatus: rotHttpStatus,
                    geoCompatible: null,
                    errorCode: errCode,
                    redactedRotateUrl
                }
            });
            if (isSsrf) {
                sendJson(res, 403, {
                    error: 'ssrf_blocked',
                    code: errCode,
                    message: sanitizedMsg
                });
                return;
            }
            sendJson(res, 502, {
                error: 'proxy_rotate_failed',
                code: errCode,
                status: rotHttpStatus,
                message: sanitizedMsg
            });
            return;
        }

        if (
            rawRot?.code === (VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked')
            || rawRot?.code === 'ssrf_blocked'
            || rawRot?.errorCode === (VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked')
            || rawRot?.errorCode === 'ssrf_blocked'
        ) {
            const sanitizedMsg = sanitizeRotateErrorMessage(rawRot?.error || rawRot?.message || 'IP 轮换 URL 命中 SSRF 安全策略，已拦截');
            const errCode = VAULT_ERROR_CODES.SSRF_BLOCKED || 'vault_ssrf_blocked';
            await recordFailedRotationBestEffort(403, sanitizedMsg);
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: auditAction,
                target: auditTarget,
                detail: {
                    grantId: effectiveGrantId,
                    userId: effectiveUserId,
                    accountId: effectiveAccountId,
                    previousIp,
                    newIp: null,
                    newCountry: null,
                    ok: false,
                    httpStatus: 403,
                    geoCompatible: null,
                    errorCode: errCode,
                    redactedRotateUrl
                }
            });
            sendJson(res, 403, {
                error: 'ssrf_blocked',
                code: errCode,
                message: sanitizedMsg
            });
            return;
        }

        if (!rawRot?.ok) {
            const rotHttpStatus = Number.isInteger(rawRot?.status) ? rawRot.status : null;
            const sanitizedMsg = sanitizeRotateErrorMessage(rawRot?.error || rawRot?.message || 'IP 轮换请求失败');
            const errCode = VAULT_ERROR_CODES.PROXY_ROTATE_FAILED || 'vault_proxy_rotate_failed';
            await recordFailedRotationBestEffort(rotHttpStatus, sanitizedMsg);
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: auditAction,
                target: auditTarget,
                detail: {
                    grantId: effectiveGrantId,
                    userId: effectiveUserId,
                    accountId: effectiveAccountId,
                    previousIp,
                    newIp: null,
                    newCountry: null,
                    ok: false,
                    httpStatus: rotHttpStatus,
                    geoCompatible: null,
                    errorCode: errCode,
                    redactedRotateUrl
                }
            });
            sendJson(res, 502, {
                error: 'proxy_rotate_failed',
                code: errCode,
                status: rotHttpStatus,
                message: sanitizedMsg
            });
            return;
        }

        // 5) Post-rotate TOCTOU running-session guard
        if (effectiveAccountId && typeof vaultRunner?.isAccountBusy === 'function' && vaultRunner.isAccountBusy(effectiveAccountId)) {
            sendJson(res, 409, {
                error: 'session_running',
                code: VAULT_ERROR_CODES.SESSION_RUNNING,
                message: '该账号云端会话运行中，请先停止后再轮换 IP；轮换后将在下次启动生效'
            });
            return;
        }

        // 6) Mandatory post-rotation exit re-probe
        let rawProbe = null;
        try {
            rawProbe = await vaultRunner.probeProxy(overrideProxy);
        } catch (probeErr) {
            if (probeErr?.status === 503 || probeErr?.code === VAULT_ERROR_CODES.NOT_CONFIGURED) {
                sendVaultApiError(res, probeErr);
                return;
            }
            if (probeErr?.code === (VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported')) {
                sendVaultApiError(res, probeErr);
                return;
            }
            rawProbe = {
                ok: false,
                ip: null,
                country: null,
                city: null,
                region: null,
                timezone: null,
                org: null,
                latencyMs: null,
                checkedAt: new Date().toISOString(),
                error: sanitizeRotateErrorMessage(probeErr?.message || '轮换后代理出口探测失败')
            };
        }
        const probe = sanitizeGatewayProbeResult(rawProbe) || {
            ok: false,
            ip: null,
            country: null,
            city: null,
            region: null,
            timezone: null,
            org: null,
            latencyMs: null,
            checkedAt: new Date().toISOString(),
            error: '轮换后代理出口探测失败'
        };

        // 7) Check geo compatibility against account ProfileSpecV2 / exitCountry
        let resolvedAccountSummary = accountSummary;
        if (!resolvedAccountSummary && effectiveAccountId && typeof vaultStore.getAccount === 'function') {
            try {
                resolvedAccountSummary = await vaultStore.getAccount(effectiveAccountId);
            } catch {}
        }
        const expectedCountry = await resolveExpectedCountryForAccount(
            vaultStore,
            effectiveAccountId,
            resolvedAccountSummary
        );
        const actualCountry = normalizeIsoCountry2(probe.country);
        const allowProxyGeoMismatch = Boolean(
            overrideRec?.allowProxyGeoMismatch
            ?? grant?.allowProxyGeoMismatch
            ?? false
        );
        const geoCompatible = Boolean(
            !expectedCountry
            || !actualCountry
            || actualCountry === expectedCountry
        );

        // 8) Persist updated lastProbe + lastRotatedAt + lastRotationStatus (NEVER wiping encrypted password)
        const rotatedAt = rawRot?.rotatedAt ? String(rawRot.rotatedAt) : new Date().toISOString();
        const rotHttpStatus = Number.isInteger(rawRot?.status) ? rawRot.status : 200;
        let updatedOverrideMeta = overrideRec?.meta || null;
        if (typeof vaultStore.recordGrantProxyRotation === 'function') {
            const recorded = await vaultStore.recordGrantProxyRotation({
                userId: effectiveUserId,
                accountId: effectiveAccountId,
                grantId: effectiveGrantId,
                probeResult: probe,
                rotationResult: {
                    ok: true,
                    status: rotHttpStatus,
                    rotatedAt,
                    previousIp,
                    newIp: probe.ip || null,
                    newCountry: actualCountry || null,
                    geoCompatible,
                    error: null
                },
                geoCompatible,
                actor: user.username || user.id,
                ip,
                isAdmin
            });
            if (recorded?.proxyOverride) {
                updatedOverrideMeta = recorded.proxyOverride;
            }
        }

        // 9) Write redacted gateway audit log
        cloudDb.appendAudit({
            userId: user.id,
            username: user.username,
            ip,
            action: auditAction,
            target: auditTarget,
            detail: {
                grantId: effectiveGrantId,
                userId: effectiveUserId,
                accountId: effectiveAccountId,
                previousIp,
                newIp: probe.ip || null,
                newCountry: actualCountry || null,
                ok: true,
                httpStatus: rotHttpStatus,
                geoCompatible,
                redactedRotateUrl
            }
        });

        // 10) Return structured rotation + re-probe response (no-store)
        sendJson(
            res,
            200,
            {
                ok: true,
                rotated: true,
                rotation: {
                    ok: true,
                    status: rotHttpStatus,
                    rotatedAt
                },
                previousIp,
                probe,
                geoCompatible,
                expectedCountry,
                actualCountry,
                allowProxyGeoMismatch,
                proxyOverride: updatedOverrideMeta
            },
            { 'Cache-Control': 'no-store', Pragma: 'no-cache' }
        );
    }

    function normalizeIsoCountry2(raw) {
        const s = typeof raw === 'string' ? raw.trim().toUpperCase() : '';
        return /^[A-Z]{2}$/.test(s) ? s : null;
    }

    function sanitizeGatewayProbeResult(probe) {
        if (!probe || typeof probe !== 'object' || Array.isArray(probe)) return null;
        const latencyMs = Number(probe.latencyMs);
        const rawErr = probe.error ? String(probe.error).replace(/((?:socks5h?|https?):\/\/[^:@\s/]+:)([^@\s/]+)(@)/gi, '$1[REDACTED]$3').slice(0, 300) : null;
        const safeReputation = sanitizeSafeIpReputation(probe.reputation);
        return {
            ok: Boolean(probe.ok),
            ip: probe.ip ? String(probe.ip).trim() : null,
            country: normalizeIsoCountry2(probe.country),
            city: probe.city ? String(probe.city).trim() : null,
            region: probe.region ? String(probe.region).trim() : null,
            timezone: probe.timezone ? String(probe.timezone).trim() : null,
            org: probe.org ? String(probe.org).trim() : null,
            latencyMs: Number.isFinite(latencyMs) ? latencyMs : null,
            checkedAt: probe.checkedAt ? String(probe.checkedAt) : new Date().toISOString(),
            error: probe.ok ? null : rawErr,
            ...(safeReputation ? { reputation: safeReputation } : {})
        };
    }

    function lastProbeTzOrNull(lastProbe) {
        return typeof lastProbe?.timezone === 'string' && lastProbe.timezone.trim()
            ? lastProbe.timezone.trim()
            : null;
    }

    function buildGatewayProxyCheckAndReportPayload(probe, rawReport = null) {
        const safeProbe = sanitizeGatewayProbeResult(probe) || {
            ok: false,
            ip: null,
            country: null,
            city: null,
            region: null,
            timezone: null,
            org: null,
            latencyMs: null,
            checkedAt: new Date().toISOString(),
            error: '代理连通性探测失败'
        };
        const safeRep = safeProbe.reputation || sanitizeSafeIpReputation(rawReport?.reputation) || null;
        const exitObj = {
            ip: safeProbe.ip,
            country: safeProbe.country,
            city: safeProbe.city,
            region: safeProbe.region,
            timezone: safeProbe.timezone,
            org: safeProbe.org
        };
        const result = {
            ok: safeProbe.ok,
            ip: safeProbe.ip || undefined,
            country: safeProbe.country || undefined,
            city: safeProbe.city || undefined,
            region: safeProbe.region || undefined,
            timezone: safeProbe.timezone || undefined,
            org: safeProbe.org || undefined,
            ms: safeProbe.latencyMs ?? undefined,
            latencyMs: safeProbe.latencyMs,
            checkedAt: safeProbe.checkedAt,
            error: safeProbe.ok ? undefined : (safeProbe.error || '代理连通性探测失败'),
            reputation: safeRep
        };
        const safeSteps = Array.isArray(rawReport?.steps)
            ? rawReport.steps.slice(0, 8).map((s) => ({
                step: String(s?.step || '').slice(0, 32),
                status: String(s?.status || '').slice(0, 16),
                ...(Number.isFinite(Number(s?.ms)) ? { ms: Number(s.ms) } : {})
            }))
            : [];
        const safeNotes = Array.isArray(rawReport?.notes)
            ? rawReport.notes.slice(0, 8).map((n) => ({
                code: n?.code ? String(n.code).slice(0, 64) : null,
                detail: n?.detail
                    ? String(n.detail).replace(/((?:socks5h?|https?):\/\/[^:@\s/]+:)([^@\s/]+)(@)/gi, '$1[REDACTED]$3').slice(0, 300)
                    : null
            }))
            : [];
        const report = {
            ok: safeProbe.ok,
            exit: exitObj,
            reputation: safeRep,
            steps: safeSteps,
            notes: safeNotes
        };
        return { safeProbe, result, report };
    }

    async function resolveExpectedCountryForAccount(vaultStore, canonicalAccountId, accountSummary) {
        const primaryDeviceId = accountSummary?.primaryDeviceId
            || accountSummary?.primary_device_id
            || accountSummary?.device?.primaryNativeProfileId
            || null;
        if (primaryDeviceId && typeof vaultStore?.pullDeviceBundle === 'function') {
            try {
                const bundle = await vaultStore.pullDeviceBundle({
                    accountIdOrEmail: canonicalAccountId,
                    deviceId: primaryDeviceId,
                    machineId: 'cloud-gateway-probe',
                    actor: 'system'
                });
                const spec = bundle?.profileSpec || bundle?.device?.profileSpec || null;
                const specCountry = normalizeIsoCountry2(
                    spec?.immutable?.country
                    || spec?.country
                    || spec?.resolvedGeolocation?.country
                );
                if (specCountry) return specCountry;
            } catch {
                // Fall back to accountSummary.exitCountry if device bundle is unavailable
            }
        }
        return normalizeIsoCountry2(
            accountSummary?.exitCountry
            || accountSummary?.exit_country
            || accountSummary?.exit?.country
        );
    }

    function extractOverrideProxyFromRecord(record) {
        if (!record || typeof record !== 'object' || Array.isArray(record)) return null;
        if (record.proxy && typeof record.proxy === 'object' && !Array.isArray(record.proxy)) {
            return record.proxy;
        }
        if (record.type || record.kind) {
            return record;
        }
        return null;
    }

    const inFlightAntigravityRefreshes = new Map();
    let isClosingGateway = false;

    function readGatewayTunnelsGroupsReadOnly() {
        const explicitPath = typeof tunnelsRegistryPath === 'string' ? tunnelsRegistryPath.trim() : '';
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
                if (parsed?.groups && typeof parsed.groups === 'object' && !Array.isArray(parsed.groups)) {
                    return parsed.groups;
                }
            } catch {
                // Read-only best-effort fallback
            }
        }
        return {};
    }

    async function queryPhoneEdgeTunnelEntryBestEffort(exitSn) {
        const cleanSn = String(exitSn || '').trim();
        if (!cleanSn) return null;
        const baseRaw = String(process.env.PHONE_EDGE_URL || 'http://127.0.0.1:18083').trim().replace(/\/+$/, '');
        if (!baseRaw) return null;
        try {
            const parsedBase = new URL(baseRaw);
            const isLoopback = ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(parsedBase.hostname);
            if (!isLoopback && !process.env.PHONE_EDGE_URL) return null;
            const resp = await fetch(`${baseRaw}/api/v1/frontend/tunnels?limit=400`, {
                method: 'GET',
                headers: { Accept: 'application/json' },
                signal: AbortSignal.timeout(3000)
            });
            if (!resp.ok) return null;
            const data = await resp.json().catch(() => null);
            const list = Array.isArray(data?.items)
                ? data.items
                : (Array.isArray(data?.tunnels) ? data.tunnels : (Array.isArray(data) ? data : []));
            const hit = list.find((item) => {
                const sn = String(item?.device_sn || item?.sn || item?.deviceSn || '').trim();
                return sn === cleanSn && typeof item?.scanner_entry === 'string' && item.scanner_entry.trim();
            });
            return hit ? String(hit.scanner_entry).trim() : null;
        } catch {
            return null;
        }
    }

    async function resolveDefaultExitProxyForAccount({ vaultStore, accountId, exit }) {
        if (typeof resolveAccountExitProxyImpl === 'function') {
            return resolveAccountExitProxyImpl({ vaultStore, accountId, exit });
        }
        let proxy = null;
        let exitSn = exit?.sn ? String(exit.sn).trim() : '';
        let exitIp = exit?.ip ? String(exit.ip).trim() : '';

        if (typeof vaultStore?.getAccount === 'function' && typeof vaultStore?.pullDeviceBundle === 'function') {
            try {
                const acctSummary = await vaultStore.getAccount(accountId);
                const primaryDeviceId = acctSummary?.device?.primaryNativeProfileId
                    || acctSummary?.primaryDeviceId
                    || acctSummary?.primary_device_id
                    || null;
                if (primaryDeviceId) {
                    const bundle = await vaultStore.pullDeviceBundle({
                        accountIdOrEmail: accountId,
                        deviceId: primaryDeviceId,
                        machineId: 'cloud-gateway-antigravity-probe',
                        actor: 'system'
                    });
                    const spec = bundle?.profileSpec || bundle?.device?.profileSpec || null;
                    if (spec?.proxy) {
                        proxy = spec.proxy;
                    }
                    if (!exitSn && (spec?.exitSn || spec?.exit)) {
                        exitSn = String(spec.exitSn || spec.exit).trim();
                    }
                    if (!exitIp && spec?.exitIp) {
                        exitIp = String(spec.exitIp).trim();
                    }
                }
            } catch {
                // Best-effort device spec lookup; falls through to tunnels.json / phone-edge
            }
        }

        if (!proxy && exitSn) {
            const groups = readGatewayTunnelsGroupsReadOnly();
            const entry = groups[exitSn];
            if (entry && entry.proxy) {
                proxy = String(entry.proxy).trim();
                if (!exitIp && (entry.lastProbe?.ip || entry.ip)) {
                    exitIp = String(entry.lastProbe?.ip || entry.ip).trim();
                }
            }
        }

        if (!proxy && exitSn) {
            const edgeEntry = await queryPhoneEdgeTunnelEntryBestEffort(exitSn);
            if (edgeEntry) {
                proxy = edgeEntry;
            }
        }

        return {
            proxy: proxy || null,
            exitSn: exitSn || null,
            exitIp: exitIp || null
        };
    }

    async function executeAntigravityEligibilityRefresh({
        vaultStore,
        vaultRunner,
        accountId,
        user,
        isAdminUser = false,
        ip = null,
        trigger = 'manual'
    }) {
        await ensureCloudPluginsReady();
        const agCap = getAntigravityCapability();
        const redactAgSecrets = typeof agCap?.redactAntigravitySecrets === 'function'
            ? agCap.redactAntigravitySecrets
            : fallbackRedactSecrets;
        const normalizeAgProxy = typeof agCap?.normalizeProxyForCurl === 'function'
            ? agCap.normalizeProxyForCurl
            : fallbackNormalizeProxyForCurl;
        const probeFn = typeof probeAntigravityImpl === 'function'
            ? probeAntigravityImpl
            : (typeof agCap?.probeAndEnsureAntigravityEligibility === 'function'
                ? agCap.probeAndEnsureAntigravityEligibility
                : null);

        if (!probeFn) {
            throw Object.assign(
                new Error('Antigravity 扩展插件未启用或已裁剪，无法执行资格在线核验'),
                {
                    status: 501,
                    statusCode: 501,
                    code: 'antigravity_plugin_disabled'
                }
            );
        }
        if (typeof vaultStore?.getAntigravityRefreshContext !== 'function') {
            throw Object.assign(new Error('Account Vault 反重力资格复核接口未就绪'), {
                status: 503,
                code: VAULT_ERROR_CODES.NOT_CONFIGURED
            });
        }
        const ctx = await vaultStore.getAntigravityRefreshContext({
            accountIdOrEmail: accountId,
            userId: user?.id || null,
            isAdmin: Boolean(isAdminUser)
        });
        const canonicalAccountId = String(ctx.accountId);
        const existingPromise = inFlightAntigravityRefreshes.get(canonicalAccountId);
        if (existingPromise) {
            return existingPromise;
        }

        const taskPromise = (async () => {
            const actorLabel = String(user?.username || user?.id || 'system');
            const actorType = isAdminUser ? 'admin' : 'user';
            let proxySource = 'account_default';
            let resolvedExitIp = ctx.exit?.ip || null;
            let safeProxyUrl = '';

            try {
                const overrideProxy = extractOverrideProxyFromRecord(ctx.grantProxy);
                if (overrideProxy) {
                    proxySource = 'grant_override';
                    const ovType = String(overrideProxy.type || overrideProxy.kind || '').trim().toLowerCase();
                    if (ovType === 'wireguard') {
                        throw Object.assign(new Error(VAULT_WIREGUARD_UNSUPPORTED_MESSAGE), {
                            status: 422,
                            code: VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported'
                        });
                    }
                    if (typeof vaultRunner?.probeProxy === 'function') {
                        let rawProbe = null;
                        try {
                            rawProbe = await vaultRunner.probeProxy(overrideProxy);
                        } catch (probeErr) {
                            if (
                                probeErr?.status !== 503
                                && probeErr?.code !== VAULT_ERROR_CODES.NOT_CONFIGURED
                            ) {
                                throw Object.assign(
                                    new Error(
                                        redactAgSecrets(
                                            probeErr?.message || '自定义代理连通性探测失败，已触发断流保护（阻断物理出口直连）'
                                        )
                                    ),
                                    {
                                        status: 422,
                                        code: VAULT_ERROR_CODES.PROXY_UNREACHABLE || 'vault_proxy_unreachable'
                                    }
                                );
                            }
                        }
                        if (rawProbe) {
                            if (rawProbe.ok === false) {
                                throw Object.assign(
                                    new Error(
                                        redactAgSecrets(
                                            rawProbe.error || '自定义代理不可达，已触发断流保护（阻断物理出口直连）'
                                        )
                                    ),
                                    {
                                        status: 422,
                                        code: VAULT_ERROR_CODES.PROXY_UNREACHABLE || 'vault_proxy_unreachable'
                                    }
                                );
                            }
                            if (rawProbe.ip) {
                                resolvedExitIp = String(rawProbe.ip).trim();
                            }
                            const actualCountry = normalizeIsoCountry2(rawProbe.country);
                            if (actualCountry) {
                                const expectedCountry = await resolveExpectedCountryForAccount(
                                    vaultStore,
                                    canonicalAccountId,
                                    { exitCountry: ctx.exit?.country || null }
                                );
                                const allowGeoMismatch = Boolean(ctx.grantProxy?.allowProxyGeoMismatch);
                                if (expectedCountry && actualCountry !== expectedCountry && !allowGeoMismatch) {
                                    throw Object.assign(
                                        new Error(
                                            `自定义代理出口国家 (${actualCountry}) 与账号归属国家 (${expectedCountry}) 不一致，已阻断资格探测`
                                        ),
                                        {
                                            status: 409,
                                            code: VAULT_ERROR_CODES.PROXY_GEO_MISMATCH || 'vault_proxy_geo_mismatch',
                                            expectedCountry,
                                            actualCountry
                                        }
                                    );
                                }
                            }
                        }
                    }
                    safeProxyUrl = normalizeAgProxy(overrideProxy, { requireProxy: true });
                } else {
                    const defExit = await resolveDefaultExitProxyForAccount({
                        vaultStore,
                        accountId: canonicalAccountId,
                        exit: ctx.exit
                    });
                    if (!defExit?.proxy) {
                        throw Object.assign(
                            new Error(
                                '禁止无代理直连物理出口：该账号未绑定可用代理或手机隧道离线，请先在「编辑代理」中配置可用代理后再刷新资格'
                            ),
                            {
                                status: 409,
                                code: 'vault_proxy_required'
                            }
                        );
                    }
                    if (defExit.exitIp) {
                        resolvedExitIp = defExit.exitIp;
                    }
                    safeProxyUrl = normalizeAgProxy(defExit.proxy, { requireProxy: true });
                }

                const probeOut = await probeFn({
                    refreshToken: ctx.oauth.refreshToken,
                    accessToken: ctx.oauth.accessToken,
                    email: ctx.email,
                    proxy: safeProxyUrl,
                    requireProxy: true,
                    onboardIfEligible: true
                });

                const nextEligibility = String(probeOut?.eligibility || 'unknown').trim() || 'unknown';
                const nextValidationRequired = Boolean(probeOut?.validationRequired);
                const nextProjectId = probeOut?.projectId ? String(probeOut.projectId).trim() : null;
                const nextModelsCount = Number.isFinite(Number(probeOut?.modelsCount))
                    ? Math.max(0, Math.trunc(Number(probeOut.modelsCount)))
                    : 0;
                const checkedAt = probeOut?.checkedAt ? String(probeOut.checkedAt) : new Date().toISOString();
                const refreshed = probeOut?.refreshedTokens || null;
                const hasNewSecret = Boolean(refreshed?.access_token || refreshed?.refresh_token);

                await vaultStore.ingestAccount({
                    email: ctx.email,
                    acctId: ctx.acctId || undefined,
                    accountPatch: {
                        eligibility: nextEligibility,
                        validationRequired: nextValidationRequired,
                        ...(nextProjectId ? { projectId: nextProjectId } : {}),
                        modelsCount: nextModelsCount,
                        lastCheckedAt: checkedAt,
                        ...(nextEligibility === 'ready' && (ctx.validationRequired || ctx.eligibility !== 'ready')
                            ? { lastEvent: 'antigravity-validation-ready' }
                            : {})
                    },
                    oauthToken: {
                        provider: 'antigravity',
                        refresh_token: refreshed?.refresh_token || ctx.oauth.refreshToken,
                        access_token: refreshed?.access_token || ctx.oauth.accessToken,
                        id_token: refreshed?.id_token || ctx.oauth.idToken,
                        ...(refreshed?.scope ? { scope: refreshed.scope } : {}),
                        ...(probeOut?.tierId ? { tier_id: String(probeOut.tierId) } : {}),
                        ...(nextProjectId ? { project_id: nextProjectId } : {}),
                        eligibility: nextEligibility,
                        validation_required: nextValidationRequired,
                        models_count: nextModelsCount,
                        ...(Number(refreshed?.expires_in) > 0
                            ? { expires_at: new Date(Date.now() + Number(refreshed.expires_in) * 1000).toISOString() }
                            : {})
                    },
                    rotate: hasNewSecret,
                    actor: actorLabel,
                    ip
                });

                if (typeof vaultStore.writeAntigravityRefreshAudit === 'function') {
                    await vaultStore.writeAntigravityRefreshAudit({
                        accountId: canonicalAccountId,
                        actor: actorLabel,
                        actorType,
                        ip,
                        ok: true,
                        detail: {
                            trigger,
                            proxySource,
                            exitIp: resolvedExitIp,
                            previousEligibility: ctx.eligibility,
                            previousValidationRequired: ctx.validationRequired,
                            eligibility: nextEligibility,
                            validationRequired: nextValidationRequired,
                            projectId: nextProjectId || ctx.projectId || null,
                            modelsCount: nextModelsCount
                        }
                    });
                }
                cloudDb.appendAudit({
                    userId: user?.id || null,
                    username: user?.username || actorLabel,
                    ip,
                    action: 'workspace.antigravity.refresh',
                    target: canonicalAccountId,
                    detail: {
                        trigger,
                        proxySource,
                        exitIp: resolvedExitIp,
                        previousEligibility: ctx.eligibility,
                        previousValidationRequired: ctx.validationRequired,
                        eligibility: nextEligibility,
                        validationRequired: nextValidationRequired,
                        modelsCount: nextModelsCount
                    }
                });

                return {
                    ok: true,
                    accountId: canonicalAccountId,
                    email: ctx.email,
                    previousEligibility: ctx.eligibility,
                    previousValidationRequired: ctx.validationRequired,
                    eligibility: nextEligibility,
                    validationRequired: nextValidationRequired,
                    validationUrl: nextValidationRequired ? (probeOut?.validationUrl || null) : null,
                    projectId: nextProjectId || ctx.projectId || null,
                    tierId: probeOut?.tierId || null,
                    modelsCount: nextModelsCount,
                    reasons: Array.isArray(probeOut?.reasons) ? probeOut.reasons : [],
                    proxySource,
                    exitIp: resolvedExitIp,
                    checkedAt
                };
            } catch (err) {
                const status = Number.isInteger(err?.statusCode)
                    ? err.statusCode
                    : (Number.isInteger(err?.status)
                        ? err.status
                        : (Number.isInteger(err?.httpStatus) ? err.httpStatus : 502));
                const safeMsg = redactAgSecrets(err?.message || '反重力资格在线核验失败');
                const code = err?.code || (err?.proxyDisconnected ? 'vault_proxy_unreachable' : 'antigravity_refresh_failed');
                if (typeof vaultStore.writeAntigravityRefreshAudit === 'function') {
                    await vaultStore.writeAntigravityRefreshAudit({
                        accountId: canonicalAccountId,
                        actor: actorLabel,
                        actorType,
                        ip,
                        ok: false,
                        detail: {
                            trigger,
                            proxySource,
                            exitIp: resolvedExitIp,
                            code,
                            stage: err?.stage || null,
                            error: safeMsg.slice(0, 200)
                        }
                    });
                }
                const normalizedErr = new Error(safeMsg);
                normalizedErr.status = status;
                normalizedErr.statusCode = status;
                normalizedErr.code = code;
                if (err?.expectedCountry) normalizedErr.expectedCountry = err.expectedCountry;
                if (err?.actualCountry) normalizedErr.actualCountry = err.actualCountry;
                throw normalizedErr;
            }
        })();

        inFlightAntigravityRefreshes.set(canonicalAccountId, taskPromise);
        try {
            return await taskPromise;
        } finally {
            if (inFlightAntigravityRefreshes.get(canonicalAccountId) === taskPromise) {
                inFlightAntigravityRefreshes.delete(canonicalAccountId);
            }
        }
    }

    function triggerAutoAntigravityRefreshBestEffort({
        vaultStore,
        accountId,
        user,
        isAdminUser = false,
        ip = null,
        trigger = 'auto'
    }) {
        if (isClosingGateway || autoRefreshAntigravityOnSync === false) return;
        const hasPluginCap = Boolean(getAntigravityCapability()?.probeAndEnsureAntigravityEligibility);
        const canProbe = typeof probeAntigravityImpl === 'function'
            || (hasPluginCap && Boolean(process.env.ANTIGRAVITY_OAUTH_CLIENT_SECRET || process.env.COCKPIT_TOOLS_DIR));
        if (!canProbe || !vaultStore || !accountId) return;

        void (async () => {
            if (isClosingGateway) return;
            const summary = typeof vaultStore.getAccount === 'function'
                ? await vaultStore.getAccount(accountId).catch(() => null)
                : null;
            if (!summary || !summary.hasRt) return;
            const needsCheck = Boolean(
                summary.validationRequired
                || summary.eligibility === 'verification'
                || !summary.eligibility
            );
            if (!needsCheck || isClosingGateway) return;
            const vaultRunner = getVaultStreamRunner();
            await executeAntigravityEligibilityRefresh({
                vaultStore,
                vaultRunner,
                accountId: summary.id || accountId,
                user,
                isAdminUser,
                ip,
                trigger
            });
        })().catch(() => {
            // Best-effort background refresh; never disrupts session stop or local push
        });
    }

    async function requireVaultStore(res) {
        let store = null;
        try {
            store = await getVaultStore();
        } catch {
            sendJson(res, 503, { error: 'Account Vault 初始化失败', code: 'vault_not_configured' });
            return null;
        }
        if (!store) {
            sendJson(res, 503, { error: 'Account Vault 未配置', code: 'vault_not_configured' });
            return null;
        }
        return store;
    }

    function buildBackendHeaders(extra = {}) {
        const headers = { ...extra };
        if (effectiveInternalToken) {
            headers['X-Camoufox-Internal-Token'] = effectiveInternalToken;
        }
        return headers;
    }

    async function drainRemainingTelemetryStreamBestEffort(req, maxDrainBytes = 64 * 1024) {
        if (!req || req.readableEnded || req.destroyed) return;
        await new Promise((resolve) => {
            let drained = 0;
            const cleanup = () => {
                req.removeListener('data', onData);
                req.removeListener('end', onDone);
                req.removeListener('error', onDone);
                req.removeListener('close', onDone);
            };
            const onData = (chunk) => {
                drained += chunk.length;
                if (drained > maxDrainBytes) {
                    cleanup();
                    try { req.pause(); } catch {}
                    resolve();
                }
            };
            const onDone = () => {
                cleanup();
                resolve();
            };
            req.on('data', onData);
            req.once('end', onDone);
            req.once('error', onDone);
            req.once('close', onDone);
            try { req.resume(); } catch { onDone(); }
        });
    }

    async function readTelemetryRequestBody(req, maxBytes = 2 * 1024 * 1024) {
        const rawEnc = String(req.headers['content-encoding'] || 'identity').trim().toLowerCase() || 'identity';
        const syncDictSha = normalizeDictSha256(req.headers['x-sync-dict-sha256']);
        const legacyDictSha = normalizeDictSha256(req.headers['x-zstd-dict-sha256']);
        const dictSha256 = syncDictSha || legacyDictSha || null;

        if (rawEnc === 'identity') {
            const wireBuf = await readRawBody(req, maxBytes);
            let json;
            try {
                const text = wireBuf.toString('utf8');
                json = text ? JSON.parse(text) : {};
            } catch {
                throw Object.assign(new Error('无效的 JSON 请求体'), { status: 400 });
            }
            return {
                json,
                rawBuf: wireBuf,
                rawBytes: wireBuf.length,
                compressedBytes: wireBuf.length,
                codec: 'identity',
                dictSha256: null
            };
        }

        if (rawEnc !== 'zstd' && rawEnc !== 'zstd-dict' && rawEnc !== 'zstd-ldm' && rawEnc !== 'zstd-16m-ldm') {
            await drainRemainingTelemetryStreamBestEffort(req);
            throw Object.assign(new Error(`Unsupported Content-Encoding: ${rawEnc}`), {
                status: 415,
                code: 'UNSUPPORTED_ENCODING'
            });
        }

        const requiresDict = rawEnc === 'zstd-dict' || rawEnc === 'zstd-16m-ldm' || Boolean(dictSha256);
        let largeDictEntry = null;
        let duplexDictEntry = null;
        if (requiresDict) {
            if (!dictSha256) {
                await drainRemainingTelemetryStreamBestEffort(req);
                throw Object.assign(new Error('缺少有效的字典 SHA-256 请求头'), {
                    status: 400,
                    code: 'INVALID_COMPRESSED_BODY'
                });
            }
            largeDictEntry = syncDictCatalog.getDict(dictSha256);
            if (!largeDictEntry) {
                duplexDictEntry = telemetryDuplex.getDict(dictSha256);
            }
            if (!largeDictEntry && !duplexDictEntry) {
                await drainRemainingTelemetryStreamBestEffort(req);
                throw Object.assign(new Error('dict_missing'), {
                    status: 428,
                    code: 'dict_missing',
                    dictSha256
                });
            }
        }

        // Delegate 32 KiB client-trained zstd-dict payloads to telemetryDuplex so server rxDictHits/rxRawBytes stats stay exact
        if (!largeDictEntry && duplexDictEntry) {
            const wireBuf = await readRawBody(req, Math.max(maxBytes * 2, 4 * 1024 * 1024), {
                onBytes: recordGatewayRxBytes
            });
            let decompressed;
            try {
                decompressed = telemetryDuplex.decompressPayload(wireBuf, {
                    encoding: 'zstd-dict',
                    dictSha256,
                    maxOutputBytes: maxBytes
                });
            } catch (err) {
                if (err?.code === 'ERR_ZSTD_OUTPUT_LIMIT') {
                    throw Object.assign(new Error('请求体超过大小限制'), { status: 413, code: 'PAYLOAD_TOO_LARGE' });
                }
                throw Object.assign(new Error('无效的压缩请求体'), { status: 400, code: 'INVALID_COMPRESSED_BODY' });
            }
            let json;
            try {
                const text = decompressed.body.toString('utf8');
                json = text ? JSON.parse(text) : {};
            } catch {
                throw Object.assign(new Error('无效的 JSON 请求体'), { status: 400 });
            }
            return {
                json,
                rawBuf: decompressed.body,
                rawBytes: decompressed.rawBytes,
                compressedBytes: decompressed.compressedBytes,
                codec: 'zstd-dict',
                dictSha256: decompressed.dictSha256
            };
        }

        const chosenDictBuf = largeDictEntry?.dict || null;
        const maxWireBytes = Math.max(maxBytes * 2, 4 * 1024 * 1024);
        let compressedBytes = 0;
        const wireLimiter = createByteLimitTransform({
            maxBytes: maxWireBytes,
            errorCode: 'ERR_ZSTD_WIRE_LIMIT',
            errorStatus: 413,
            errorMessage: '请求体超过大小限制',
            onChunk: (n) => {
                compressedBytes += n;
                recordGatewayRxBytes(n);
            }
        });
        const decompressor = createSyncZstdDecompressStream({
            dict: chosenDictBuf,
            windowLogMax: SYNC_LDM_WINDOW_LOG
        });
        const outputLimiter = createByteLimitTransform({
            maxBytes,
            errorCode: 'ERR_ZSTD_OUTPUT_LIMIT',
            errorStatus: 413,
            errorMessage: '请求体超过大小限制'
        });

        const outChunks = [];
        outputLimiter.on('data', (chunk) => outChunks.push(chunk));

        try {
            await new Promise((resolve, reject) => {
                pipeline(req, wireLimiter, decompressor, outputLimiter, (err) => {
                    if (err) reject(err);
                    else resolve();
                });
            });
        } catch (err) {
            await drainRemainingTelemetryStreamBestEffort(req);
            if (err?.code === 'ERR_ZSTD_OUTPUT_LIMIT' || err?.code === 'ERR_ZSTD_WIRE_LIMIT' || err?.status === 413) {
                throw Object.assign(new Error('请求体超过大小限制'), { status: 413, code: 'PAYLOAD_TOO_LARGE' });
            }
            throw Object.assign(new Error('无效的压缩请求体'), { status: 400, code: 'INVALID_COMPRESSED_BODY' });
        }

        const rawBuf = Buffer.concat(outChunks);
        let json;
        try {
            const text = rawBuf.toString('utf8');
            json = text ? JSON.parse(text) : {};
        } catch {
            throw Object.assign(new Error('无效的 JSON 请求体'), { status: 400 });
        }

        if (largeDictEntry) {
            largeTelemetryStats.rxLargeDictHits += 1;
            largeTelemetryStats.rxRawBytes += rawBuf.length;
            largeTelemetryStats.rxCompressedBytes += compressedBytes;
        }

        const resolvedCodec = largeDictEntry
            ? 'zstd-16m-ldm'
            : (rawEnc === 'zstd-ldm' ? 'zstd-ldm' : 'zstd');

        return {
            json,
            rawBuf,
            rawBytes: rawBuf.length,
            compressedBytes,
            codec: resolvedCodec,
            dictSha256: largeDictEntry ? dictSha256 : null
        };
    }

    function sendTelemetryJson(req, res, statusCode, payload, extraHeaders = {}) {
        applySyncDictResponseHeaders(res);
        const rawBuf = Buffer.from(JSON.stringify(payload), 'utf8');
        const headers = {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'SAMEORIGIN',
            'Referrer-Policy': 'no-referrer',
            ...extraHeaders
        };

        const serverTxDict = telemetryDuplex.getTxDict();
        if (serverTxDict) {
            headers['X-Zstd-Server-Dict-Sha256'] = serverTxDict.sha256;
            headers['X-Zstd-Server-Dict-Gen'] = String(serverTxDict.gen);
        }

        const acceptTokens = String(req.headers['accept-encoding'] || '')
            .toLowerCase()
            .split(',')
            .map((t) => t.split(';')[0].trim())
            .filter(Boolean);
        const acceptsZstd16m = acceptTokens.includes('zstd-16m-ldm');
        const acceptsZstdDict = acceptTokens.includes('zstd-dict');
        const acceptsZstd = acceptTokens.includes('zstd');
        const acceptSyncDictSha = normalizeDictSha256(req.headers['x-sync-accept-dict-sha256']);
        const acceptDictSha = String(req.headers['x-zstd-accept-dict-sha256'] || '').trim().toLowerCase();

        let outBuf = rawBuf;
        const largeSyncDict = (acceptsZstd16m && acceptSyncDictSha)
            ? syncDictCatalog.getDict(acceptSyncDictSha)
            : null;
        if (largeSyncDict && rawBuf.length >= 64) {
            try {
                const comp = zlib.zstdCompressSync(rawBuf, {
                    dictionary: largeSyncDict.dict,
                    params: buildSyncZstdCompressParams({
                        dictLength: largeSyncDict.dict.length,
                        level: 3,
                        windowLog: SYNC_LDM_WINDOW_LOG,
                        ldm: true
                    })
                });
                if (comp.length < rawBuf.length) {
                    outBuf = comp;
                    headers['Content-Encoding'] = 'zstd-16m-ldm';
                    headers['X-Sync-Payload-Dict-Sha256'] = largeSyncDict.sha256;
                    headers['X-Zstd-Dict-Sha256'] = largeSyncDict.sha256;
                    headers['X-Zstd-Raw-Bytes'] = String(rawBuf.length);
                    largeTelemetryStats.txLargeDictHits += 1;
                    largeTelemetryStats.txRawBytes += rawBuf.length;
                    largeTelemetryStats.txCompressedBytes += comp.length;
                }
            } catch {
                outBuf = rawBuf;
            }
        } else if (acceptsZstdDict && acceptDictSha && telemetryDuplex.getDict(acceptDictSha)) {
            try {
                const comp = telemetryDuplex.compressPayload(rawBuf, {
                    preferredDictSha256: acceptDictSha,
                    feedToTrainer: false,
                    allowDict: true,
                    forceDict: true
                });
                if (comp.encoding === 'zstd-dict') {
                    outBuf = comp.body;
                    headers['Content-Encoding'] = 'zstd-dict';
                    headers['X-Zstd-Dict-Sha256'] = comp.dictSha256;
                    headers['X-Zstd-Dict-Gen'] = String(comp.dictGen);
                    headers['X-Zstd-Raw-Bytes'] = String(comp.rawBytes);
                }
            } catch {
                outBuf = rawBuf;
            }
        } else if (acceptsZstd && rawBuf.length >= 64) {
            try {
                const comp = telemetryDuplex.compressPayload(rawBuf, {
                    feedToTrainer: false,
                    allowDict: false
                });
                if (comp.encoding === 'zstd') {
                    outBuf = comp.body;
                    headers['Content-Encoding'] = 'zstd';
                    headers['X-Zstd-Raw-Bytes'] = String(comp.rawBytes);
                }
            } catch {
                outBuf = rawBuf;
            }
        }

        headers['Content-Length'] = String(outBuf.length);
        for (const [k, v] of Object.entries(headers)) {
            res.setHeader(k, v);
        }
        res.writeHead(statusCode);
        res.end(outBuf);
    }

    const LOCAL_LEASE_TTL_MS = 5 * 60 * 1000;
    const localLeases = new Map();
    const inFlightSyncPulls = new Set();
    const profileSyncRevisions = new Map(); // profileId -> { contentDigest, archiveSha256 }
    const maxConcurrentSyncUploads = Math.max(
        1,
        Number(process.env.CAMOUFOX_MAX_CONCURRENT_SYNC_UPLOADS) || 2
    );
    const configuredUpMbps = Math.max(1, Number(bandwidthUpMbps) || DEFAULT_BANDWIDTH_UP_MBPS);
    const configuredDownMbps = Math.max(1, Number(bandwidthDownMbps) || DEFAULT_BANDWIDTH_DOWN_MBPS);
    let activeSyncUploads = 0;
    let activeSyncDownloads = 0;
    let activeReleaseDownloads = 0;
    let ewmaUploadMs = 0;
    let ewmaUploadBps = 0;

    // 3-second sliding window gateway byte counters + Linux /proc/net/dev NIC sampler
    const rxSamples = [];
    const txSamples = [];
    let prevNicSample = enableHostNicMeter ? readLinuxHostNicTotals() : null;
    let cachedNicRates = { at: 0, rxBps: 0, txBps: 0 };

    function pruneAndSumWindow(arr, now) {
        const cutoff = now - WATERMARK_WINDOW_MS;
        let i = 0;
        while (i < arr.length && arr[i].t < cutoff) i += 1;
        if (i > 0) arr.splice(0, i);
        let sum = 0;
        for (let j = 0; j < arr.length; j += 1) sum += arr[j].b;
        const spanMs = arr.length > 0 ? Math.max(1000, now - arr[0].t) : WATERMARK_WINDOW_MS;
        return (sum * 1000) / spanMs;
    }

    function recordGatewayRxBytes(n) {
        const b = Number(n) || 0;
        if (b <= 0) return;
        const now = Date.now();
        rxSamples.push({ t: now, b });
        if (rxSamples.length > 256) pruneAndSumWindow(rxSamples, now);
    }

    function recordGatewayTxBytes(n) {
        const b = Number(n) || 0;
        if (b <= 0) return;
        const now = Date.now();
        txSamples.push({ t: now, b });
        if (txSamples.length > 256) pruneAndSumWindow(txSamples, now);
    }

    function sampleHostNicRates(now) {
        if (!enableHostNicMeter || process.platform !== 'linux') {
            return { rxBps: 0, txBps: 0, active: false };
        }
        if (now - cachedNicRates.at < NIC_SAMPLE_MIN_INTERVAL_MS) {
            return { rxBps: cachedNicRates.rxBps, txBps: cachedNicRates.txBps, active: true };
        }
        const cur = readLinuxHostNicTotals();
        if (!cur) return { rxBps: 0, txBps: 0, active: false };
        if (prevNicSample && cur.at > prevNicSample.at) {
            const dtSec = (cur.at - prevNicSample.at) / 1000;
            const dRx = Math.max(0, cur.rxTotal - prevNicSample.rxTotal);
            const dTx = Math.max(0, cur.txTotal - prevNicSample.txTotal);
            cachedNicRates = {
                at: cur.at,
                rxBps: dtSec > 0 ? dRx / dtSec : 0,
                txBps: dtSec > 0 ? dTx / dtSec : 0
            };
        } else {
            cachedNicRates.at = cur.at;
        }
        prevNicSample = cur;
        return { rxBps: cachedNicRates.rxBps, txBps: cachedNicRates.txBps, active: true };
    }

    function recordSyncUploadMetrics(durationMs, wireBytes) {
        const dur = Math.max(1, Number(durationMs) || 1);
        const bytes = Math.max(0, Number(wireBytes) || 0);
        const alpha = 0.3;
        ewmaUploadMs = ewmaUploadMs > 0 ? (ewmaUploadMs * (1 - alpha) + dur * alpha) : dur;
        if (bytes > 0) {
            const bps = (bytes * 1000) / dur;
            ewmaUploadBps = ewmaUploadBps > 0 ? (ewmaUploadBps * (1 - alpha) + bps * alpha) : bps;
        }
    }

    function getSyncLoadSnapshot() {
        const now = Date.now();
        const gwRxBps = pruneAndSumWindow(rxSamples, now);
        const gwTxBps = pruneAndSumWindow(txSamples, now);
        const nic = sampleHostNicRates(now);
        const rxBps = Math.max(gwRxBps, nic.rxBps);
        const txBps = Math.max(gwTxBps, nic.txBps);
        const activeStreamsCount = getTotalActiveStreamCount();
        const totalDownloads = activeSyncDownloads + activeReleaseDownloads;
        const policy = computeBandwidthWatermarkPolicy({
            upMbps: configuredUpMbps,
            downMbps: configuredDownMbps,
            txBps,
            rxBps,
            activeUploads: activeSyncUploads,
            activeDownloads: totalDownloads,
            activeStreams: activeStreamsCount,
            maxConcurrentUploads: maxConcurrentSyncUploads,
            ewmaUploadMs,
            highWatermark: bandwidthHighWatermark,
            criticalWatermark: bandwidthCriticalWatermark
        });
        return {
            ok: true,
            busy: policy.busy,
            level: policy.level,
            activeUploads: activeSyncUploads,
            activeDownloads: totalDownloads,
            activeReleaseDownloads,
            activeStreams: activeStreamsCount,
            maxConcurrentUploads: maxConcurrentSyncUploads,
            ewmaUploadMs: Math.round(ewmaUploadMs),
            ewmaUploadBps: Math.round(ewmaUploadBps),
            recommendedUploadBps: policy.recommendedUploadBps,
            recommendedDownloadBps: policy.recommendedDownloadBps,
            recommendedDelayMs: policy.recommendedDelayMs,
            bandwidth: {
                upMbps: policy.upMbps,
                downMbps: policy.downMbps,
                upCapBps: policy.upCapBps,
                downCapBps: policy.downCapBps,
                txBps: policy.txBps,
                rxBps: policy.rxBps,
                txWatermarkPct: policy.txWatermarkPct,
                rxWatermarkPct: policy.rxWatermarkPct,
                watermarkPct: policy.watermarkPct,
                highWatermarkPct: policy.highWatermarkPct,
                criticalWatermarkPct: policy.criticalWatermarkPct,
                source: nic.active ? 'nic+gateway' : 'gateway'
            },
            timestamp: new Date(now).toISOString()
        };
    }

    function getActiveLocalLease(profileId) {
        const key = String(profileId || '').trim();
        if (!key) return null;
        const lease = localLeases.get(key);
        if (!lease) return null;
        if (lease.expiresAt <= Date.now()) {
            localLeases.delete(key);
            return null;
        }
        return lease;
    }

    function acquireLocalLease(profileId, leaseUser, { machineName = '', leaseToken = '', baseArchiveSha256 = '' } = {}) {
        const key = String(profileId || '').trim();
        const now = Date.now();
        const nowIso = new Date(now).toISOString();
        const existing = getActiveLocalLease(key);
        const cleanToken = String(leaseToken || '').trim();
        const reuseExisting = Boolean(existing && existing.userId === leaseUser.id && cleanToken && existing.leaseToken === cleanToken);
        const record = {
            profileId: key,
            leaseToken: reuseExisting ? existing.leaseToken : (cleanToken || crypto.randomBytes(16).toString('hex')),
            userId: leaseUser.id,
            username: leaseUser.username,
            machineName: String(machineName || '').trim().slice(0, 128) || (reuseExisting ? existing.machineName : ''),
            baseArchiveSha256: String(baseArchiveSha256 || '').trim().toLowerCase() || (reuseExisting ? existing.baseArchiveSha256 : ''),
            acquiredAt: reuseExisting ? existing.acquiredAt : nowIso,
            lastHeartbeatAt: nowIso,
            expiresAt: now + LOCAL_LEASE_TTL_MS
        };
        localLeases.set(key, record);
        return record;
    }

    function releaseLocalLease(profileId, { leaseToken = '' } = {}) {
        const key = String(profileId || '').trim();
        if (!key) return false;
        const cleanToken = String(leaseToken || '').trim();
        if (cleanToken) {
            const cur = localLeases.get(key);
            if (!cur || cur.leaseToken !== cleanToken) return false;
        }
        return localLeases.delete(key);
    }

    function clearLocalLeasesForUser(userId) {
        for (const [pid, lease] of localLeases.entries()) {
            if (lease.userId === userId) localLeases.delete(pid);
        }
    }

    function publicLeaseView(lease, { includeToken = false } = {}) {
        if (!lease) return null;
        return {
            profileId: lease.profileId,
            userId: lease.userId,
            username: lease.username,
            machineName: lease.machineName || null,
            acquiredAt: lease.acquiredAt,
            lastHeartbeatAt: lease.lastHeartbeatAt,
            ...(includeToken ? { leaseToken: lease.leaseToken, baseArchiveSha256: lease.baseArchiveSha256 || null } : {})
        };
    }

    // Short-TTL cache for profileId -> { id, project_id, proxy_id } to avoid hammering backend RPC every 5s per viewer
    let profileMetaCache = { at: 0, map: new Map() };
    function invalidateProfileCache() {
        profileMetaCache = { at: 0, map: new Map() };
    }
    function updateProfileCacheFromList(list) {
        const next = new Map();
        for (const p of Array.isArray(list) ? list : []) {
            if (p && p.id) {
                next.set(p.id, {
                    id: p.id,
                    project_id: p.project_id ?? null,
                    proxy_id: p.proxy_id ?? null
                });
            }
        }
        profileMetaCache = { at: Date.now(), map: next };
        return next;
    }
    async function getProfileMeta(profileId, { forceRefresh = false } = {}) {
        const now = Date.now();
        if (!forceRefresh && profileMetaCache.at > 0 && (now - profileMetaCache.at) < PROFILE_CACHE_TTL_MS) {
            return profileMetaCache.map.get(profileId) || null;
        }
        const allProfiles = await callStudioRpc('profiles', {});
        const map = updateProfileCacheFromList(allProfiles);
        return map.get(profileId) || null;
    }

    // Short-TTL cache for backend /api/health strictNoDirectEgress handshake
    let healthCache = { at: 0, value: null };
    async function fetchBackendHealth({ force = false } = {}) {
        if (typeof backendRpc === 'function') {
            return {
                backendOk: true,
                strictNoDirectEgress: disableDirectEgress,
                strictEgressVerified: true
            };
        }
        const now = Date.now();
        if (!force && healthCache.value && (now - healthCache.at) < HEALTH_CACHE_TTL_MS) {
            return healthCache.value;
        }
        let result = {
            backendOk: false,
            strictNoDirectEgress: false,
            strictEgressVerified: !disableDirectEgress
        };
        try {
            const h = await fetch(`${backendUrl}/api/health`, {
                headers: buildBackendHeaders(),
                signal: AbortSignal.timeout(2500)
            });
            const body = await h.json().catch(() => ({}));
            const strictReported = body?.strictNoDirectEgress === true;
            result = {
                backendOk: h.ok,
                strictNoDirectEgress: strictReported,
                strictEgressVerified: h.ok && (!disableDirectEgress || strictReported)
            };
        } catch {
            result = {
                backendOk: false,
                strictNoDirectEgress: false,
                strictEgressVerified: !disableDirectEgress
            };
        }
        healthCache = { at: now, value: result };
        return result;
    }

    async function callStudioRpc(method, params = {}, options = {}) {
        const rawTimeout = options?.timeoutMs;
        const hasCustomTimeout = Number.isFinite(Number(rawTimeout)) && Number(rawTimeout) > 0;
        const timeoutMs = hasCustomTimeout
            ? Number(rawTimeout)
            : (method === 'launch' || method === 'vault_session_launch'
                ? 60_000
                : (method === 'vault_session_stop' ? 30_000 : 15_000));
        if (typeof backendRpc === 'function') {
            return hasCustomTimeout
                ? backendRpc(method, params, { timeoutMs })
                : backendRpc(method, params);
        }
        const res = await fetch(`${backendUrl}/rpc`, {
            method: 'POST',
            headers: buildBackendHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({ method, params }),
            signal: AbortSignal.timeout(timeoutMs)
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            const err = new Error(data?.message || data?.error || `Studio RPC "${method}" failed (${res.status})`);
            err.status = res.status;
            err.code = data?.code || null;
            throw err;
        }
        return data?.result;
    }

    const backendVerifiedDicts = new Map();

    async function loadTrainSyncDictModule() {
        const candidates = [
            path.resolve(__dirname, '..', 'scripts', 'train-sync-dict.mjs'),
            path.resolve(__dirname, '..', '..', 'ops', 'scripts', 'train-sync-dict.mjs')
        ];
        for (const candidate of candidates) {
            if (fs.existsSync(candidate)) {
                return import(pathToFileURL(candidate).href);
            }
        }
        throw new Error(`Unable to locate train-sync-dict.mjs from ${__dirname}`);
    }

    async function ensureBackendHasSyncDict(dictSha256, { forcePush = false, timeoutMs = 30_000 } = {}) {
        const cleanSha = normalizeDictSha256(dictSha256);
        if (!cleanSha || typeof backendRpc === 'function') return null;
        const dictEntry = syncDictCatalog.getDict(cleanSha);
        if (!dictEntry) {
            throw Object.assign(new Error('dict_missing'), {
                status: 428,
                code: 'ERR_ZSTD_DICT_MISSING',
                dictSha256: cleanSha
            });
        }
        const now = Date.now();
        const verifiedAt = backendVerifiedDicts.get(cleanSha) || 0;
        if (!forcePush && verifiedAt > 0 && (now - verifiedAt) < 15_000) {
            return dictEntry;
        }
        if (!forcePush) {
            try {
                const headRes = await fetch(`${backendUrl}/internal/sync/dict/${cleanSha}`, {
                    method: 'HEAD',
                    headers: buildBackendHeaders(),
                    signal: AbortSignal.timeout(5_000)
                });
                try { await headRes.arrayBuffer(); } catch {}
                if (headRes.status === 200) {
                    backendVerifiedDicts.set(cleanSha, now);
                    return dictEntry;
                }
            } catch {
                // fall through to PUT push
            }
        }
        const putRes = await fetch(`${backendUrl}/internal/sync/dict/${cleanSha}`, {
            method: 'PUT',
            headers: buildBackendHeaders({
                'Content-Type': 'application/zstd',
                'Content-Length': String(dictEntry.dict.length),
                'X-Sync-Dict-Sha256': cleanSha
            }),
            body: dictEntry.dict,
            signal: AbortSignal.timeout(timeoutMs)
        });
        if (!putRes.ok) {
            const errText = await putRes.text().catch(() => '');
            throw Object.assign(
                new Error(`Failed to push 16M sync dictionary to Studio backend (${putRes.status}): ${errText.slice(0, 200)}`),
                { status: 502 }
            );
        }
        try { await putRes.arrayBuffer(); } catch {}
        backendVerifiedDicts.set(cleanSha, Date.now());
        return dictEntry;
    }

    async function openBackendProfileExportStream({
        profileId,
        clientContentDigest = '',
        metadataOnly = false,
        dictSha256 = null,
        timeoutMs = SYNC_STREAM_TIMEOUT_MS,
        _retriedDict = false
    } = {}) {
        if (typeof backendRpc === 'function') {
            // Test-mode mock backendRpc adapter: converts mock RPC output into a live CFX2 stream
            const rpcRes = await callStudioRpc(
                'export_profile_sync_bundle',
                {
                    profileId,
                    ...(metadataOnly ? { metadataOnly: true } : {}),
                    ...(/^[0-9a-f]{64}$/.test(clientContentDigest) ? { clientContentDigest } : {})
                },
                { timeoutMs }
            );
            const rawBundle = (rpcRes && typeof rpcRes === 'object' && rpcRes.bundle && !rpcRes.format)
                ? rpcRes.bundle
                : rpcRes;
            if (!rawBundle || typeof rawBundle !== 'object') {
                return { bundle: null, archiveUnchanged: false, hasPayloadStream: false, dictSha256: null, ldm: true, payloadStream: null };
            }
            const rawArch = rawBundle.archiveBuffer
                || (typeof rawBundle.dataArchiveBase64 === 'string' && rawBundle.dataArchiveBase64.length > 0
                    ? Buffer.from(rawBundle.dataArchiveBase64, 'base64')
                    : null);
            if (!rawArch || rawBundle.archiveUnchanged) {
                return {
                    bundle: { ...rawBundle, dataArchiveBase64: null },
                    archiveUnchanged: Boolean(rawBundle.archiveUnchanged || metadataOnly),
                    hasPayloadStream: false,
                    dictSha256: null,
                    ldm: true,
                    payloadStream: null
                };
            }
            const dictEntry = dictSha256 ? syncDictCatalog.getDict(dictSha256) : null;
            if (dictEntry && detectSyncArchiveCodecMagic(rawArch) === 'tar.zst') {
                // Re-stream through dict-enabled compressor so mock backendRpc tests also verify 16M dict decoding
                const decomp = createSyncZstdDecompressStream();
                const comp = createSyncZstdCompressStream({ dict: dictEntry.dict, ldm: true });
                Readable.from([rawArch]).pipe(decomp).pipe(comp);
                return {
                    bundle: { ...rawBundle, dataArchiveBase64: null, dataArchiveCodec: 'tar.zst', dataArchiveDictSha256: dictEntry.sha256 },
                    archiveUnchanged: false,
                    hasPayloadStream: true,
                    dictSha256: dictEntry.sha256,
                    ldm: true,
                    payloadStream: comp
                };
            }
            return {
                bundle: { ...rawBundle, dataArchiveBase64: null },
                archiveUnchanged: false,
                hasPayloadStream: true,
                dictSha256: null,
                ldm: true,
                payloadStream: Readable.from([rawArch])
            };
        }

        const cleanDictSha = normalizeDictSha256(dictSha256);
        if (cleanDictSha && !metadataOnly) {
            await ensureBackendHasSyncDict(cleanDictSha);
        }

        const parsedBackend = new URL(`${backendUrl}/internal/sync/export-stream`);
        const transport = parsedBackend.protocol === 'https:' ? https : http;
        const reqBody = Buffer.from(JSON.stringify({
            profileId,
            ...(metadataOnly ? { metadataOnly: true } : {}),
            ...(/^[0-9a-f]{64}$/.test(clientContentDigest) ? { clientContentDigest } : {}),
            dictSha256: cleanDictSha || null
        }), 'utf8');

        const backendRes = await new Promise((resolve, reject) => {
            const bReq = transport.request({
                protocol: parsedBackend.protocol,
                hostname: parsedBackend.hostname,
                port: parsedBackend.port || (parsedBackend.protocol === 'https:' ? 443 : 80),
                path: `${parsedBackend.pathname}${parsedBackend.search}`,
                method: 'POST',
                timeout: timeoutMs,
                headers: buildBackendHeaders({
                    'Content-Type': 'application/json; charset=utf-8',
                    'Content-Length': String(reqBody.length),
                    Accept: `${SYNC_STREAM_CONTENT_TYPE}, application/json`
                })
            }, (bRes) => resolve(bRes));
            bReq.on('timeout', () => bReq.destroy(new Error('Studio backend export-stream timed out')));
            bReq.on('error', reject);
            bReq.end(reqBody);
        });

        const bStatus = backendRes.statusCode || 0;
        const bCt = String(backendRes.headers['content-type'] || '').toLowerCase();
        if (bStatus === 428 && cleanDictSha && !_retriedDict) {
            backendRes.resume();
            backendVerifiedDicts.delete(cleanDictSha);
            await ensureBackendHasSyncDict(cleanDictSha, { forcePush: true });
            return openBackendProfileExportStream({
                profileId,
                clientContentDigest,
                metadataOnly,
                dictSha256: cleanDictSha,
                timeoutMs,
                _retriedDict: true
            });
        }
        if (bStatus !== 200 || !bCt.includes(SYNC_STREAM_CONTENT_TYPE)) {
            const errChunks = [];
            for await (const c of backendRes) errChunks.push(c);
            let errJson = null;
            try { errJson = JSON.parse(Buffer.concat(errChunks).toString('utf8')); } catch {}
            const err = new Error(errJson?.message || errJson?.error || `Studio export-stream failed (HTTP ${bStatus})`);
            err.status = bStatus || 502;
            err.code = errJson?.code || null;
            throw err;
        }

        const parsedHdr = await readSyncStreamHeader(backendRes);
        return {
            bundle: parsedHdr.meta?.bundle || null,
            archiveUnchanged: Boolean(parsedHdr.meta?.archiveUnchanged || parsedHdr.meta?.bundle?.archiveUnchanged),
            hasPayloadStream: parsedHdr.hasPayloadStream,
            dictSha256: parsedHdr.dictSha256,
            ldm: parsedHdr.ldm,
            payloadStream: parsedHdr.payloadStream
        };
    }

    async function pipeBackendProfileImportStream({
        bundle,
        payloadStream = null,
        dictSha256 = null,
        ldm = true,
        mode = 'upsert',
        targetProjectId = null,
        allowCreateProject = true,
        allowCreateProxy = true,
        dataOnly = false,
        timeoutMs = SYNC_STREAM_TIMEOUT_MS
    } = {}) {
        if (typeof backendRpc === 'function') {
            // Test-mode mock backendRpc adapter
            let bundleForMock = { ...bundle, dataArchiveBase64: null };
            if (payloadStream) {
                let sourceStream = payloadStream;
                if (dictSha256) {
                    const dictEntry = syncDictCatalog.getDict(dictSha256);
                    if (!dictEntry) {
                        try { payloadStream.destroy(); } catch {}
                        throw Object.assign(new Error('dict_missing'), { status: 428, code: 'ERR_ZSTD_DICT_MISSING', dictSha256 });
                    }
                    // Convert dict-compressed stream to dict-less Zstd stream for legacy mock importProfileSyncBundle
                    const decomp = createSyncZstdDecompressStream({ dict: dictEntry.dict });
                    const recomp = createSyncZstdCompressStream({ dict: null, ldm: true });
                    sourceStream = payloadStream.pipe(decomp).pipe(recomp);
                }
                const chunks = [];
                for await (const c of sourceStream) chunks.push(c);
                const archBuf = Buffer.concat(chunks);
                if (archBuf.length > 0) {
                    bundleForMock = {
                        ...bundleForMock,
                        dataArchiveCodec: bundle.dataArchiveCodec || 'tar.zst',
                        dataArchiveBytes: archBuf.length,
                        dataArchiveSha256: crypto.createHash('sha256').update(archBuf).digest('hex'),
                        dataArchiveBase64: archBuf.toString('base64')
                    };
                }
            }
            return await callStudioRpc(
                'import_profile_sync_bundle',
                {
                    bundle: bundleForMock,
                    mode,
                    targetProjectId,
                    allowCreateProject,
                    allowCreateProxy,
                    dataOnly
                },
                { timeoutMs }
            );
        }

        const cleanDictSha = payloadStream ? normalizeDictSha256(dictSha256) : null;
        if (cleanDictSha) {
            await ensureBackendHasSyncDict(cleanDictSha);
        }

        const parsedBackend = new URL(`${backendUrl}/internal/sync/import-stream`);
        const transport = parsedBackend.protocol === 'https:' ? https : http;
        const { headerBuf } = encodeSyncStreamHeader({
            meta: {
                bundle: { ...bundle, dataArchiveBase64: null },
                mode,
                targetProjectId,
                allowCreateProject,
                allowCreateProxy,
                dataOnly
            },
            hasPayloadStream: Boolean(payloadStream),
            dictSha256: cleanDictSha,
            ldm
        });
        const outboundStream = createSyncEnvelopeReadStream({
            headerBuf,
            payloadStream
        });

        return await new Promise((resolve, reject) => {
            let settled = false;
            const finish = (fn, val) => {
                if (settled) return;
                settled = true;
                fn(val);
            };
            const bReq = transport.request({
                protocol: parsedBackend.protocol,
                hostname: parsedBackend.hostname,
                port: parsedBackend.port || (parsedBackend.protocol === 'https:' ? 443 : 80),
                path: `${parsedBackend.pathname}${parsedBackend.search}`,
                method: 'POST',
                timeout: timeoutMs,
                headers: buildBackendHeaders({
                    'Content-Type': SYNC_STREAM_CONTENT_TYPE,
                    'Transfer-Encoding': 'chunked',
                    Accept: 'application/json'
                })
            }, (bRes) => {
                const chunks = [];
                bRes.on('data', (c) => chunks.push(c));
                bRes.on('end', () => {
                    const text = Buffer.concat(chunks).toString('utf8');
                    let data = null;
                    try { data = JSON.parse(text); } catch {}
                    const status = bRes.statusCode || 502;
                    if (status !== 200 || !data?.ok) {
                        if (!outboundStream.destroyed) {
                            try { outboundStream.destroy(); } catch {}
                        }
                        const err = new Error(data?.message || data?.error || `Studio import-stream failed (HTTP ${status})`);
                        err.status = status;
                        err.code = data?.code || null;
                        err.dictSha256 = data?.dictSha256 || null;
                        finish(reject, err);
                        return;
                    }
                    finish(resolve, data.result || data);
                });
                bRes.on('error', (e) => finish(reject, e));
            });

            bReq.on('timeout', () => {
                bReq.destroy(new Error('Studio backend import-stream timed out'));
            });
            bReq.on('error', (e) => {
                if (!outboundStream.destroyed) {
                    try { outboundStream.destroy(e); } catch {}
                }
                finish(reject, e);
            });
            outboundStream.on('error', (e) => {
                bReq.destroy(e);
                finish(reject, e);
            });
            outboundStream.pipe(bReq);
        });
    }

    let updater = null;
    let vaultRunnerInstance = null;

    function getTotalActiveStreamCount() {
        const lineACount = typeof streams.listSessions === 'function'
            ? (streams.listSessions() || []).length
            : 0;
        const vaultCount = vaultRunnerInstance && typeof vaultRunnerInstance.listSessions === 'function'
            ? (vaultRunnerInstance.listSessions() || []).length
            : 0;
        return lineACount + vaultCount;
    }

    const streams = streamManager || createCloudStreamManager({
        backendBaseUrl: backendUrl,
        backendRpc: backendRpc || callStudioRpc,
        internalToken: effectiveInternalToken,
        usedDisplays,
        onAudit: (ev) => cloudDb.appendAudit(ev),
        onSessionCountChange: () => {
            try { updater?.notifyStreamCountChanged?.(getTotalActiveStreamCount()); } catch {}
        }
    });

    vaultRunnerInstance = vaultStreamRunner || createVaultStreamRunner({
        vaultStore: resolvedVaultStore,
        getVaultStore: () => resolvedVaultStore,
        backendBaseUrl: backendUrl,
        backendRpc: backendRpc || callStudioRpc,
        internalToken: effectiveInternalToken,
        usedDisplays,
        disableDirectEgress,
        probeProxyImpl,
        rotateProxyImpl,
        allowPrivateProxyHosts,
        tunnelsRegistryPath,
        onAudit: (ev) => cloudDb.appendAudit(ev),
        onSessionCountChange: () => {
            try { updater?.notifyStreamCountChanged?.(getTotalActiveStreamCount()); } catch {}
        }
    });

    function getVaultStreamRunner() {
        return vaultRunnerInstance;
    }

    updater = injectedUpdater || createCloudUpdater({
        appRoot,
        dataDir: effectiveDataDir,
        getActiveStreamCount: () => getTotalActiveStreamCount(),
        onAudit: (action, detail) => {
            if (action && typeof action === 'object') {
                cloudDb.appendAudit(action);
            } else {
                cloudDb.appendAudit({
                    action: String(action || 'updater.event'),
                    target: detail?.releaseId || detail?.filename || null,
                    detail: detail || null
                });
            }
        }
    });

    function userHasActiveStreamOrViewer(userId) {
        if (typeof streams.hasPendingStarts === 'function') {
            if (streams.hasPendingStarts(userId)) return true;
        }
        const list = streams.listSessions();
        for (const sess of list) {
            if (sess.userId === userId) return true;
            const full = streams.getSession(sess.profileId);
            if (!full || !full.wsClients) continue;
            for (const entry of full.wsClients) {
                if (entry && typeof entry === 'object' && 'userId' in entry && entry.userId === userId) {
                    return true;
                }
            }
        }
        return false;
    }

    async function getAllowedProfileIdsForUser(user) {
        const allProfiles = await callStudioRpc('profiles', {});
        updateProfileCacheFromList(allProfiles);
        const allowed = new Set();
        for (const p of Array.isArray(allProfiles) ? allProfiles : []) {
            if (cloudDb.hasProfilePerm(user, p, 'launch')) {
                allowed.add(p.id);
            }
        }
        return allowed;
    }

    async function enforceRevocationForUser(userId, actor, reason) {
        const target = cloudDb.getUserById(userId);
        if (!target || target.disabled || target.banned) {
            for (const [pid, lease] of localLeases.entries()) {
                if (lease.userId === userId) localLeases.delete(pid);
            }
            streams.disconnectUserSockets(userId, null, reason);
            return streams.terminateUserSessions(userId, { reason, actor });
        }
        const hasLocalLease = [...localLeases.values()].some((l) => l.userId === userId);
        if (!userHasActiveStreamOrViewer(userId) && !hasLocalLease) {
            return [];
        }
        const allowedIds = await getAllowedProfileIdsForUser(target);
        for (const [pid, lease] of localLeases.entries()) {
            if (lease.userId === userId && !allowedIds.has(pid)) {
                localLeases.delete(pid);
            }
        }
        // Disconnect any WS viewing a disallowed profile and stop browser sessions started by this user
        for (const sess of streams.listSessions()) {
            if (!allowedIds.has(sess.profileId)) {
                streams.disconnectUserSockets(userId, sess.profileId, reason);
            }
        }
        return streams.terminateUserSessions(userId, {
            reason,
            actor,
            allowedProfileIds: allowedIds
        });
    }

    // Periodic cleanup of expired SQLite sessions, old audit logs, local leases, and login rate-limit map
    const maintenanceTimer = setInterval(() => {
        try { pruneLoginAttempts(); } catch {}
        try {
            const now = Date.now();
            for (const [pid, lease] of localLeases.entries()) {
                if (lease.expiresAt <= now) localLeases.delete(pid);
            }
        } catch {}
        try { cloudDb.cleanupExpired(); } catch {}
    }, 15 * 60 * 1000);
    maintenanceTimer.unref?.();

    async function handleApi(req, res, reqUrl) {
        const pathname = reqUrl.pathname;
        const ip = getClientIp(req, trustProxy);

        // ---- Public Cloud BaaS Session Control Plane (/api/cloud/v1/*) ----
        // Handles its own S2S Bearer / one-time ticket / memory scopedToken auth and Origin checks
        // so cross-origin iframe embeds (which send Sec-Fetch-Site: cross-site) work safely without cookies.
        if (pathname.startsWith('/api/cloud/v1/')) {
            await ensureCloudPluginsReady();
            if (!cloudBaasSessions) {
                sendJson(res, 404, { error: 'Cloud BaaS API not enabled', code: 'cloud_baas_disabled' });
                return;
            }
            await cloudBaasSessions.handleHttpRequest(req, res, reqUrl);
            return;
        }

        if (isPublicBaasMode) {
            await ensureCloudPluginsReady();
            if (pathname === '/api/health' && req.method === 'GET') {
                const upd = updater.getStatus();
                sendJson(res, 200, {
                    ok: true,
                    service: 'camoufox-cloud-gateway',
                    product: gatewayProductId,
                    mode: 'public_baas',
                    executionPolicy: 'cloud_only',
                    allowRawSecretReveal: false,
                    knockRequired: false,
                    plugins: [...loadedPluginsMap.values()].map((p) => p.id),
                    version: upd.version,
                    activeStreams: getTotalActiveStreamCount() + (cloudBaasSessions?.getActiveSessionCount?.() || 0)
                });
                return;
            }
            if (pluginRoutes.length > 0 && pathname.startsWith('/api/ext/')) {
                for (const route of pluginRoutes) {
                    if (route.requireAuth) continue;
                    if (route.method !== '*' && route.method !== req.method) continue;
                    const matched = typeof route.pathOrRegex === 'string'
                        ? pathname === route.pathOrRegex
                        : (route.pathOrRegex instanceof RegExp ? route.pathOrRegex.test(pathname) : false);
                    if (!matched) continue;
                    const handled = await route.handler({ req, res, reqUrl, pathname, ip, sendJson, readJsonBody });
                    if (handled !== false) return;
                }
            }
            req.resume?.();
            sendJson(res, 404, {
                error: 'Not Found',
                code: 'route_disabled_in_public_baas',
                product: gatewayProductId,
                mode: 'public_baas'
            });
            return;
        }

        const isMutating = req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH' || req.method === 'DELETE';

        if (isMutating) {
            if (!isOriginAllowed(req, { requireOrigin: false, allowedOrigins: normalizedAllowedOrigins })) {
                sendJson(res, 403, { error: '跨站请求被拒绝（Origin / Sec-Fetch-Site 校验失败）' });
                return;
            }
            if (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH') {
                const contentLength = Number(req.headers['content-length'] || 0);
                const hasTransferEncoding = Boolean(req.headers['transfer-encoding']);
                const hasBody = contentLength > 0 || hasTransferEncoding;
                const isBinaryUploadPath = pathname === '/api/admin/update/upload'
                    || pathname === '/api/admin/releases/publish'
                    || pathname === '/api/telemetry/dict';
                const isSyncBinaryPath = pathname === '/api/admin/sync/push-profile'
                    || pathname === '/api/sync/push-profile'
                    || /^\/api\/workspaces\/accounts\/[^/]+\/local\/push$/.test(pathname);
                if (hasBody) {
                    const ctOk = isBinaryUploadPath
                        ? hasBinaryUploadContentType(req)
                        : isSyncBinaryPath
                            ? (hasSyncBinaryContentType(req) || hasJsonContentType(req))
                            : hasJsonContentType(req);
                    if (!ctOk) {
                        sendJson(res, 415, {
                            error: isBinaryUploadPath
                                ? '上传接口必须使用 application/gzip、application/octet-stream 或 application/json'
                                : isSyncBinaryPath
                                    ? `同步推送接口必须使用 ${SYNC_STREAM_CONTENT_TYPE}、${SYNC_FRAME_CONTENT_TYPE}、application/octet-stream 或 application/json`
                                    : '请求必须使用 Content-Type: application/json'
                        });
                        return;
                    }
                }
            }
        }

        if (pathname === '/api/health' && req.method === 'GET') {
            await ensureCloudPluginsReady();
            const health = await fetchBackendHealth({ force: true });
            const upd = updater.getStatus();
            sendJson(res, 200, {
                ok: health.strictEgressVerified,
                service: 'camoufox-cloud-gateway',
                product: gatewayProductId,
                executionPolicy: gatewayExecutionPolicy,
                allowRawSecretReveal: effectiveAllowRawSecretReveal,
                plugins: [...loadedPluginsMap.values()].map((p) => p.id),
                mode: 'cloud-stream-zero-local-data',
                version: upd.version,
                pendingRestart: upd.pendingRestart ? {
                    releaseId: upd.pendingRestart.releaseId,
                    version: upd.pendingRestart.version,
                    requestedAt: upd.pendingRestart.requestedAt
                } : null,
                directEgressDisabled: disableDirectEgress,
                backendOk: health.backendOk,
                strictNoDirectEgress: health.strictNoDirectEgress,
                strictEgressVerified: health.strictEgressVerified,
                activeStreams: getTotalActiveStreamCount()
            });
            return;
        }

        // ---- Internal Client Telemetry Dictionary Sync & Bidirectional Zstd Ingest (post-knock + TLS pin) ----
        if (pathname === '/api/telemetry/dict' && req.method === 'POST') {
            const wireBuf = await readRawBody(req, 256 * 1024);
            const rawEnc = String(req.headers['content-encoding'] || 'identity').trim().toLowerCase() || 'identity';
            let dictBuf = wireBuf;
            if (rawEnc === 'zstd') {
                try {
                    dictBuf = zlib.zstdDecompressSync(wireBuf, { maxOutputLength: AUTO_DICT_MAX_BYTES });
                } catch (err) {
                    const status = err?.code === 'ERR_BUFFER_TOO_LARGE' ? 413 : 400;
                    sendJson(res, status, { ok: false, error: '无效的 Zstd 字典压缩体' });
                    return;
                }
            } else if (rawEnc !== 'identity') {
                sendJson(res, 415, { ok: false, error: `不支持的字典编码: ${rawEnc}` });
                return;
            }
            if (!dictBuf || dictBuf.length === 0 || dictBuf.length > AUTO_DICT_MAX_BYTES) {
                sendJson(res, 400, { ok: false, error: `字典大小必须在 1..${AUTO_DICT_MAX_BYTES} 字节之间` });
                return;
            }
            const expectedSha = String(req.headers['x-zstd-dict-sha256'] || '').trim().toLowerCase();
            if (!/^[0-9a-f]{64}$/.test(expectedSha)) {
                sendJson(res, 400, { ok: false, error: '缺少有效的 X-Zstd-Dict-Sha256 请求头' });
                return;
            }
            const gen = Number(req.headers['x-zstd-dict-gen'] || 1) || 1;
            const trainer = String(req.headers['x-zstd-dict-trainer'] || 'client').trim().slice(0, 64) || 'client';
            const registered = telemetryDuplex.registerRxDict(dictBuf, {
                sha256: expectedSha,
                gen,
                trainer
            });
            sendTelemetryJson(req, res, 200, {
                ok: true,
                ...registered
            });
            return;
        }

        const telemetryDictGetMatch = pathname.match(/^\/api\/telemetry\/dict\/(latest|[0-9a-fA-F]{64})$/);
        if (telemetryDictGetMatch && req.method === 'GET') {
            const key = telemetryDictGetMatch[1].toLowerCase();
            const entry = key === 'latest'
                ? telemetryDuplex.getTxDict()
                : telemetryDuplex.getDict(key);
            if (!entry || !entry.dict) {
                sendJson(res, 404, { ok: false, error: 'dict_not_found' });
                return;
            }
            const acceptTokens = String(req.headers['accept-encoding'] || '')
                .toLowerCase()
                .split(',')
                .map((t) => t.split(';')[0].trim())
                .filter(Boolean);
            let outBuf = entry.dict;
            const headers = {
                'Content-Type': 'application/octet-stream',
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff',
                'X-Zstd-Dict-Sha256': entry.sha256,
                'X-Zstd-Dict-Gen': String(entry.gen),
                'X-Zstd-Dict-Size': String(entry.size),
                'X-Zstd-Dict-Trainer': String(entry.trainer || 'xfrpc-auto-dict')
            };
            if (acceptTokens.includes('zstd')) {
                try {
                    const comp = zlib.zstdCompressSync(entry.dict);
                    if (comp.length < entry.dict.length) {
                        outBuf = comp;
                        headers['Content-Encoding'] = 'zstd';
                    }
                } catch {
                    outBuf = entry.dict;
                }
            }
            headers['Content-Length'] = String(outBuf.length);
            res.writeHead(200, headers);
            res.end(outBuf);
            return;
        }

        if (pathname === '/api/telemetry/sync-dict/manifest' && req.method === 'GET') {
            applySyncDictResponseHeaders(res);
            sendJson(res, 200, {
                ok: true,
                ...syncDictCatalog.getManifest()
            });
            return;
        }

        const telemetrySyncDictObjMatch = pathname.match(/^\/api\/telemetry\/sync-dict\/objects\/([0-9a-fA-F]{64})$/);
        if (telemetrySyncDictObjMatch && (req.method === 'GET' || req.method === 'HEAD')) {
            const targetSha = normalizeDictSha256(telemetrySyncDictObjMatch[1]);
            const entry = targetSha ? syncDictCatalog.getDict(targetSha) : null;
            applySyncDictResponseHeaders(res);
            if (!entry) {
                sendJson(res, 404, { ok: false, error: 'dict_not_found', dictSha256: targetSha });
                return;
            }
            const etag = `"${entry.sha256}"`;
            if (String(req.headers['if-none-match'] || '').trim() === etag) {
                res.writeHead(304, {
                    ETag: etag,
                    'Cache-Control': 'private, max-age=604800, immutable',
                    'X-Sync-Dict-Sha256': entry.sha256
                });
                res.end();
                return;
            }
            const dictHeaders = {
                'Content-Type': 'application/zstd',
                'Content-Length': String(entry.size),
                ETag: etag,
                'Cache-Control': 'private, max-age=604800, immutable',
                'X-Content-Type-Options': 'nosniff',
                'X-Sync-Dict-Sha256': entry.sha256,
                'X-Sync-Dict-Id': String(entry.dictId || 0),
                'X-Sync-Window-Log': String(SYNC_LDM_WINDOW_LOG)
            };
            if (req.method === 'HEAD') {
                res.writeHead(200, dictHeaders);
                res.end();
                return;
            }
            res.writeHead(200, dictHeaders);
            const srcStream = (entry.filePath && fs.existsSync(entry.filePath))
                ? fs.createReadStream(entry.filePath, { highWaterMark: 64 * 1024 })
                : Readable.from([entry.dict]);
            const pacer = createRatePacedTransform({
                getRateBps: () => getSyncLoadSnapshot().recommendedDownloadBps,
                onBytes: recordGatewayTxBytes
            });
            activeSyncDownloads += 1;
            try {
                await new Promise((resolve, reject) => {
                    pipeline(srcStream, pacer, res, (err) => {
                        if (err && !res.headersSent) reject(err);
                        else resolve();
                    });
                });
            } finally {
                activeSyncDownloads = Math.max(0, activeSyncDownloads - 1);
            }
            return;
        }

        if (pathname === '/api/telemetry/logs' && req.method === 'POST') {
            let parsed;
            try {
                parsed = await readTelemetryRequestBody(req, 2 * 1024 * 1024);
            } catch (err) {
                if (err?.status === 428 || err?.code === 'dict_missing') {
                    sendTelemetryJson(req, res, 428, {
                        ok: false,
                        error: 'dict_missing',
                        dictSha256: err.dictSha256 || null,
                        currentSyncDict: syncDictCatalog.getManifest().current || null
                    });
                    return;
                }
                throw err;
            }
            const body = parsed.json;
            let list = [];
            if (Array.isArray(body?.logs)) {
                list = body.logs;
            } else if (body?.log && typeof body.log === 'object' && !Array.isArray(body.log)) {
                list = [body.log];
            }
            const validLogs = list.filter((item) => item && typeof item === 'object' && !Array.isArray(item) && typeof item.content === 'string' && item.content.length > 0);
            const bannedTelUser = findBannedTelemetryUser(body?.username, validLogs);
            if (bannedTelUser) {
                const bl = blacklistIpForBannedUser(
                    ip,
                    bannedTelUser,
                    'banned_account_telemetry',
                    `被封禁账号 (${bannedTelUser.username}) 客户端再次上报日志请求`
                );
                sendTelemetryJson(req, res, 403, {
                    ok: false,
                    error: bl ? '该账号已被封禁，当前 IP 已被拉黑' : '该账号已被管理员封禁',
                    code: 'ACCOUNT_BANNED',
                    ipBlacklisted: Boolean(bl)
                });
                return;
            }
            if (validLogs.length === 0) {
                sendTelemetryJson(req, res, 400, { ok: false, error: '请提供有效的 log 对象或非空 logs 数组' });
                return;
            }
            // Feed incoming decompressed log corpus into server TX trainer so server builds a shared downlink dictionary
            telemetryDuplex.feedSample(parsed.rawBuf);
            for (const item of validLogs) {
                if (item.content.length >= 12) {
                    telemetryDuplex.feedSample(item.content);
                }
            }
            const result = cloudDb.insertTelemetryLogs(validLogs.slice(0, 50), {
                ip,
                machineId: body.machineId ?? body.machine_id ?? null,
                hostname: body.hostname ?? null,
                username: body.username ?? null,
                edition: body.edition ?? null,
                appVersion: body.appVersion ?? body.app_version ?? null,
                codec: parsed.codec,
                dictSha256: parsed.dictSha256,
                rawBytes: parsed.rawBytes,
                compressedBytes: parsed.compressedBytes
            });
            const serverTxDict = telemetryDuplex.getTxDict();
            sendTelemetryJson(req, res, 200, {
                ok: true,
                inserted: result.inserted,
                codec: parsed.codec,
                rawBytes: parsed.rawBytes,
                compressedBytes: parsed.compressedBytes,
                serverDict: serverTxDict ? {
                    sha256: serverTxDict.sha256,
                    gen: serverTxDict.gen,
                    size: serverTxDict.size,
                    trainer: serverTxDict.trainer
                } : null
            });
            return;
        }

        if (pathname === '/api/telemetry/events' && req.method === 'POST') {
            let parsed;
            try {
                parsed = await readTelemetryRequestBody(req, 512 * 1024);
            } catch (err) {
                if (err?.status === 428 || err?.code === 'dict_missing') {
                    sendTelemetryJson(req, res, 428, {
                        ok: false,
                        error: 'dict_missing',
                        dictSha256: err.dictSha256 || null,
                        currentSyncDict: syncDictCatalog.getManifest().current || null
                    });
                    return;
                }
                throw err;
            }
            const body = parsed.json;
            let list = [];
            if (Array.isArray(body?.events)) {
                list = body.events;
            } else if (body?.event && typeof body.event === 'object' && !Array.isArray(body.event)) {
                list = [body.event];
            }
            const validEvents = list.filter((ev) => ev && typeof ev === 'object' && !Array.isArray(ev));
            const bannedEvUser = findBannedTelemetryUser(body?.username, validEvents);
            if (bannedEvUser) {
                const bl = blacklistIpForBannedUser(
                    ip,
                    bannedEvUser,
                    'banned_account_telemetry',
                    `被封禁账号 (${bannedEvUser.username}) 客户端再次上报事件请求`
                );
                sendTelemetryJson(req, res, 403, {
                    ok: false,
                    error: bl ? '该账号已被封禁，当前 IP 已被拉黑' : '该账号已被管理员封禁',
                    code: 'ACCOUNT_BANNED',
                    ipBlacklisted: Boolean(bl)
                });
                return;
            }
            if (validEvents.length === 0) {
                sendTelemetryJson(req, res, 400, { error: '请提供有效的 event 对象或非空 events 数组' });
                return;
            }
            telemetryDuplex.feedSample(parsed.rawBuf);
            const result = cloudDb.insertTelemetryEvents(validEvents.slice(0, 50), { ip });
            sendTelemetryJson(req, res, 200, { ok: true, inserted: result.inserted });
            return;
        }

        // ---- Scoped Knock-Free Update Auth (issues short-lived release-only token, NEVER unlocks console/streams) ----
        if (pathname === '/api/releases/auth' && req.method === 'POST') {
            const body = await readJsonBody(req);
            const username = String(body.username || '').trim();
            const password = String(body.password || '');
            const rateKeyIpUser = `${ip}:${username.toLowerCase()}`;
            const rateKeyUser = `user:${username.toLowerCase()}`;
            const preLookup = username ? cloudDb.getUserWithHashByUsername(username) : null;
            if (!preLookup?.banned) {
                const rlIp = checkLoginRateLimit(rateKeyIpUser);
                if (!rlIp.ok) {
                    sendJson(res, 429, { error: `尝试过于频繁，请 ${rlIp.retryAfterSec} 秒后重试` });
                    return;
                }
                const rlUser = username ? checkLoginRateLimit(rateKeyUser) : { ok: true };
                if (!rlUser.ok) {
                    sendJson(res, 429, { error: `账号尝试过于频繁，请 ${rlUser.retryAfterSec} 秒后重试` });
                    return;
                }
            }
            const authRes = await cloudDb.authenticate(username, password, {
                ip,
                userAgent: req.headers['user-agent']
            });
            if (!authRes.ok) {
                if (authRes.ipBlacklisted && authRes.blacklistedEntry) {
                    notifyFirewallIpBlock('ban', authRes.blacklistedEntry.ip, authRes.blacklistedEntry);
                }
                recordLoginFailure(rateKeyIpUser, 8);
                if (username) recordLoginFailure(rateKeyUser, 16);
                sendJson(res, authRes.status || 401, {
                    error: authRes.error,
                    ...(authRes.banned ? { code: 'ACCOUNT_BANNED', ipBlacklisted: Boolean(authRes.ipBlacklisted) } : {})
                });
                return;
            }
            clearLoginFailure(rateKeyIpUser);
            if (username) clearLoginFailure(rateKeyUser);
            // Immediately revoke the full DB session so knock-free update auth NEVER mints a console/stream session
            if (authRes.token) {
                try { cloudDb.revokeSession(authRes.token, { ip }); } catch {}
            }
            const liveUser = cloudDb.getUserById(authRes.user.id) || authRes.user;
            const reqTtlSec = Number(body.ttlSeconds);
            const ttlMs = (cloudDb.isAdmin(liveUser) && Number.isFinite(reqTtlSec) && reqTtlSec > 0)
                ? Math.round(reqTtlSec * 1000)
                : RELEASE_UPDATE_TOKEN_TTL_MS;
            const signed = signReleaseUpdateToken(liveUser, { ttlMs });
            sendJson(res, 200, {
                ok: true,
                scope: 'release-update',
                updateToken: signed.token,
                expiresAt: signed.expiresAt,
                user: {
                    id: authRes.user.id,
                    username: authRes.user.username,
                    role: authRes.user.role
                }
            });
            return;
        }

        // ---- Auth endpoints (unauthenticated) ----
        if (pathname === '/api/auth/login' && req.method === 'POST') {
            const body = await readJsonBody(req);
            const username = String(body.username || '').trim();
            const password = String(body.password || '');
            const rateKeyIpUser = `${ip}:${username.toLowerCase()}`;
            const rateKeyUser = `user:${username.toLowerCase()}`;
            const preLookup = username ? cloudDb.getUserWithHashByUsername(username) : null;
            if (!preLookup?.banned) {
                const rlIp = checkLoginRateLimit(rateKeyIpUser);
                if (!rlIp.ok) {
                    sendJson(res, 429, { error: `尝试过于频繁，请 ${rlIp.retryAfterSec} 秒后重试` });
                    return;
                }
                const rlUser = username ? checkLoginRateLimit(rateKeyUser) : { ok: true };
                if (!rlUser.ok) {
                    sendJson(res, 429, { error: `账号尝试过于频繁，请 ${rlUser.retryAfterSec} 秒后重试` });
                    return;
                }
            }
            const authRes = await cloudDb.authenticate(username, password, {
                ip,
                userAgent: req.headers['user-agent']
            });
            if (!authRes.ok) {
                if (authRes.ipBlacklisted && authRes.blacklistedEntry) {
                    notifyFirewallIpBlock('ban', authRes.blacklistedEntry.ip, authRes.blacklistedEntry);
                }
                recordLoginFailure(rateKeyIpUser, 8);
                if (username) recordLoginFailure(rateKeyUser, 16);
                sendJson(res, authRes.status || 401, {
                    error: authRes.error,
                    ...(authRes.banned ? { code: 'ACCOUNT_BANNED', ipBlacklisted: Boolean(authRes.ipBlacklisted) } : {})
                });
                return;
            }
            clearLoginFailure(rateKeyIpUser);
            if (username) clearLoginFailure(rateKeyUser);
            const cookieFlags = [
                `cfx_cloud_token=${encodeURIComponent(authRes.token)}`,
                'Path=/',
                'HttpOnly',
                'SameSite=Strict',
                ...(useTls ? ['Secure'] : []),
                'Max-Age=604800'
            ].join('; ');
            sendJson(res, 200, {
                ok: true,
                user: authRes.user,
                expiresAt: authRes.expiresAt,
                directEgressDisabled: disableDirectEgress
            }, { 'Set-Cookie': cookieFlags });
            return;
        }

        if (pathname === '/api/auth/logout' && req.method === 'POST') {
            const token = extractSessionToken(req);
            const verified = cloudDb.verifySessionToken(token);
            if (verified?.user) {
                streams.disconnectUserSockets(verified.user.id, null, '已退出登录');
                vaultRunnerInstance?.disconnectUserSockets?.(verified.user.id, null, '已退出登录');
            }
            cloudDb.revokeSession(token, { ip });
            const clearCookie = [
                'cfx_cloud_token=',
                'Path=/',
                'HttpOnly',
                'SameSite=Strict',
                ...(useTls ? ['Secure'] : []),
                'Max-Age=0'
            ].join('; ');
            sendJson(res, 200, { ok: true }, { 'Set-Cookie': clearCookie });
            return;
        }

        // ---- Gateway Execution Policy & Raw-Secret Reveal Hard Guards ----
        if (gatewayExecutionPolicy === 'cloud_only') {
            if (
                pathname === '/api/sync/pull-profile'
                || pathname === '/api/admin/sync/pull-profile'
                || pathname === '/api/sync/push-profile'
                || pathname === '/api/admin/sync/push-profile'
                || pathname.startsWith('/api/sync/lease/')
                || pathname === '/api/v1/leases/acquire'
                || /^\/api\/v1\/devices\/[^/]+\/bundle$/.test(pathname)
                || /^\/api\/workspaces\/accounts\/[^/]+\/local(?:\/|$)/.test(pathname)
                || /^\/api\/profiles\/[^/]+\/cookies$/.test(pathname)
            ) {
                req.resume?.();
                sendJson(res, 403, {
                    error: '当前服务策略为仅云端运行（cloud_only），禁止本地拉取、同步或导出环境数据',
                    code: 'cloud_only_policy',
                    executionPolicy: gatewayExecutionPolicy
                });
                return;
            }
        }
        if (!effectiveAllowRawSecretReveal) {
            if (
                /^\/api\/workspaces\/accounts\/[^/]+\/(?:reveal|credentials(?:\/reveal)?|proxy-qr)$/.test(pathname)
                || /^\/api\/v1\/accounts\/[^/]+\/(?:reveal|credentials(?:\/reveal)?)$/.test(pathname)
                || /^\/api\/profiles\/[^/]+\/proxy-qr$/.test(pathname)
            ) {
                req.resume?.();
                sendJson(res, 403, {
                    error: '当前服务策略已禁用明文凭据查看接口',
                    code: 'raw_secret_reveal_disabled',
                    executionPolicy: gatewayExecutionPolicy
                });
                return;
            }
        }

        // ---- Optional CloudRoutePlugin Dynamic Routes (public plugin endpoints) ----
        await ensureCloudPluginsReady();
        if (pluginRoutes.length > 0 && pathname.startsWith('/api/ext/')) {
            for (const route of pluginRoutes) {
                if (route.requireAuth) continue;
                if (route.method !== '*' && route.method !== req.method) continue;
                const matched = typeof route.pathOrRegex === 'string'
                    ? pathname === route.pathOrRegex
                    : (route.pathOrRegex instanceof RegExp ? route.pathOrRegex.test(pathname) : false);
                if (!matched) continue;
                const handled = await route.handler({ req, res, reqUrl, pathname, ip, sendJson, readJsonBody });
                if (handled !== false) return;
            }
        }

        // ---- Account Vault API (/api/v1/*, supports Bearer cfx_m_... machine tokens OR admin/owner session) ----
        if (pathname.startsWith('/api/v1/')) {
            let vaultHandler;
            try {
                vaultHandler = await getAccountVaultHandler();
            } catch {
                req.resume?.();
                sendJson(res, 503, { error: 'Account Vault 初始化失败', code: 'vault_not_configured' });
                return;
            }
            const handled = await vaultHandler(req, res, pathname, ip);
            if (handled) return;
            sendJson(res, 404, { error: 'Not Found', code: 'vault_not_found' });
            return;
        }

        // ---- Authenticated endpoints ----
        const isReleaseDownloadRequest = /^\/api\/releases\/download\/[^/]+$/.test(pathname) && (req.method === 'GET' || req.method === 'HEAD');
        const isReleaseReadRequest = (pathname === '/api/releases/latest' && req.method === 'GET')
            || (pathname === '/api/releases/installers' && req.method === 'GET')
            || isReleaseDownloadRequest;
        const queryReleaseToken = isReleaseDownloadRequest
            ? String(reqUrl.searchParams.get('token') || '').trim()
            : '';
        const token = extractSessionToken(req) || (queryReleaseToken.startsWith('cfx_upd_v1.') ? queryReleaseToken : '');
        let session = cloudDb.verifySessionToken(token);
        if (!session && isReleaseReadRequest && token && token.startsWith('cfx_upd_v1.')) {
            const scopedUpd = verifyReleaseUpdateToken(token, ip);
            if (scopedUpd?.banned) {
                sendJson(res, 403, {
                    error: scopedUpd.blacklisted ? '该账号已被封禁，当前 IP 已被拉黑' : '该账号已被管理员封禁',
                    code: 'ACCOUNT_BANNED',
                    ipBlacklisted: Boolean(scopedUpd.blacklisted)
                });
                return;
            }
            if (scopedUpd?.user) {
                session = { user: scopedUpd.user, renewed: false, scopedReleaseOnly: true };
            }
        }
        const legacyUpdaterBootstrap = !session && isReleaseReadRequest && isLegacyUpdaterBootstrapEnabled();
        if (!session && !legacyUpdaterBootstrap) {
            sendJson(res, 401, { error: '未登录或会话已失效，请重新登录' });
            return;
        }
        if (session && session.renewed && token) {
            const refreshedCookie = [
                `cfx_cloud_token=${encodeURIComponent(token)}`,
                'Path=/',
                'HttpOnly',
                'SameSite=Strict',
                ...(useTls ? ['Secure'] : []),
                'Max-Age=604800'
            ].join('; ');
            res.setHeader('Set-Cookie', refreshedCookie);
        }
        const user = session ? session.user : null;
        const isAdminUser = session ? cloudDb.isAdmin(user) : false;
        const canManageProxies = session ? (isAdminUser || cloudDb.hasAnyPerm(user, ['edit_proxy'])) : false;
        const canReadProxies = session ? (isAdminUser || cloudDb.hasAnyPerm(user, ['edit_proxy', 'create_profile'])) : false;

        // ---- Desktop Client Release Check & Download (strictly authenticated + role-scoped) ----
        if (pathname === '/api/releases/latest' && req.method === 'GET') {
            const rawEdition = String(reqUrl.searchParams.get('edition') || '').trim().toLowerCase();
            const rawProduct = String(reqUrl.searchParams.get('product') || '').trim();
            const productOpt = rawProduct ? { product: rawProduct } : {};
            const isAdminReq = rawEdition === 'admin' || rawEdition === 'studio';
            const fullManifest = updater.getLatestClientRelease(productOpt);
            if (legacyUpdaterBootstrap) {
                if (rawEdition) {
                    const legacyRelease = updater.getLatestClientRelease({ edition: rawEdition, ...productOpt });
                    if (!isLegacyUpdaterVersionAllowed(legacyRelease?.version)) {
                        sendJson(res, 401, { error: '更新包需要登录后再获取，请先登录云端账号。', code: 'update_auth_required' });
                        return;
                    }
                    const canonicalEdition = String(legacyRelease?.edition || rawEdition).trim().toLowerCase();
                    sendJson(res, 200, {
                        ok: true,
                        release: legacyRelease,
                        editions: { [canonicalEdition]: legacyRelease }
                    });
                    return;
                }
                const rawEditions = (fullManifest?.editions && typeof fullManifest.editions === 'object' && !Array.isArray(fullManifest.editions))
                    ? fullManifest.editions
                    : null;
                const hasExplicitEditions = Boolean(rawEditions && Object.keys(rawEditions).length > 0);
                const legacyEditions = {};
                if (rawEditions) {
                    for (const [edKey, edInfo] of Object.entries(rawEditions)) {
                        if (edInfo && typeof edInfo === 'object' && isLegacyUpdaterVersionAllowed(edInfo.version)) {
                            legacyEditions[edKey] = edInfo;
                        }
                    }
                }
                if (hasExplicitEditions && Object.keys(legacyEditions).length === 0) {
                    sendJson(res, 401, { error: '更新包需要登录后再获取，请先登录云端账号。', code: 'update_auth_required' });
                    return;
                }
                const topAllowed = isLegacyUpdaterVersionAllowed(fullManifest?.version);
                const baseRelease = topAllowed
                    ? fullManifest
                    : (hasExplicitEditions ? (legacyEditions.client || Object.values(legacyEditions)[0] || null) : null);
                if (!baseRelease || !isLegacyUpdaterVersionAllowed(baseRelease.version)) {
                    sendJson(res, 401, { error: '更新包需要登录后再获取，请先登录云端账号。', code: 'update_auth_required' });
                    return;
                }
                const sanitizedRelease = { ...baseRelease };
                if ('editions' in sanitizedRelease) {
                    sanitizedRelease.editions = legacyEditions;
                }
                if (sanitizedRelease.assets && typeof sanitizedRelease.assets === 'object' && !Array.isArray(sanitizedRelease.assets)) {
                    const safeAssets = {};
                    for (const [assetName, assetMeta] of Object.entries(sanitizedRelease.assets)) {
                        if (assetMeta && typeof assetMeta === 'object' && isLegacyUpdaterVersionAllowed(assetMeta.version)) {
                            safeAssets[assetName] = assetMeta;
                        }
                    }
                    sanitizedRelease.assets = safeAssets;
                }
                sendJson(res, 200, { ok: true, release: sanitizedRelease, editions: legacyEditions });
                return;
            }
            const memberCanFetchStudio = isAdminReq && !isAdminUser && isMemberStudioReleaseEnabled();
            if (isAdminReq && !isAdminUser && !memberCanFetchStudio) {
                sendJson(res, 403, { error: '仅管理员可检查管理端更新包', code: 'admin_role_required' });
                return;
            }
            if (!isAdminUser && !memberCanFetchStudio) {
                const clientRelease = updater.getLatestClientRelease({ edition: 'client', ...productOpt });
                const safeEditions = {};
                if (fullManifest?.editions?.client) {
                    safeEditions.client = fullManifest.editions.client;
                }
                sendJson(res, 200, {
                    ok: true,
                    release: clientRelease,
                    editions: safeEditions
                });
                return;
            }
            const editionRelease = rawEdition
                ? updater.getLatestClientRelease({ edition: rawEdition, ...productOpt })
                : fullManifest;
            sendJson(res, 200, {
                ok: true,
                release: editionRelease,
                editions: fullManifest?.editions || {}
            });
            return;
        }

        if (pathname === '/api/releases/installers' && req.method === 'GET') {
            const relDir = path.join(effectiveDataDir, 'releases');
            const items = [];
            try {
                if (fs.existsSync(relDir)) {
                    for (const name of fs.readdirSync(relDir)) {
                        if (!/\.(dmg|exe)$/i.test(name)) continue;
                        if (/Camoufox[-_ ]Cloud/i.test(name)) continue;
                        const resolved = updater.resolveReleaseAsset(name);
                        if (!resolved) continue;
                        if (resolved.edition === 'admin' && !isAdminUser && !isMemberStudioReleaseEnabled()) continue;
                        items.push({
                            filename: resolved.filename,
                            size: resolved.size,
                            platform: /\.dmg$/i.test(resolved.filename) ? 'macOS Apple Silicon (M1–M5)' : 'Windows x64',
                            mtime: resolved.mtime?.toISOString?.() || null
                        });
                    }
                }
            } catch {}
            items.sort((a, b) => String(b.mtime || '').localeCompare(String(a.mtime || '')));
            sendJson(res, 200, { ok: true, installers: items });
            return;
        }

        const authReleaseDlMatch = pathname.match(/^\/api\/releases\/download\/([^/]+)$/);
        if (authReleaseDlMatch && (req.method === 'GET' || req.method === 'HEAD')) {
            let filename = '';
            try {
                filename = decodeURIComponent(authReleaseDlMatch[1]);
            } catch {
                sendJson(res, 400, { error: '无效的发布文件名编码' });
                return;
            }
            const asset = updater.resolveReleaseAsset(filename);
            if (!asset) {
                sendJson(res, 404, { error: '未找到指定的发布文件' });
                return;
            }
            if (legacyUpdaterBootstrap) {
                if (!isLegacyUpdaterVersionAllowed(asset.version)) {
                    sendJson(res, 401, { error: '更新包需要登录后再获取，请先登录云端账号。', code: 'update_auth_required' });
                    return;
                }
            } else if (asset.edition === 'admin' && !isAdminUser && !isMemberStudioReleaseEnabled()) {
                sendJson(res, 403, { error: '仅管理员可下载管理端更新包', code: 'admin_role_required' });
                return;
            }
            const etag = asset.etag || `"${asset.size}-${Math.trunc(asset.mtime?.getTime?.() || 0)}"`;
            const baseHeaders = {
                'Content-Type': 'application/octet-stream',
                'Accept-Ranges': 'bytes',
                'ETag': etag,
                'Content-Disposition': `attachment; filename="${asset.filename.replace(/["\\]/g, '_')}"`,
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff',
                'Referrer-Policy': 'no-referrer'
            };

            const rawRange = typeof req.headers.range === 'string' ? req.headers.range.trim() : '';
            const rawIfRange = typeof req.headers['if-range'] === 'string' ? req.headers['if-range'].trim() : '';
            const ifRangeMatches = !rawIfRange || rawIfRange === etag;

            if (rawRange && ifRangeMatches) {
                let start = -1;
                let end = -1;
                let valid = false;
                const m = rawRange.match(/^bytes=(\d*)-(\d*)$/i);
                if (m && asset.size > 0) {
                    const startStr = m[1];
                    const endStr = m[2];
                    if (startStr === '' && endStr !== '') {
                        const suffix = Number.parseInt(endStr, 10);
                        if (Number.isSafeInteger(suffix) && suffix > 0) {
                            start = Math.max(0, asset.size - suffix);
                            end = asset.size - 1;
                            valid = true;
                        }
                    } else if (startStr !== '' && endStr === '') {
                        const parsedStart = Number.parseInt(startStr, 10);
                        if (Number.isSafeInteger(parsedStart) && parsedStart >= 0 && parsedStart < asset.size) {
                            start = parsedStart;
                            end = asset.size - 1;
                            valid = true;
                        }
                    } else if (startStr !== '' && endStr !== '') {
                        const parsedStart = Number.parseInt(startStr, 10);
                        const parsedEnd = Number.parseInt(endStr, 10);
                        if (
                            Number.isSafeInteger(parsedStart)
                            && Number.isSafeInteger(parsedEnd)
                            && parsedStart >= 0
                            && parsedStart < asset.size
                            && parsedEnd >= parsedStart
                        ) {
                            start = parsedStart;
                            end = Math.min(parsedEnd, asset.size - 1);
                            valid = true;
                        }
                    }
                }

                if (!valid) {
                    res.writeHead(416, {
                        'Accept-Ranges': 'bytes',
                        'ETag': etag,
                        'Content-Range': `bytes */${asset.size}`,
                        'Cache-Control': 'no-store',
                        'X-Content-Type-Options': 'nosniff',
                        'Referrer-Policy': 'no-referrer'
                    });
                    res.end();
                    return;
                }

                const chunkLen = end - start + 1;
                res.writeHead(206, {
                    ...baseHeaders,
                    'Content-Range': `bytes ${start}-${end}/${asset.size}`,
                    'Content-Length': String(chunkLen)
                });
                if (req.method === 'HEAD') {
                    res.end();
                    return;
                }
                const stream = fs.createReadStream(asset.filePath, { start, end });
                activeReleaseDownloads += 1;
                let released = false;
                const finishDl = () => {
                    if (released) return;
                    released = true;
                    activeReleaseDownloads = Math.max(0, activeReleaseDownloads - 1);
                };
                const throttle = createAdaptiveRateThrottleTransform({
                    getRateBps: () => getSyncLoadSnapshot().recommendedDownloadBps,
                    onBytes: recordGatewayTxBytes
                });
                pipeline(stream, throttle, res, (err) => {
                    finishDl();
                    if (err && !res.destroyed) {
                        try { res.destroy(); } catch {}
                    }
                });
                return;
            }

            res.writeHead(200, {
                ...baseHeaders,
                'Content-Length': String(asset.size)
            });
            if (req.method === 'HEAD') {
                res.end();
                return;
            }
            const stream = fs.createReadStream(asset.filePath);
            activeReleaseDownloads += 1;
            let released = false;
            const finishDl = () => {
                if (released) return;
                released = true;
                activeReleaseDownloads = Math.max(0, activeReleaseDownloads - 1);
            };
            const throttle = createAdaptiveRateThrottleTransform({
                getRateBps: () => getSyncLoadSnapshot().recommendedDownloadBps,
                onBytes: recordGatewayTxBytes
            });
            pipeline(stream, throttle, res, (err) => {
                finishDl();
                if (err && !res.destroyed) {
                    try { res.destroy(); } catch {}
                }
            });
            return;
        }

        if (pathname === '/api/auth/me' && req.method === 'GET') {
            const { projectMap, profileMap } = cloudDb.getUserGrants(user.id);
            sendJson(res, 200, {
                ok: true,
                user,
                expiresAt: session.expiresAt,
                renewed: Boolean(session.renewed),
                isAdmin: isAdminUser,
                directEgressDisabled: disableDirectEgress,
                allPerms: ALL_PERMS,
                roleTemplates: ROLE_TEMPLATES,
                projectGrants: [...projectMap.entries()].map(([project_id, set]) => ({ project_id, perms: [...set] })),
                profileGrants: [...profileMap.entries()].map(([profile_id, set]) => ({ profile_id, perms: [...set] }))
            });
            return;
        }

        if (pathname === '/api/auth/change-password' && req.method === 'POST') {
            const body = await readJsonBody(req);
            const currentPassword = String(body.currentPassword || '');
            const newPassword = String(body.newPassword || '');
            const relogin = await cloudDb.changeOwnPassword(user.id, currentPassword, newPassword, {
                ip,
                userAgent: req.headers['user-agent']
            });
            if (!relogin.ok) {
                sendJson(res, relogin.status || 400, { error: relogin.error || '原密码错误' });
                return;
            }
            // Disconnect any other devices/sessions watching VNC streams for this user
            streams.disconnectUserSockets(user.id, null, '密码已修改，旧会话已断开', { excludeSessionId: relogin.sessionId });
            vaultRunnerInstance?.disconnectUserSockets?.(user.id, null, '密码已修改，旧会话已断开', { excludeSessionId: relogin.sessionId });
            // Remove plaintext initial owner credentials file once owner rotates password
            if (user.role === 'owner' && credentialsFile) {
                try {
                    if (fs.existsSync(credentialsFile)) {
                        fs.unlinkSync(credentialsFile);
                    }
                } catch {}
            }
            const cookieFlags = [
                `cfx_cloud_token=${encodeURIComponent(relogin.token)}`,
                'Path=/',
                'HttpOnly',
                'SameSite=Strict',
                ...(useTls ? ['Secure'] : []),
                'Max-Age=604800'
            ].join('; ');
            sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookieFlags });
            return;
        }

        // ---- Subaccount Account Vault Workspaces ----
        if (pathname === '/api/workspaces/accounts' && req.method === 'GET') {
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            try {
                const vaultRunner = getVaultStreamRunner();
                const activeStreamsByAccountId = typeof vaultRunner?.getActiveStreamsMap === 'function'
                    ? vaultRunner.getActiveStreamsMap()
                    : null;
                const result = await vaultStore.listWorkspaceAccountsForUser({
                    userId: user.id,
                    activeStreamsByAccountId
                });
                const items = Array.isArray(result) ? result : result?.items;
                if (!Array.isArray(items)) {
                    sendJson(res, 502, { ok: false, code: 'invalid_workspace_list', error: '已分配账号列表格式无效' });
                    return;
                }
                sendJson(res, 200, { ok: true, viewerId: user.id, items });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountRevealMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/reveal$/);
        if (wsAccountRevealMatch && req.method === 'POST') {
            if (!effectiveAllowRawSecretReveal) {
                req.resume?.();
                sendJson(res, 403, {
                    error: '当前服务策略已禁用明文凭据查看接口',
                    code: 'raw_secret_reveal_disabled',
                    executionPolicy: gatewayExecutionPolicy
                });
                return;
            }
            const accountId = decodeRouteParam(wsAccountRevealMatch[1], '账号 ID');
            const body = await readJsonBody(req).catch(() => ({}));
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            if (typeof vaultStore.revealWorkspaceCredentials !== 'function') {
                sendJson(res, 503, { error: 'Account Vault 凭据查看接口未就绪', code: VAULT_ERROR_CODES.NOT_CONFIGURED });
                return;
            }
            try {
                const reason = body?.reason !== undefined && body?.reason !== null
                    ? String(body.reason).trim().slice(0, 200)
                    : null;
                const revealed = await vaultStore.revealWorkspaceCredentials({
                    userId: user.id,
                    accountId,
                    fields: body?.fields,
                    reason,
                    actor: user.username || user.id,
                    ip,
                    isAdmin: isAdminUser
                });
                const auditFields = revealed?.fields && typeof revealed.fields === 'object'
                    ? Object.keys(revealed.fields).map((f) => String(f).slice(0, 32))
                    : [];
                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'workspace.credentials.reveal',
                    target: revealed?.accountId || accountId,
                    detail: {
                        fields: auditFields,
                        reason
                    }
                });
                sendJson(
                    res,
                    200,
                    { ok: true, ...revealed },
                    { 'Cache-Control': 'no-store', Pragma: 'no-cache' }
                );
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountProxyTestMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/proxy\/test$/);
        if (wsAccountProxyTestMatch && req.method === 'POST') {
            const accountId = decodeRouteParam(wsAccountProxyTestMatch[1], '账号 ID');
            const body = await readJsonBody(req).catch(() => ({}));
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            try {
                const grantCheck = typeof vaultStore.checkUserAccountGrant === 'function'
                    ? await vaultStore.checkUserAccountGrant({
                        userId: user.id,
                        accountId,
                        requiredPerm: 'view'
                    })
                    : null;
                let accountSummary = grantCheck?.account || null;
                let grant = grantCheck?.grant || null;
                if (!grantCheck?.allowed) {
                    if (isAdminUser && typeof vaultStore.getAccount === 'function') {
                        accountSummary = await vaultStore.getAccount(accountId);
                        if (!accountSummary) {
                            sendJson(res, 404, { error: '账号不存在', code: VAULT_ERROR_CODES.NOT_FOUND });
                            return;
                        }
                    } else {
                        const isExpired = grantCheck?.code === VAULT_ERROR_CODES.GRANT_EXPIRED || grantCheck?.reason === 'expired';
                        sendJson(res, isExpired ? 410 : 403, {
                            error: isExpired ? '该账号的授权已过期' : '无权测试该账号的代理配置',
                            code: grantCheck?.code || (isExpired ? VAULT_ERROR_CODES.GRANT_EXPIRED : VAULT_ERROR_CODES.GRANT_FORBIDDEN)
                        });
                        return;
                    }
                }
                const canonicalAccountId = accountSummary?.id || accountId;
                const existingRec = typeof vaultStore.getGrantProxyOverrideDecrypted === 'function'
                    ? await vaultStore.getGrantProxyOverrideDecrypted({
                        userId: user.id,
                        accountId: canonicalAccountId,
                        grantId: grant?.id || null
                    })
                    : null;
                const existingProxy = extractOverrideProxyFromRecord(existingRec);

                let resolvedProxy = null;
                if (body?.useSaved === true) {
                    if (!existingProxy) {
                        sendJson(res, 404, { error: '该账号尚未保存自定义代理配置', code: VAULT_ERROR_CODES.NOT_FOUND });
                        return;
                    }
                    if (String(existingProxy.type || existingProxy.kind || '').trim().toLowerCase() === 'wireguard') {
                        sendJson(res, 422, {
                            error: 'wireguard_unsupported',
                            code: VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported',
                            message: VAULT_WIREGUARD_UNSUPPORTED_MESSAGE
                        });
                        return;
                    }
                    resolvedProxy = existingProxy;
                } else {
                    const normalized = normalizeAndValidateProxyOverride(body, {
                        allowPrivateHosts: Boolean(allowPrivateProxyHosts)
                    });
                    resolvedProxy = { ...normalized };
                    if (normalized.type !== 'wireguard' && normalized.keepExistingPassword && !normalized.password) {
                        if (existingProxy?.password) {
                            resolvedProxy.password = existingProxy.password;
                        }
                    }
                    if (normalized.type === 'wireguard' && normalized.keepExistingWireguardConfig && !normalized.wireguardConfig) {
                        if (!existingProxy?.wireguardConfig) {
                            sendJson(res, 400, {
                                error: '没有可复用的已保存 WireGuard 配置，请重新填写',
                                code: VAULT_ERROR_CODES.PROXY_INVALID
                            });
                            return;
                        }
                        resolvedProxy.wireguardConfig = existingProxy.wireguardConfig;
                        resolvedProxy.host = existingProxy.host || normalized.host;
                        resolvedProxy.port = existingProxy.port || normalized.port;
                    }
                }

                const vaultRunner = getVaultStreamRunner();
                const expectedCountry = await resolveExpectedCountryForAccount(vaultStore, canonicalAccountId, accountSummary);
                const allowProxyGeoMismatch = Boolean(grant?.allowProxyGeoMismatch ?? existingRec?.allowProxyGeoMismatch ?? false);

                let rawProbe = null;
                try {
                    rawProbe = body?.includeReputation === true
                        ? await vaultRunner.probeProxy(resolvedProxy, {
                            includeReputation: true,
                            expectedTimezone: null,
                            force: Boolean(body?.force)
                        })
                        : await vaultRunner.probeProxy(resolvedProxy);
                } catch (probeErr) {
                    if (
                        probeErr?.status === 503
                        || probeErr?.code === VAULT_ERROR_CODES.NOT_CONFIGURED
                        || probeErr?.code === (VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported')
                    ) {
                        sendVaultApiError(res, probeErr);
                        return;
                    }
                    rawProbe = {
                        ok: false,
                        ip: null,
                        country: null,
                        city: null,
                        region: null,
                        timezone: null,
                        org: null,
                        latencyMs: null,
                        checkedAt: new Date().toISOString(),
                        error: probeErr?.message || '代理连通性探测失败'
                    };
                }
                if (rawProbe?.errorCode === (VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported')) {
                    sendJson(res, 422, {
                        error: 'wireguard_unsupported',
                        code: VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported',
                        message: rawProbe?.error || VAULT_WIREGUARD_UNSUPPORTED_MESSAGE
                    });
                    return;
                }
                const probe = sanitizeGatewayProbeResult(rawProbe) || {
                    ok: false,
                    ip: null,
                    country: null,
                    city: null,
                    region: null,
                    timezone: null,
                    org: null,
                    latencyMs: null,
                    checkedAt: new Date().toISOString(),
                    error: '代理连通性探测失败'
                };
                const actualCountry = normalizeIsoCountry2(probe.country);
                const geoCompatible = Boolean(
                    !expectedCountry
                    || !actualCountry
                    || actualCountry === expectedCountry
                );

                sendJson(
                    res,
                    200,
                    {
                        ok: Boolean(probe.ok),
                        ip: probe.ip,
                        country: actualCountry,
                        city: probe.city,
                        region: probe.region,
                        timezone: probe.timezone,
                        org: probe.org,
                        latencyMs: probe.latencyMs,
                        checkedAt: probe.checkedAt,
                        geoCompatible,
                        expectedCountry,
                        allowProxyGeoMismatch,
                        ...(probe.reputation ? { reputation: probe.reputation } : {}),
                        error: probe.ok ? null : (probe.error || '代理连通性探测失败')
                    },
                    { 'Cache-Control': 'no-store', Pragma: 'no-cache' }
                );
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountProxyDiagMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/(check-proxy|diagnose-proxy|proxy-qr)$/);
        if (wsAccountProxyDiagMatch) {
            const op = wsAccountProxyDiagMatch[2];
            if (req.method !== (op === 'proxy-qr' ? 'GET' : 'POST')) {
                sendJson(res, 405, { error: 'Method Not Allowed' });
                return;
            }
            const accountId = decodeRouteParam(wsAccountProxyDiagMatch[1], '账号 ID');
            const body = op === 'proxy-qr' ? {} : await readJsonBody(req).catch(() => ({}));
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            try {
                const requiredPerm = op === 'proxy-qr' ? 'launch_cloud' : 'view';
                const grantCheck = typeof vaultStore.checkUserAccountGrant === 'function'
                    ? await vaultStore.checkUserAccountGrant({
                        userId: user.id,
                        accountId,
                        requiredPerm
                    })
                    : null;
                let accountSummary = grantCheck?.account || null;
                let grant = grantCheck?.grant || null;
                if (!grantCheck?.allowed) {
                    if (isAdminUser && typeof vaultStore.getAccount === 'function') {
                        accountSummary = await vaultStore.getAccount(accountId);
                        if (!accountSummary) {
                            sendJson(res, 404, { error: '账号不存在', code: VAULT_ERROR_CODES.NOT_FOUND });
                            return;
                        }
                    } else {
                        const isExpired = grantCheck?.code === VAULT_ERROR_CODES.GRANT_EXPIRED || grantCheck?.reason === 'expired';
                        sendJson(res, isExpired ? 410 : 403, {
                            error: isExpired ? '该账号的授权已过期' : '无权检测该账号的代理出口',
                            code: grantCheck?.code || (isExpired ? VAULT_ERROR_CODES.GRANT_EXPIRED : VAULT_ERROR_CODES.GRANT_FORBIDDEN)
                        });
                        return;
                    }
                }
                if (typeof vaultStore.getAccount === 'function' && (!accountSummary?.exitIp || !accountSummary?.resolvedTimezone)) {
                    const fullAcct = await vaultStore.getAccount(accountSummary?.id || accountId).catch(() => null);
                    if (fullAcct) {
                        accountSummary = { ...fullAcct, ...accountSummary, exitIp: accountSummary?.exitIp || fullAcct.exitIp, resolvedTimezone: accountSummary?.resolvedTimezone || fullAcct.resolvedTimezone };
                    }
                }
                const canonicalAccountId = accountSummary?.id || accountId;
                const existingRec = typeof vaultStore.getGrantProxyOverrideDecrypted === 'function'
                    ? await vaultStore.getGrantProxyOverrideDecrypted({
                        userId: user.id,
                        accountId: canonicalAccountId,
                        grantId: grant?.id || null
                    })
                    : null;
                const existingProxy = extractOverrideProxyFromRecord(existingRec);

                if (op === 'proxy-qr') {
                    if (!effectiveAllowRawSecretReveal) {
                        sendJson(res, 403, {
                            error: '当前服务策略已禁用明文凭据查看接口',
                            code: 'raw_secret_reveal_disabled',
                            executionPolicy: gatewayExecutionPolicy
                        });
                        return;
                    }
                    if (!existingProxy || !existingProxy.host || !existingProxy.port) {
                        sendJson(res, 404, {
                            error: '当前账号使用系统托管默认出口，仅自定义代理覆盖支持导出扫码二维码',
                            code: VAULT_ERROR_CODES.NOT_FOUND
                        });
                        return;
                    }
                    const lastProbe = existingRec?.meta?.lastProbe || grant?.proxyOverride?.lastProbe || null;
                    cloudDb.appendAudit({
                        userId: user.id,
                        username: user.username,
                        ip,
                        action: 'workspace.proxy_override.qr',
                        target: canonicalAccountId
                    });
                    sendJson(
                        res,
                        200,
                        {
                            ok: true,
                            proxy: {
                                id: `vault-${canonicalAccountId}`,
                                name: existingRec?.meta?.label || `${existingProxy.host}:${existingProxy.port}`,
                                kind: existingProxy.type || existingProxy.kind || 'socks5',
                                host: existingProxy.host,
                                port: Number(existingProxy.port) || 0,
                                username: existingProxy.username || '',
                                password: existingProxy.password || '',
                                sealed: false,
                                country: normalizeIsoCountry2(lastProbe?.country) || null,
                                last_ip: lastProbe?.ip || null,
                                last_timezone: lastProbe?.timezone || null
                            }
                        },
                        { 'Cache-Control': 'no-store', Pragma: 'no-cache' }
                    );
                    return;
                }

                const vaultRunner = getVaultStreamRunner();
                let rawProbe = null;
                let proxySource = 'account_default';
                if (existingProxy && existingProxy.host && existingProxy.port) {
                    proxySource = 'grant_override';
                    if (String(existingProxy.type || existingProxy.kind || '').trim().toLowerCase() === 'wireguard') {
                        sendJson(res, 422, {
                            error: 'wireguard_unsupported',
                            code: VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported',
                            message: VAULT_WIREGUARD_UNSUPPORTED_MESSAGE
                        });
                        return;
                    }
                    try {
                        rawProbe = await vaultRunner.probeProxy(existingProxy, {
                            includeReputation: true,
                            includeReport: op === 'diagnose-proxy',
                            expectedTimezone: lastProbeTzOrNull(existingRec?.meta?.lastProbe),
                            force: Boolean(body?.force ?? (op === 'diagnose-proxy'))
                        });
                    } catch (probeErr) {
                        if (
                            probeErr?.status === 503
                            || probeErr?.code === VAULT_ERROR_CODES.NOT_CONFIGURED
                            || probeErr?.code === (VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported')
                        ) {
                            sendVaultApiError(res, probeErr);
                            return;
                        }
                        rawProbe = {
                            ok: false,
                            ip: null,
                            country: null,
                            city: null,
                            region: null,
                            timezone: null,
                            org: null,
                            latencyMs: null,
                            checkedAt: new Date().toISOString(),
                            error: probeErr?.message || '代理连通性探测失败'
                        };
                    }
                } else {
                    const boundIp = accountSummary?.exitIp ? String(accountSummary.exitIp).trim() : '';
                    if (!boundIp || typeof vaultRunner?.diagnoseExitIp !== 'function') {
                        sendJson(res, 400, {
                            error: '该账号尚未记录默认出口 IP，请先配置自定义代理覆盖后再检测',
                            code: VAULT_ERROR_CODES.PROXY_INVALID
                        });
                        return;
                    }
                    rawProbe = await vaultRunner.diagnoseExitIp({
                        ip: boundIp,
                        country: accountSummary?.exitCountry || null,
                        city: accountSummary?.exitCity || null,
                        region: accountSummary?.exitRegion || null,
                        org: accountSummary?.exitOrg || null,
                        exitTimezone: accountSummary?.resolvedTimezone || null,
                        expectedTimezone: accountSummary?.resolvedTimezone || null,
                        force: Boolean(body?.force ?? (op === 'diagnose-proxy'))
                    });
                }

                const { safeProbe, result, report } = buildGatewayProxyCheckAndReportPayload(rawProbe, rawProbe?.report || null);
                let updatedOverrideMeta = null;
                if (proxySource === 'grant_override' && safeProbe.ok && typeof vaultStore.recordGrantProxyProbe === 'function') {
                    const savedMeta = await vaultStore.recordGrantProxyProbe({
                        userId: user.id,
                        accountId: canonicalAccountId,
                        grantId: grant?.id || null,
                        probeResult: safeProbe,
                        actor: user.username || user.id,
                        isAdmin: isAdminUser
                    }).catch(() => null);
                    updatedOverrideMeta = savedMeta?.proxyOverride || null;
                }

                sendJson(
                    res,
                    200,
                    op === 'diagnose-proxy'
                        ? {
                            ok: true,
                            accountId: canonicalAccountId,
                            proxySource,
                            report,
                            probe: safeProbe,
                            ...(updatedOverrideMeta ? { proxyOverride: updatedOverrideMeta } : {})
                        }
                        : {
                            ok: true,
                            accountId: canonicalAccountId,
                            proxySource,
                            result,
                            probe: safeProbe,
                            ...(updatedOverrideMeta ? { proxyOverride: updatedOverrideMeta } : {})
                        },
                    { 'Cache-Control': 'no-store', Pragma: 'no-cache' }
                );
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountProxyRotateMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/proxy\/rotate$/);
        if (wsAccountProxyRotateMatch && req.method === 'POST') {
            const accountId = decodeRouteParam(wsAccountProxyRotateMatch[1], '账号 ID');
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            try {
                const grantCheck = await vaultStore.checkUserAccountGrant({
                    userId: user.id,
                    accountId,
                    requiredPerm: 'launch_cloud'
                });
                if (!grantCheck?.allowed) {
                    const isExpired = grantCheck?.code === VAULT_ERROR_CODES.GRANT_EXPIRED || grantCheck?.reason === 'expired';
                    sendJson(res, isExpired ? 410 : 403, {
                        error: isExpired ? '该账号的授权已过期' : '无权轮换该账号的代理 IP',
                        code: grantCheck?.code || (isExpired ? VAULT_ERROR_CODES.GRANT_EXPIRED : VAULT_ERROR_CODES.GRANT_FORBIDDEN)
                    });
                    return;
                }
                const canonicalAccountId = grantCheck.account?.id || accountId;
                const vaultRunner = getVaultStreamRunner();
                await executeGrantProxyRotation({
                    res,
                    vaultStore,
                    vaultRunner,
                    user,
                    ip,
                    isAdmin: false,
                    grantId: grantCheck.grant?.id || null,
                    targetUserId: user.id,
                    canonicalAccountId,
                    accountSummary: grantCheck.account || null,
                    grant: grantCheck.grant || null,
                    auditAction: 'workspace.proxy_override.rotate'
                });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountProxyMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/proxy$/);
        if (wsAccountProxyMatch && req.method === 'PUT') {
            const accountId = decodeRouteParam(wsAccountProxyMatch[1], '账号 ID');
            const body = await readJsonBody(req).catch(() => ({}));
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            if (typeof vaultStore.setGrantProxyOverride !== 'function') {
                sendJson(res, 503, { error: 'Account Vault 代理覆写接口未就绪', code: VAULT_ERROR_CODES.NOT_CONFIGURED });
                return;
            }
            try {
                const grantCheck = await vaultStore.checkUserAccountGrant({
                    userId: user.id,
                    accountId,
                    requiredPerm: 'launch_cloud'
                });
                if (!grantCheck?.allowed) {
                    const isExpired = grantCheck?.code === VAULT_ERROR_CODES.GRANT_EXPIRED || grantCheck?.reason === 'expired';
                    sendJson(res, isExpired ? 410 : 403, {
                        error: isExpired ? '该账号的授权已过期' : '无权修改该账号的代理配置',
                        code: grantCheck?.code || (isExpired ? VAULT_ERROR_CODES.GRANT_EXPIRED : VAULT_ERROR_CODES.GRANT_FORBIDDEN)
                    });
                    return;
                }
                const canonicalAccountId = grantCheck.account?.id || accountId;
                const vaultRunner = getVaultStreamRunner();
                if (typeof vaultRunner?.isAccountBusy === 'function' && vaultRunner.isAccountBusy(canonicalAccountId)) {
                    sendJson(res, 409, {
                        error: 'session_running',
                        code: VAULT_ERROR_CODES.SESSION_RUNNING,
                        message: '该账号云端会话运行中，请先停止后再修改代理；修改将在下次启动生效'
                    });
                    return;
                }

                const normalized = normalizeAndValidateProxyOverride(body, {
                    allowPrivateHosts: Boolean(allowPrivateProxyHosts)
                });
                const existingRec = typeof vaultStore.getGrantProxyOverrideDecrypted === 'function'
                    ? await vaultStore.getGrantProxyOverrideDecrypted({
                        userId: user.id,
                        accountId: canonicalAccountId,
                        grantId: grantCheck.grant?.id || null
                    })
                    : null;
                const existingProxy = extractOverrideProxyFromRecord(existingRec);

                const probeTarget = { ...normalized };
                if (normalized.type !== 'wireguard' && normalized.keepExistingPassword && !normalized.password) {
                    if (existingProxy?.password) {
                        probeTarget.password = existingProxy.password;
                    }
                }
                if (normalized.type === 'wireguard' && normalized.keepExistingWireguardConfig && !normalized.wireguardConfig) {
                    if (!existingProxy?.wireguardConfig) {
                        sendJson(res, 400, {
                            error: '没有可复用的已保存 WireGuard 配置，请重新填写',
                            code: VAULT_ERROR_CODES.PROXY_INVALID
                        });
                        return;
                    }
                    probeTarget.wireguardConfig = existingProxy.wireguardConfig;
                    probeTarget.host = existingProxy.host || normalized.host;
                    probeTarget.port = existingProxy.port || normalized.port;
                }

                // Mandatory tp5 connectivity probe before saving
                let rawProbe = null;
                try {
                    rawProbe = await vaultRunner.probeProxy(probeTarget);
                } catch (probeErr) {
                    if (
                        probeErr?.status === 503
                        || probeErr?.code === VAULT_ERROR_CODES.NOT_CONFIGURED
                        || probeErr?.code === (VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported')
                    ) {
                        sendVaultApiError(res, probeErr);
                        return;
                    }
                    sendJson(res, 422, {
                        error: 'proxy_unreachable',
                        code: VAULT_ERROR_CODES.PROXY_UNREACHABLE,
                        message: probeErr?.message || '代理连通性探测失败，未保存',
                        probe: null
                    });
                    return;
                }

                if (rawProbe?.errorCode === (VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported')) {
                    sendJson(res, 422, {
                        error: 'wireguard_unsupported',
                        code: VAULT_ERROR_CODES.WIREGUARD_UNSUPPORTED || 'vault_wireguard_unsupported',
                        message: rawProbe?.error || VAULT_WIREGUARD_UNSUPPORTED_MESSAGE
                    });
                    return;
                }
                const safeProbe = sanitizeGatewayProbeResult(rawProbe);
                if (rawProbe?.errorCode === VAULT_ERROR_CODES.PROXY_INVALID) {
                    sendJson(res, 400, {
                        error: 'proxy_invalid',
                        code: VAULT_ERROR_CODES.PROXY_INVALID,
                        message: safeProbe?.error || '代理地址无效或命中安全限制',
                        probe: safeProbe
                    });
                    return;
                }
                if (!safeProbe?.ok || !safeProbe?.ip) {
                    sendJson(res, 422, {
                        error: 'proxy_unreachable',
                        code: VAULT_ERROR_CODES.PROXY_UNREACHABLE,
                        message: safeProbe?.error || '代理连通性探测失败，未保存',
                        probe: safeProbe
                    });
                    return;
                }

                // Fail-closed geo consistency check at save time
                const expectedCountry = await resolveExpectedCountryForAccount(vaultStore, canonicalAccountId, grantCheck.account);
                const actualCountry = normalizeIsoCountry2(safeProbe.country);
                const allowProxyGeoMismatch = Boolean(grantCheck.grant?.allowProxyGeoMismatch ?? existingRec?.allowProxyGeoMismatch ?? false);
                if (expectedCountry && actualCountry && actualCountry !== expectedCountry && !allowProxyGeoMismatch) {
                    sendJson(res, 409, {
                        error: 'proxy_geo_mismatch',
                        code: VAULT_ERROR_CODES.PROXY_GEO_MISMATCH,
                        message: `代理出口国家 (${actualCountry}) 与账号归属国家 (${expectedCountry}) 不一致，未保存；如需跨区请联系管理员放行`,
                        expectedCountry,
                        actualCountry,
                        probe: safeProbe
                    });
                    return;
                }

                // Re-check running session guard after probe (TOCTOU protection)
                if (typeof vaultRunner?.isAccountBusy === 'function' && vaultRunner.isAccountBusy(canonicalAccountId)) {
                    sendJson(res, 409, {
                        error: 'session_running',
                        code: VAULT_ERROR_CODES.SESSION_RUNNING,
                        message: '该账号云端会话运行中，请先停止后再修改代理；修改将在下次启动生效'
                    });
                    return;
                }

                const saved = await vaultStore.setGrantProxyOverride({
                    userId: user.id,
                    accountId: canonicalAccountId,
                    grantId: grantCheck.grant?.id || null,
                    proxyConfig: normalized,
                    probeResult: safeProbe,
                    keepExistingPassword: Boolean(normalized.keepExistingPassword),
                    keepExistingWireguardConfig: Boolean(normalized.keepExistingWireguardConfig),
                    allowPrivateHosts: Boolean(allowPrivateProxyHosts),
                    actor: user.username || user.id,
                    ip,
                    isAdmin: isAdminUser
                });

                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'workspace.proxy_override.set',
                    target: canonicalAccountId,
                    detail: {
                        grantId: grantCheck.grant?.id || saved?.grantId || null,
                        type: normalized.type,
                        host: probeTarget.host || null,
                        port: probeTarget.port || null,
                        exitIp: safeProbe.ip || null,
                        exitCountry: actualCountry || null,
                        ipRotationUrl: normalized.ipRotationUrl ? redactUrlForAudit(normalized.ipRotationUrl) : null,
                        ipCheckUrl: normalized.ipCheckUrl ? redactUrlForAudit(normalized.ipCheckUrl) : null
                    }
                });

                sendJson(res, 200, {
                    ok: true,
                    proxyOverride: saved?.proxyOverride ?? saved,
                    probe: safeProbe
                });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        if (wsAccountProxyMatch && req.method === 'DELETE') {
            const accountId = decodeRouteParam(wsAccountProxyMatch[1], '账号 ID');
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            if (typeof vaultStore.clearGrantProxyOverride !== 'function') {
                sendJson(res, 503, { error: 'Account Vault 代理清除接口未就绪', code: VAULT_ERROR_CODES.NOT_CONFIGURED });
                return;
            }
            try {
                const grantCheck = await vaultStore.checkUserAccountGrant({
                    userId: user.id,
                    accountId,
                    requiredPerm: 'view'
                });
                if (!grantCheck?.allowed) {
                    const isExpired = grantCheck?.code === VAULT_ERROR_CODES.GRANT_EXPIRED || grantCheck?.reason === 'expired';
                    sendJson(res, isExpired ? 410 : 403, {
                        error: isExpired ? '该账号的授权已过期' : '无权清除该账号的代理配置',
                        code: grantCheck?.code || (isExpired ? VAULT_ERROR_CODES.GRANT_EXPIRED : VAULT_ERROR_CODES.GRANT_FORBIDDEN)
                    });
                    return;
                }
                const canonicalAccountId = grantCheck.account?.id || accountId;
                const vaultRunner = getVaultStreamRunner();
                if (typeof vaultRunner?.isAccountBusy === 'function' && vaultRunner.isAccountBusy(canonicalAccountId)) {
                    sendJson(res, 409, {
                        error: 'session_running',
                        code: VAULT_ERROR_CODES.SESSION_RUNNING,
                        message: '该账号云端会话运行中，请先停止后再修改代理；修改将在下次启动生效'
                    });
                    return;
                }

                await vaultStore.clearGrantProxyOverride({
                    userId: user.id,
                    accountId: canonicalAccountId,
                    grantId: grantCheck.grant?.id || null,
                    actor: user.username || user.id,
                    ip,
                    isAdmin: false
                });

                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'workspace.proxy_override.clear',
                    target: canonicalAccountId,
                    detail: {
                        grantId: grantCheck.grant?.id || null
                    }
                });

                sendJson(res, 200, { ok: true, cleared: true });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountNoteMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/note$/);
        if (wsAccountNoteMatch && (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH')) {
            const accountId = decodeRouteParam(wsAccountNoteMatch[1], '账号 ID');
            const body = await readJsonBody(req).catch(() => ({}));
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            if (typeof vaultStore.updateWorkspaceGrantNote !== 'function') {
                sendJson(res, 503, { error: 'Account Vault 备注接口未就绪', code: VAULT_ERROR_CODES.NOT_CONFIGURED });
                return;
            }
            if (body?.note !== undefined && body?.note !== null && typeof body.note !== 'string') {
                sendJson(res, 400, { error: '备注格式无效', code: VAULT_ERROR_CODES.INVALID_INPUT });
                return;
            }
            const rawNote = body?.note === null || body?.note === undefined
                ? ''
                : String(body.note).replace(/\0/g, '').trim();
            if (rawNote.length > 1000) {
                sendJson(res, 400, { error: '备注长度不能超过 1000 个字符', code: VAULT_ERROR_CODES.INVALID_INPUT });
                return;
            }
            try {
                const targetUserId = (isAdminUser && typeof body?.userId === 'string' && body.userId.trim())
                    ? body.userId.trim()
                    : user.id;
                const updated = await vaultStore.updateWorkspaceGrantNote({
                    userId: targetUserId,
                    accountId,
                    grantId: typeof body?.grantId === 'string' && body.grantId.trim() ? body.grantId.trim() : null,
                    note: rawNote || null,
                    actor: user.username || user.id,
                    ip,
                    isAdmin: Boolean(isAdminUser && (body?.grantId || body?.userId))
                });
                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'workspace.note.update',
                    target: updated?.accountId || accountId,
                    detail: {
                        grantId: updated?.grantId || null,
                        hasNote: Boolean(updated?.note),
                        noteLength: updated?.note ? String(updated.note).length : 0
                    }
                });
                sendJson(res, 200, {
                    ok: true,
                    grantId: updated?.grantId || null,
                    accountId: updated?.accountId || accountId,
                    grantNote: updated?.note ?? null,
                    note: updated?.note ?? null,
                    updatedAt: updated?.updatedAt || null
                });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountLaunchMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/launch$/);
        if (wsAccountLaunchMatch && req.method === 'POST') {
            const accountId = decodeRouteParam(wsAccountLaunchMatch[1], '账号 ID');
            await readJsonBody(req).catch(() => ({}));
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            try {
                const vaultRunner = getVaultStreamRunner();
                const sess = await vaultRunner.startAccountSession({
                    accountId,
                    user,
                    isAdmin: isAdminUser,
                    ip
                });
                const resolvedAccountId = sess.accountId || accountId;
                // Post-launch TOCTOU re-check: verify session & account grant were not revoked while launching
                const postSession = cloudDb.verifySessionToken(token);
                let postAllowed = Boolean(postSession);
                if (postAllowed && !cloudDb.isAdmin(postSession.user)) {
                    const grantCheck = await vaultStore.checkUserAccountGrant({
                        userId: postSession.user.id,
                        accountId: resolvedAccountId,
                        requiredPerm: 'launch_cloud'
                    });
                    postAllowed = Boolean(grantCheck?.allowed);
                }
                if (!postAllowed) {
                    await vaultRunner.stopAccountSession(resolvedAccountId, {
                        reason: 'revoked_during_launch',
                        actor: user
                    });
                    sendJson(res, 403, { error: '启动期间会话失效或账号权限已被收回', code: 'vault_grant_forbidden' });
                    return;
                }
                sendJson(res, 200, {
                    ok: true,
                    stream: {
                        sessionId: sess.sessionId,
                        accountId: resolvedAccountId,
                        deviceId: sess.deviceId,
                        email: sess.email,
                        display: sess.display,
                        width: sess.width,
                        height: sess.height,
                        expiresAt: sess.expiresAt || null,
                        wsPath: `/ws/vault-vnc/${encodeURIComponent(sess.sessionId)}`,
                        viewerUrl: `/viewer.html?vaultSession=${encodeURIComponent(sess.sessionId)}&accountId=${encodeURIComponent(resolvedAccountId)}&name=${encodeURIComponent(sess.email || resolvedAccountId)}`
                    }
                });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountAntigravityRefreshMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/antigravity\/refresh$/);
        const adminVaultAntigravityRefreshMatch = pathname.match(/^\/api\/admin\/vault\/accounts\/([^/]+)\/antigravity\/refresh$/);
        if ((wsAccountAntigravityRefreshMatch || adminVaultAntigravityRefreshMatch) && req.method === 'POST') {
            if (adminVaultAntigravityRefreshMatch && !isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可调用管理端资格刷新接口' });
                return;
            }
            const rawId = (wsAccountAntigravityRefreshMatch || adminVaultAntigravityRefreshMatch)[1];
            const accountId = decodeRouteParam(rawId, '账号 ID');
            await readJsonBody(req).catch(() => ({}));
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            try {
                const vaultRunner = getVaultStreamRunner();
                const refreshed = await executeAntigravityEligibilityRefresh({
                    vaultStore,
                    vaultRunner,
                    accountId,
                    user,
                    isAdminUser,
                    ip,
                    trigger: adminVaultAntigravityRefreshMatch ? 'admin_manual' : 'workspace_manual'
                });
                sendJson(res, 200, refreshed, { 'Cache-Control': 'no-store', Pragma: 'no-cache' });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountStopMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/stop$/);
        if (wsAccountStopMatch && req.method === 'POST') {
            const accountId = decodeRouteParam(wsAccountStopMatch[1], '账号 ID');
            await readJsonBody(req).catch(() => ({}));
            try {
                const vaultRunner = getVaultStreamRunner();
                const active = vaultRunner?.getSession?.(accountId) || vaultRunner?.getSessionById?.(accountId) || null;
                if (!active) {
                    sendJson(res, 200, { ok: true, alreadyStopped: true });
                    return;
                }
                if (active.userId !== user.id && !isAdminUser) {
                    sendJson(res, 403, { error: '仅管理员或当前会话启动者可关闭此浏览器会话' });
                    return;
                }
                const stoppedAccountId = active.accountId;
                await vaultRunner.stopAccountSession(stoppedAccountId, { reason: 'user_stopped', actor: user });
                const vaultStore = await getVaultStore().catch(() => null);
                if (vaultStore) {
                    triggerAutoAntigravityRefreshBestEffort({
                        vaultStore,
                        accountId: stoppedAccountId,
                        user,
                        isAdminUser,
                        ip,
                        trigger: 'after_cloud_stop'
                    });
                }
                sendJson(res, 200, { ok: true });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountLocalActionMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/local\/(pull|heartbeat|push|release)$/);
        if (wsAccountLocalActionMatch && req.method === 'POST') {
            if (gatewayExecutionPolicy === 'cloud_only') {
                req.resume?.();
                sendJson(res, 403, {
                    error: '当前服务策略为仅云端运行（cloud_only），禁止本地拉取或同步账号环境',
                    code: 'cloud_only_policy',
                    executionPolicy: gatewayExecutionPolicy
                });
                return;
            }
            const accountId = decodeRouteParam(wsAccountLocalActionMatch[1], '账号 ID');
            const localAction = wsAccountLocalActionMatch[2];
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;

            const resolveAuthorizedWorkspaceAccount = async (requiredPerm = 'launch_cloud') => {
                let grant = null;
                let accountSummary = null;
                if (!isAdminUser) {
                    const check = await vaultStore.checkUserAccountGrant({
                        userId: user.id,
                        accountId,
                        requiredPerm
                    });
                    if (!check?.allowed) {
                        const isExpired = check?.code === VAULT_ERROR_CODES.GRANT_EXPIRED || check?.reason === 'expired';
                        const err = new Error(isExpired ? '该账号的授权已过期' : '无权在本地运行或同步该账号');
                        err.status = isExpired ? 410 : 403;
                        err.code = check?.code || (isExpired ? VAULT_ERROR_CODES.GRANT_EXPIRED : VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                        throw err;
                    }
                    grant = check.grant || null;
                    accountSummary = check.account || null;
                    const grantPolicy = String(
                        grant?.executionPolicy ?? grant?.execution_policy ?? check?.executionPolicy ?? ''
                    ).trim().toLowerCase();
                    if (grantPolicy === 'cloud_only') {
                        cloudDb.appendAudit({
                            userId: user.id,
                            username: user.username,
                            ip,
                            action: 'workspace.local.blocked_cloud_only',
                            target: String(accountSummary?.id || accountId),
                            detail: { localAction, executionPolicy: grantPolicy }
                        });
                        const err = new Error('该账号授权策略为仅云端运行（cloud_only），禁止本地拉取或同步');
                        err.status = 403;
                        err.statusCode = 403;
                        err.code = 'cloud_only_policy';
                        throw err;
                    }
                } else {
                    if (typeof vaultStore.checkUserAccountGrant === 'function') {
                        const check = await vaultStore.checkUserAccountGrant({
                            userId: user.id,
                            accountId,
                            requiredPerm
                        }).catch(() => null);
                        if (check?.allowed) {
                            grant = check.grant || null;
                            accountSummary = check.account || null;
                        }
                    }
                    if (!accountSummary && typeof vaultStore.getAccount === 'function') {
                        accountSummary = await vaultStore.getAccount(accountId);
                    }
                }
                if (!accountSummary || !accountSummary.id) {
                    const err = new Error('账号不存在');
                    err.status = 404;
                    err.code = VAULT_ERROR_CODES.NOT_FOUND;
                    throw err;
                }
                let deviceId = String(
                    accountSummary.primaryDeviceId
                    || accountSummary.primary_device_id
                    || accountSummary.device?.primaryNativeProfileId
                    || ''
                ).trim();
                if (!deviceId && typeof vaultStore.ensureAccountDevice === 'function') {
                    try {
                        const ensured = await vaultStore.ensureAccountDevice({
                            accountIdOrEmail: String(accountSummary.id),
                            actor: String(user.username || user.id),
                            ip
                        });
                        if (ensured?.deviceId) {
                            deviceId = String(ensured.deviceId).trim();
                            accountSummary.primaryDeviceId = deviceId;
                        }
                    } catch {
                        // Fall through to caller validation if device cannot be auto-provisioned
                    }
                }
                return {
                    grant,
                    accountSummary,
                    canonicalAccountId: String(accountSummary.id),
                    deviceId,
                    email: String(accountSummary.email || '')
                };
            };

            const releaseWorkspaceLocalLeasesBestEffort = async ({ canonicalAccountId, leaseToken, fencingToken, resourceLeases, machineId, actorName }) => {
                if (Array.isArray(resourceLeases) && resourceLeases.length > 0 && typeof vaultStore.releaseResourceLeases === 'function') {
                    try {
                        await vaultStore.releaseResourceLeases({
                            leases: resourceLeases.map((r) => ({
                                resourceKey: r.resourceKey,
                                leaseToken: r.leaseToken,
                                fencingToken: r.fencingToken
                            })),
                            holderMachineId: machineId,
                            machineId,
                            holderActor: actorName,
                            actor: actorName,
                            ip
                        });
                    } catch {
                        // Best-effort resource lease cleanup
                    }
                }
                if (leaseToken && typeof vaultStore.releaseLease === 'function') {
                    try {
                        await vaultStore.releaseLease({
                            accountIdOrEmail: canonicalAccountId,
                            accountId: canonicalAccountId,
                            leaseToken,
                            fencingToken,
                            machineId,
                            actor: actorName,
                            ip
                        });
                    } catch {
                        // Best-effort account lease cleanup
                    }
                }
            };

            try {
                if (localAction === 'pull') {
                    const body = await readJsonBody(req).catch(() => ({}));
                    const { grant, accountSummary, canonicalAccountId, deviceId, email } = await resolveAuthorizedWorkspaceAccount('launch_cloud');
                    if (!deviceId) {
                        sendJson(res, 409, {
                            error: '该账号尚未绑定有效的浏览器设备，无法同步到本地',
                            code: 'device_missing'
                        });
                        return;
                    }
                    const cooldownRaw = accountSummary.cooldownUntil || accountSummary.cooldown_until || null;
                    const cooldownMs = cooldownRaw ? Date.parse(String(cooldownRaw)) : NaN;
                    if (!isAdminUser && Number.isFinite(cooldownMs) && cooldownMs > Date.now()) {
                        sendJson(res, 409, {
                            error: `该账号处于冷却期（至 ${new Date(cooldownMs).toISOString()}），暂不可启动`,
                            code: 'account_cooldown'
                        });
                        return;
                    }

                    const vaultRunner = getVaultStreamRunner();
                    const activeCloud = vaultRunner?.getSession?.(canonicalAccountId) || null;
                    if (activeCloud) {
                        if (body?.forceStopCloud === true && (isAdminUser || activeCloud.userId === user.id)) {
                            await vaultRunner.stopAccountSession(canonicalAccountId, {
                                reason: 'switched_to_local',
                                actor: user
                            });
                        } else {
                            sendJson(res, 409, {
                                error: `该账号正在云端浏览器运行中（${activeCloud.username || '云端会话'}），请先关闭云端会话后再本地打开`,
                                code: 'cloud_session_active'
                            });
                            return;
                        }
                    } else if (typeof vaultRunner?.isAccountBusy === 'function' && vaultRunner.isAccountBusy(canonicalAccountId)) {
                        sendJson(res, 409, {
                            error: '该账号正在云端启动或关闭中，请稍候数秒再试',
                            code: 'cloud_session_starting'
                        });
                        return;
                    }

                    const cleanMachineId = String(body?.machineId || `local-user:${user.id}`).trim().slice(0, 128) || `local-user:${user.id}`;
                    const cleanHostname = body?.hostname ? String(body.hostname).trim().slice(0, 128) : null;
                    const cleanPid = Number.isInteger(Number(body?.pid)) && Number(body.pid) > 0 ? Number(body.pid) : null;
                    const rawTtl = Number(body?.ttlSec);
                    const cleanTtlSec = Number.isFinite(rawTtl) && rawTtl >= 30 && rawTtl <= 3600 ? Math.trunc(rawTtl) : 180;
                    const actorName = String(user.username || user.id);
                    const acquireLeaseFlag = body?.acquireLease !== false;

                    const bundle = await vaultStore.pullDeviceBundle({
                        accountIdOrEmail: canonicalAccountId,
                        deviceId,
                        includeGoodState: true,
                        machineId: cleanMachineId,
                        actor: actorName,
                        ip
                    });
                    const profileSpec = bundle?.profileSpec || bundle?.device?.profileSpec || null;
                    if (!profileSpec || typeof profileSpec !== 'object' || Array.isArray(profileSpec)) {
                        sendJson(res, 409, {
                            error: '设备缺少有效的 ProfileSpec 指纹配置',
                            code: 'device_missing'
                        });
                        return;
                    }

                    // Resolve effective proxy (grant proxy override -> account default profileSpec.proxy)
                    let overrideRec = null;
                    if (typeof vaultStore.getGrantProxyOverrideDecrypted === 'function' && (!isAdminUser || grant?.id)) {
                        overrideRec = await vaultStore.getGrantProxyOverrideDecrypted({
                            userId: user.id,
                            accountId: canonicalAccountId,
                            grantId: grant?.id || null
                        }).catch(() => null);
                    }
                    const overrideProxy = extractOverrideProxyFromRecord(overrideRec);

                    let effectiveProxy = null;
                    let effectiveProxyGeo = null;
                    let proxySource = 'account_default';
                    const resourceKeys = [];

                    if (overrideProxy) {
                        const ovType = String(overrideProxy.type || overrideProxy.kind || '').trim().toLowerCase();
                        if (ovType === 'wireguard') {
                            effectiveProxy = {
                                type: 'wireguard',
                                host: overrideProxy.host ? String(overrideProxy.host).trim() : null,
                                port: Number.isInteger(Number(overrideProxy.port)) ? Number(overrideProxy.port) : null,
                                wireguardConfig: typeof overrideProxy.wireguardConfig === 'string' ? overrideProxy.wireguardConfig : ''
                            };
                            proxySource = 'grant_override';
                        } else {
                            const scheme = ovType === 'socks5h' ? 'socks5' : (['socks5', 'http', 'https'].includes(ovType) ? ovType : 'socks5');
                            const host = String(overrideProxy.host || '').trim().replace(/^\[|\]$/g, '');
                            const port = Number(overrideProxy.port);
                            if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
                                sendJson(res, 400, {
                                    error: '自定义代理配置无效，请重新编辑代理',
                                    code: VAULT_ERROR_CODES.PROXY_INVALID
                                });
                                return;
                            }
                            const hostPort = host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
                            effectiveProxy = {
                                server: `${scheme}://${hostPort}`,
                                ...(overrideProxy.username !== undefined && overrideProxy.username !== null && String(overrideProxy.username) !== ''
                                    ? { username: String(overrideProxy.username) }
                                    : {}),
                                ...(overrideProxy.password !== undefined && overrideProxy.password !== null && String(overrideProxy.password) !== ''
                                    ? { password: String(overrideProxy.password) }
                                    : {}),
                                ...(overrideProxy.ipRotationUrl ? { ipRotationUrl: String(overrideProxy.ipRotationUrl).trim() } : {})
                            };
                            proxySource = 'grant_override';
                            resourceKeys.push(`proxy-endpoint:${scheme}://${hostPort}`);

                            const cachedProbe = overrideRec?.meta?.lastProbe || grant?.proxyOverride?.lastProbe || null;
                            if (cachedProbe && (cachedProbe.ip || cachedProbe.country || cachedProbe.timezone)) {
                                effectiveProxyGeo = {
                                    ip: cachedProbe.ip ? String(cachedProbe.ip).trim() : null,
                                    country: normalizeIsoCountry2(cachedProbe.country) || null,
                                    timezone: cachedProbe.timezone ? String(cachedProbe.timezone).trim() : null,
                                    city: cachedProbe.city ? String(cachedProbe.city).trim() : null,
                                    region: cachedProbe.region ? String(cachedProbe.region).trim() : null,
                                    org: cachedProbe.org ? String(cachedProbe.org).trim() : null
                                };
                            }

                            if (acquireLeaseFlag && typeof vaultRunner?.probeProxy === 'function') {
                                let probeRes = null;
                                try {
                                    probeRes = await vaultRunner.probeProxy(overrideProxy);
                                } catch (probeErr) {
                                    if (probeErr?.status !== 503 && probeErr?.code !== VAULT_ERROR_CODES.NOT_CONFIGURED) {
                                        sendJson(res, 422, {
                                            error: probeErr?.message || '自定义代理连通性探测失败，已阻止启动',
                                            code: VAULT_ERROR_CODES.PROXY_UNREACHABLE
                                        });
                                        return;
                                    }
                                }
                                if (probeRes) {
                                    if (!probeRes.ok || !probeRes.ip) {
                                        sendJson(res, 422, {
                                            error: probeRes.error || '自定义代理不可达或未返回出口 IP，已阻止启动',
                                            code: VAULT_ERROR_CODES.PROXY_UNREACHABLE
                                        });
                                        return;
                                    }
                                    const expectedCountry = await resolveExpectedCountryForAccount(vaultStore, canonicalAccountId, accountSummary);
                                    const actualCountry = normalizeIsoCountry2(probeRes.country);
                                    const allowGeoMismatch = Boolean(grant?.allowProxyGeoMismatch ?? overrideRec?.allowProxyGeoMismatch ?? false);
                                    if (expectedCountry && actualCountry && actualCountry !== expectedCountry && !allowGeoMismatch) {
                                        sendJson(res, 409, {
                                            error: `自定义代理出口国家 (${actualCountry}) 与账号归属国家 (${expectedCountry}) 不一致，已阻止启动`,
                                            code: VAULT_ERROR_CODES.PROXY_GEO_MISMATCH,
                                            expectedCountry,
                                            actualCountry
                                        });
                                        return;
                                    }
                                    const freshExitIp = String(probeRes.ip).trim();
                                    const sameCachedIp = Boolean(
                                        effectiveProxyGeo?.ip && effectiveProxyGeo.ip === freshExitIp
                                    );
                                    effectiveProxyGeo = {
                                        ip: freshExitIp,
                                        country: actualCountry || (sameCachedIp ? effectiveProxyGeo?.country : null) || null,
                                        timezone: (probeRes.timezone ? String(probeRes.timezone).trim() : null)
                                            || (sameCachedIp ? effectiveProxyGeo?.timezone : null)
                                            || null,
                                        city: (probeRes.city ? String(probeRes.city).trim() : null)
                                            || (sameCachedIp ? effectiveProxyGeo?.city : null)
                                            || null,
                                        region: (probeRes.region ? String(probeRes.region).trim() : null)
                                            || (sameCachedIp ? effectiveProxyGeo?.region : null)
                                            || null,
                                        org: (probeRes.org ? String(probeRes.org).trim() : null)
                                            || (sameCachedIp ? effectiveProxyGeo?.org : null)
                                            || null
                                    };
                                    resourceKeys.push(`exit-ip:${freshExitIp}`);
                                }
                            }
                        }
                    } else {
                        effectiveProxy = profileSpec.proxy || null;
                        const exitSn = String(
                            accountSummary.exitSn
                            || accountSummary.exit_sn
                            || accountSummary.exit?.sn
                            || profileSpec.exitSn
                            || profileSpec.exit
                            || ''
                        ).trim();
                        const exitIp = String(
                            accountSummary.exitIp
                            || accountSummary.exit_ip
                            || accountSummary.exit?.ip
                            || profileSpec.exitIp
                            || ''
                        ).trim();
                        const exitCountry = normalizeIsoCountry2(
                            accountSummary.exitCountry
                            || accountSummary.exit_country
                            || accountSummary.exit?.country
                            || profileSpec.country
                        ) || null;
                        if (exitIp || exitCountry) {
                            effectiveProxyGeo = {
                                ip: exitIp || null,
                                country: exitCountry,
                                timezone: profileSpec.resolvedTimezoneId || profileSpec.timezoneId || null,
                                city: accountSummary.exitCity || accountSummary.exit_city || null,
                                region: null,
                                org: accountSummary.exitOrg || accountSummary.exit_org || accountSummary.exitIsp || accountSummary.exit_isp || null
                            };
                        }
                        if (disableDirectEgress && !effectiveProxy) {
                            sendJson(res, 409, {
                                error: '服务器已禁用直连出口：该账号未绑定可用代理，请先点击「编辑代理」配置代理后再本地打开',
                                code: 'vault_proxy_required'
                            });
                            return;
                        }
                        if (exitSn) resourceKeys.push(`tunnel:${exitSn}`);
                        if (exitIp) resourceKeys.push(`exit-ip:${exitIp}`);
                    }

                    let lease = null;
                    let resourceLeases = [];
                    if (acquireLeaseFlag) {
                        lease = await vaultStore.acquireLease({
                            accountIdOrEmail: canonicalAccountId,
                            accountId: canonicalAccountId,
                            deviceId,
                            machineId: cleanMachineId,
                            hostname: cleanHostname,
                            pid: cleanPid,
                            actor: actorName,
                            ttlSec: cleanTtlSec,
                            leaseToken: body?.leaseToken ? String(body.leaseToken) : null,
                            ip
                        });
                        if (resourceKeys.length > 0 && typeof vaultStore.acquireResourceLeases === 'function') {
                            try {
                                const resOut = await vaultStore.acquireResourceLeases({
                                    keys: [...new Set(resourceKeys)],
                                    ttlSec: cleanTtlSec,
                                    holderMachineId: cleanMachineId,
                                    machineId: cleanMachineId,
                                    holderHostname: cleanHostname,
                                    hostname: cleanHostname,
                                    holderPid: cleanPid,
                                    pid: cleanPid,
                                    holderActor: actorName,
                                    actor: actorName,
                                    meta: {
                                        accountId: canonicalAccountId,
                                        userId: user.id,
                                        mode: 'local_workspace',
                                        proxySource
                                    },
                                    ip
                                });
                                resourceLeases = Array.isArray(resOut?.leases) ? resOut.leases : [];
                            } catch (resErr) {
                                await releaseWorkspaceLocalLeasesBestEffort({
                                    canonicalAccountId,
                                    leaseToken: lease?.leaseToken,
                                    fencingToken: lease?.fencingToken,
                                    resourceLeases: [],
                                    machineId: cleanMachineId,
                                    actorName
                                });
                                throw resErr;
                            }
                        }

                        // Post-acquire TOCTOU check: ensure grant/session/policy was not revoked or tightened during pull
                        const postSession = cloudDb.verifySessionToken(token);
                        let postAllowed = Boolean(postSession);
                        let postPolicyBlocked = false;
                        if (postAllowed && !cloudDb.isAdmin(postSession.user)) {
                            const recheck = await vaultStore.checkUserAccountGrant({
                                userId: postSession.user.id,
                                accountId: canonicalAccountId,
                                requiredPerm: 'launch_cloud'
                            });
                            if (!recheck?.allowed) {
                                postAllowed = false;
                            } else {
                                const recheckPolicy = String(
                                    recheck.grant?.executionPolicy ?? recheck.grant?.execution_policy ?? recheck.executionPolicy ?? ''
                                ).trim().toLowerCase();
                                if (recheckPolicy === 'cloud_only') {
                                    postAllowed = false;
                                    postPolicyBlocked = true;
                                }
                            }
                        }
                        if (!postAllowed || (typeof vaultRunner?.isAccountBusy === 'function' && vaultRunner.isAccountBusy(canonicalAccountId))) {
                            await releaseWorkspaceLocalLeasesBestEffort({
                                canonicalAccountId,
                                leaseToken: lease?.leaseToken,
                                fencingToken: lease?.fencingToken,
                                resourceLeases,
                                machineId: cleanMachineId,
                                actorName
                            });
                            sendJson(
                                res,
                                !postAllowed ? 403 : 409,
                                {
                                    error: postPolicyBlocked
                                        ? '拉取期间该账号授权策略已收紧为仅云端运行（cloud_only）'
                                        : (!postAllowed ? '拉取期间会话失效或账号权限已被收回' : '拉取期间该账号已在云端启动，请先关闭云端会话'),
                                    code: postPolicyBlocked
                                        ? 'cloud_only_policy'
                                        : (!postAllowed ? 'vault_grant_forbidden' : 'cloud_session_active')
                                }
                            );
                            return;
                        }
                    }

                    const expectedIdentitySha256 = bundle?.identitySha256 || bundle?.device?.identitySha256 || null;
                    const revision = bundle?.revision !== undefined && bundle?.revision !== null ? Number(bundle.revision) : null;
                    const digestSource = JSON.stringify({
                        revision,
                        identitySha256: expectedIdentitySha256,
                        profileSpec,
                        effectiveProxy,
                        effectiveProxyGeo,
                        storageState: bundle?.storageState || null,
                        goodStorageState: bundle?.goodStorageState || null
                    });
                    const rawBytes = Buffer.byteLength(digestSource, 'utf8');
                    const contentSha256 = crypto.createHash('sha256').update(digestSource).digest('hex');
                    const clientContentSha256 = String(body?.clientContentSha256 || '').trim().toLowerCase();
                    const archiveUnchanged = Boolean(
                        /^[0-9a-f]{64}$/.test(clientContentSha256) && clientContentSha256 === contentSha256
                    );

                    const leasePayload = lease
                        ? {
                            leaseToken: lease.leaseToken,
                            fencingToken: lease.fencingToken,
                            expiresAt: lease.expiresAt || null,
                            machineId: cleanMachineId
                        }
                        : null;

                    const responsePayload = {
                        ok: true,
                        accountId: canonicalAccountId,
                        email,
                        deviceId,
                        revision,
                        identitySha256: expectedIdentitySha256,
                        contentSha256,
                        archiveUnchanged,
                        rawBytes: archiveUnchanged ? 0 : rawBytes,
                        proxySource,
                        effectiveProxy,
                        effectiveProxyGeo,
                        profileSpec: archiveUnchanged ? null : profileSpec,
                        storageState: archiveUnchanged ? null : (bundle?.storageState || null),
                        goodStorageState: archiveUnchanged ? null : (bundle?.goodStorageState || null),
                        loginCookieCount: Number(bundle?.loginCookieCount || 0),
                        goodCookieCount: Number(bundle?.goodCookieCount || 0),
                        lease: leasePayload,
                        resourceLeases
                    };

                    cloudDb.appendAudit({
                        userId: user.id,
                        username: user.username,
                        ip,
                        action: 'workspace.local.pull',
                        target: canonicalAccountId,
                        detail: {
                            deviceId,
                            acquireLease: acquireLeaseFlag,
                            archiveUnchanged,
                            rawBytes: archiveUnchanged ? 0 : rawBytes,
                            proxySource,
                            revision
                        }
                    });

                    applySyncDictResponseHeaders(res);
                    if (acceptsSyncStream(req)) {
                        const reqAcceptDict = normalizeDictSha256(req.headers['x-sync-accept-dict-sha256']);
                        const chosenDict = reqAcceptDict ? syncDictCatalog.getDict(reqAcceptDict) : null;
                        const streamMeta = {
                            ...responsePayload,
                            storageState: null,
                            goodStorageState: null
                        };
                        let payloadStream = null;
                        if (!archiveUnchanged) {
                            const dynamicBodyBuf = Buffer.from(JSON.stringify({
                                storageState: bundle?.storageState || null,
                                goodStorageState: bundle?.goodStorageState || null
                            }), 'utf8');
                            const zstdComp = createSyncZstdCompressStream({
                                dict: chosenDict?.dict || null,
                                ldm: true
                            });
                            Readable.from([dynamicBodyBuf]).pipe(zstdComp);
                            payloadStream = zstdComp;
                        }
                        const { headerBuf } = encodeSyncStreamHeader({
                            meta: streamMeta,
                            hasPayloadStream: Boolean(payloadStream),
                            dictSha256: payloadStream && chosenDict ? chosenDict.sha256 : null,
                            ldm: true
                        });
                        const envelopeStream = createSyncEnvelopeReadStream({
                            headerBuf,
                            payloadStream
                        });
                        res.writeHead(200, {
                            'Content-Type': SYNC_STREAM_CONTENT_TYPE,
                            'Transfer-Encoding': 'chunked',
                            'Cache-Control': 'no-store',
                            'X-Sync-Raw-Bytes': String(archiveUnchanged ? 0 : rawBytes),
                            'X-Sync-Archive-Unchanged': archiveUnchanged ? '1' : '0'
                        });
                        let sentWire = 0;
                        envelopeStream.on('data', (c) => {
                            sentWire += c.length;
                            recordGatewayTxBytes(c.length);
                        });
                        await new Promise((resolve, reject) => {
                            pipeline(envelopeStream, res, (err) => {
                                if (err && !res.writableEnded) reject(err);
                                else resolve();
                            });
                        });
                        return;
                    }

                    const acceptHeader = String(req.headers.accept || '').toLowerCase();
                    const acceptsSyncBinary = acceptHeader
                        .split(',')
                        .some((part) => part.split(';')[0].trim() === SYNC_FRAME_CONTENT_TYPE);
                    if (acceptsSyncBinary) {
                        const encoded = encodeSyncBinaryFrame({
                            meta: responsePayload,
                            archiveBuffer: null,
                            duplex: null,
                            allowDict: false,
                            feedToTrainer: false,
                            level: 9
                        });
                        res.writeHead(200, {
                            'Content-Type': SYNC_FRAME_CONTENT_TYPE,
                            'Content-Length': String(encoded.frame.length),
                            'Cache-Control': 'no-store',
                            'X-Sync-Wire-Bytes': String(encoded.frame.length),
                            'X-Sync-Raw-Bytes': String(archiveUnchanged ? 0 : rawBytes),
                            'X-Sync-Archive-Unchanged': archiveUnchanged ? '1' : '0'
                        });
                        recordGatewayTxBytes(encoded.frame.length);
                        res.end(encoded.frame);
                        return;
                    }

                    sendJson(res, 200, responsePayload, { 'Cache-Control': 'no-store', Pragma: 'no-cache' });
                    return;
                }

                if (localAction === 'heartbeat') {
                    const body = await readJsonBody(req).catch(() => ({}));
                    const { canonicalAccountId } = await resolveAuthorizedWorkspaceAccount('launch_cloud');
                    const leaseToken = String(body?.leaseToken || '').trim();
                    if (!leaseToken) {
                        sendJson(res, 400, { error: '缺少 leaseToken', code: VAULT_ERROR_CODES.INVALID_INPUT });
                        return;
                    }
                    const cleanMachineId = String(body?.machineId || `local-user:${user.id}`).trim().slice(0, 128) || `local-user:${user.id}`;
                    const rawTtl = Number(body?.ttlSec);
                    const cleanTtlSec = Number.isFinite(rawTtl) && rawTtl >= 30 && rawTtl <= 3600 ? Math.trunc(rawTtl) : 180;
                    const renewed = await vaultStore.heartbeatLease({
                        accountIdOrEmail: canonicalAccountId,
                        accountId: canonicalAccountId,
                        leaseToken,
                        fencingToken: body?.fencingToken ?? null,
                        pid: Number.isInteger(Number(body?.pid)) && Number(body.pid) > 0 ? Number(body.pid) : null,
                        machineId: cleanMachineId,
                        ttlSec: cleanTtlSec
                    });
                    if (Array.isArray(body?.resourceLeases) && body.resourceLeases.length > 0 && typeof vaultStore.heartbeatResourceLeases === 'function') {
                        await vaultStore.heartbeatResourceLeases({
                            leases: body.resourceLeases.map((r) => ({
                                resourceKey: r.resourceKey,
                                leaseToken: r.leaseToken,
                                fencingToken: r.fencingToken
                            })),
                            ttlSec: cleanTtlSec,
                            holderMachineId: cleanMachineId,
                            machineId: cleanMachineId
                        }).catch(() => {});
                    }
                    sendJson(res, 200, { ok: true, expiresAt: renewed?.expiresAt || null });
                    return;
                }

                if (localAction === 'push') {
                    applySyncDictResponseHeaders(res);
                    let body = null;
                    let wireBytes = 0;
                    if (hasSyncStreamContentType(req)) {
                        let parsedStream;
                        try {
                            parsedStream = await readSyncStreamHeader(req, {
                                onBytes: (n) => {
                                    wireBytes += n;
                                    recordGatewayRxBytes(n);
                                }
                            });
                        } catch (err) {
                            sendJson(res, err?.status || 400, { error: err?.message || '无效的流式同步头' });
                            return;
                        }
                        body = parsedStream.meta || {};
                        if (parsedStream.hasPayloadStream && parsedStream.payloadStream) {
                            let dictBuf = null;
                            if (parsedStream.dictSha256) {
                                const dictEntry = syncDictCatalog.getDict(parsedStream.dictSha256);
                                if (!dictEntry) {
                                    try { parsedStream.payloadStream.destroy(); } catch {}
                                    sendJson(res, 428, {
                                        error: 'dict_missing',
                                        dictSha256: parsedStream.dictSha256,
                                        currentDict: syncDictCatalog.getManifest().current
                                    });
                                    return;
                                }
                                dictBuf = dictEntry.dict;
                            }
                            const decomp = createSyncZstdDecompressStream({ dict: dictBuf });
                            const limitGuard = createByteLimitTransform({
                                maxBytes: 32 * 1024 * 1024,
                                errorStatus: 413,
                                errorMessage: 'storageState 解压后超过 32 MiB 安全上限'
                            });
                            const jsonChunks = [];
                            limitGuard.on('data', (c) => jsonChunks.push(c));
                            await new Promise((resolve, reject) => {
                                pipeline(parsedStream.payloadStream, decomp, limitGuard, (err) => {
                                    if (err) reject(err);
                                    else resolve();
                                });
                            });
                            const parsedDynamic = JSON.parse(Buffer.concat(jsonChunks).toString('utf8'));
                            body.storageState = parsedDynamic?.storageState ?? parsedDynamic;
                        }
                    } else if (hasSyncBinaryContentType(req)) {
                        const wireBuf = await readRawBody(req, SYNC_MAX_BODY_BYTES, {
                            onBytes: recordGatewayRxBytes
                        });
                        wireBytes = wireBuf.length;
                        const decoded = decodeSyncBinaryFrame(wireBuf, {
                            duplex: null,
                            maxArchiveBytes: SYNC_MAX_ARCHIVE_BYTES
                        });
                        body = decoded.meta || {};
                        if (decoded.archiveBuffer && decoded.archiveBuffer.length > 0 && !body.storageState) {
                            body.storageState = JSON.parse(decoded.archiveBuffer.toString('utf8'));
                        }
                    } else {
                        body = await readJsonBody(req, 16 * 1024 * 1024);
                    }

                    const { canonicalAccountId, deviceId } = await resolveAuthorizedWorkspaceAccount('launch_cloud');
                    if (!deviceId) {
                        sendJson(res, 409, { error: '该账号尚未绑定浏览器设备', code: 'device_missing' });
                        return;
                    }
                    const storageState = body?.storageState;
                    if (!storageState || (typeof storageState !== 'object' && !Array.isArray(storageState))) {
                        sendJson(res, 400, { error: '缺少有效的 storageState 数据', code: VAULT_ERROR_CODES.INVALID_INPUT });
                        return;
                    }
                    const rawBytes = Buffer.byteLength(JSON.stringify(storageState), 'utf8');
                    const cleanMachineId = String(body?.machineId || `local-user:${user.id}`).trim().slice(0, 128) || `local-user:${user.id}`;
                    const actorName = String(user.username || user.id);
                    const suppliedLeaseToken = String(body?.leaseToken || '').trim();
                    const suppliedFencingToken = body?.fencingToken ?? null;
                    const resourceLeases = Array.isArray(body?.resourceLeases) ? body.resourceLeases : [];
                    const releaseAfterPush = body?.releaseLease !== false;
                    const baseRevision = body?.baseRevision !== undefined && body?.baseRevision !== null ? Number(body.baseRevision) : null;

                    let effectiveLeaseToken = suppliedLeaseToken;
                    let effectiveFencingToken = suppliedFencingToken;
                    let tempLeaseAcquired = false;

                    if (!effectiveLeaseToken) {
                        const vaultRunner = getVaultStreamRunner();
                        if (typeof vaultRunner?.isAccountBusy === 'function' && vaultRunner.isAccountBusy(canonicalAccountId)) {
                            sendJson(res, 409, {
                                error: '该账号当前正在云端运行中，无法无租约覆盖回传',
                                code: 'cloud_session_active'
                            });
                            return;
                        }
                        const tempLease = await vaultStore.acquireLease({
                            accountIdOrEmail: canonicalAccountId,
                            accountId: canonicalAccountId,
                            deviceId,
                            machineId: cleanMachineId,
                            hostname: body?.hostname ? String(body.hostname).trim().slice(0, 128) : null,
                            pid: Number.isInteger(Number(body?.pid)) && Number(body.pid) > 0 ? Number(body.pid) : null,
                            actor: actorName,
                            ttlSec: 60,
                            ip
                        });
                        effectiveLeaseToken = tempLease.leaseToken;
                        effectiveFencingToken = tempLease.fencingToken;
                        tempLeaseAcquired = true;
                    }

                    let pushResult = null;
                    try {
                        pushResult = await vaultStore.pushDeviceBundle({
                            accountIdOrEmail: canonicalAccountId,
                            deviceId,
                            profileSpec: null,
                            storageState,
                            leaseToken: effectiveLeaseToken,
                            fencingToken: effectiveFencingToken,
                            requireLease: true,
                            rejectOnGoodDowngrade: false,
                            ...(tempLeaseAcquired && baseRevision !== null && Number.isFinite(baseRevision) && !body?.forceOverwrite
                                ? { baseRevision }
                                : {}),
                            machineId: cleanMachineId,
                            actor: actorName,
                            ip
                        });
                    } finally {
                        if (tempLeaseAcquired || releaseAfterPush) {
                            await releaseWorkspaceLocalLeasesBestEffort({
                                canonicalAccountId,
                                leaseToken: effectiveLeaseToken,
                                fencingToken: effectiveFencingToken,
                                resourceLeases,
                                machineId: cleanMachineId,
                                actorName
                            });
                        }
                    }

                    cloudDb.appendAudit({
                        userId: user.id,
                        username: user.username,
                        ip,
                        action: 'workspace.local.push',
                        target: canonicalAccountId,
                        detail: {
                            deviceId,
                            revision: pushResult?.revision ?? null,
                            deduplicated: Boolean(pushResult?.deduplicated),
                            loginCookieCount: pushResult?.loginCookieCount ?? null,
                            preservedGoodSnapshot: Boolean(pushResult?.preservedGoodSnapshot),
                            rawBytes,
                            wireBytes: wireBytes || rawBytes,
                            releasedLease: Boolean(tempLeaseAcquired || releaseAfterPush)
                        }
                    });

                    triggerAutoAntigravityRefreshBestEffort({
                        vaultStore,
                        accountId: canonicalAccountId,
                        user,
                        isAdminUser,
                        ip,
                        trigger: 'after_local_push'
                    });

                    sendJson(res, 200, {
                        ok: true,
                        accountId: canonicalAccountId,
                        deviceId,
                        revision: pushResult?.revision ?? null,
                        deduplicated: Boolean(pushResult?.deduplicated),
                        loginCookieCount: pushResult?.loginCookieCount ?? 0,
                        goodCookieCount: pushResult?.goodCookieCount ?? 0,
                        preservedGoodSnapshot: Boolean(pushResult?.preservedGoodSnapshot),
                        rawBytes,
                        wireBytes: wireBytes || rawBytes,
                        released: Boolean(tempLeaseAcquired || releaseAfterPush)
                    });
                    return;
                }

                if (localAction === 'release') {
                    const body = await readJsonBody(req).catch(() => ({}));
                    const { canonicalAccountId } = await resolveAuthorizedWorkspaceAccount('launch_cloud');
                    const cleanMachineId = String(body?.machineId || `local-user:${user.id}`).trim().slice(0, 128) || `local-user:${user.id}`;
                    const actorName = String(user.username || user.id);
                    const leaseToken = String(body?.leaseToken || '').trim();
                    const resourceLeases = Array.isArray(body?.resourceLeases) ? body.resourceLeases : [];

                    if (leaseToken) {
                        await releaseWorkspaceLocalLeasesBestEffort({
                            canonicalAccountId,
                            leaseToken,
                            fencingToken: body?.fencingToken ?? null,
                            resourceLeases,
                            machineId: cleanMachineId,
                            actorName
                        });
                    } else if (isAdminUser && typeof vaultStore.forceReleaseLease === 'function') {
                        await vaultStore.forceReleaseLease({
                            accountIdOrEmail: canonicalAccountId,
                            reason: 'admin_release_local_workspace',
                            actor: actorName,
                            ip
                        });
                    } else {
                        sendJson(res, 409, {
                            error: '非本机持有的活跃租约，请联系管理员释放或等待租约到期自动回收',
                            code: VAULT_ERROR_CODES.LEASE_CONFLICT
                        });
                        return;
                    }

                    cloudDb.appendAudit({
                        userId: user.id,
                        username: user.username,
                        ip,
                        action: 'workspace.local.release',
                        target: canonicalAccountId,
                        detail: { hadLeaseToken: Boolean(leaseToken) }
                    });
                    sendJson(res, 200, { ok: true, released: true });
                    return;
                }
            } catch (err) {
                sendVaultApiError(res, err);
                return;
            }
        }

        // ---- Projects ----
        if (pathname === '/api/projects' && req.method === 'GET') {
            const allProjects = await callStudioRpc('projects', {});
            const list = Array.isArray(allProjects) ? allProjects : [];
            if (isAdminUser) {
                sendJson(res, 200, { ok: true, projects: list });
                return;
            }
            const { projectMap } = cloudDb.getUserGrants(user.id);
            const visible = list.filter((proj) => projectMap.has(proj.id));
            sendJson(res, 200, { ok: true, projects: visible });
            return;
        }

        if (pathname === '/api/projects' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可创建分组' });
                return;
            }
            const body = await readJsonBody(req);
            const created = await callStudioRpc('create_project', { name: body.name });
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'project.create', target: created?.id, detail: { name: body.name } });
            sendJson(res, 201, { ok: true, project: created });
            return;
        }

        const projDeleteMatch = pathname.match(/^\/api\/projects\/([^/]+)$/);
        if (projDeleteMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可删除分组' });
                return;
            }
            const id = decodeURIComponent(projDeleteMatch[1]);
            // Snapshot profiles in this project before deletion so we can re-enforce active streams
            const beforeProfiles = await callStudioRpc('profiles', {});
            const affectedProfileIds = new Set(
                (Array.isArray(beforeProfiles) ? beforeProfiles : [])
                    .filter((p) => p && p.project_id === id)
                    .map((p) => p.id)
            );
            await callStudioRpc('delete_project', { id });
            cloudDb.removeAllGrantsForProject?.(id, { actor: user, ip });
            invalidateProfileCache();
            // Re-enforce revocation for any non-admin user with active streams/viewers/local leases on profiles formerly in this project
            if (affectedProfileIds.size > 0) {
                const affectedUserIds = new Set();
                for (const pid of affectedProfileIds) {
                    const lease = getActiveLocalLease(pid);
                    if (lease?.userId) affectedUserIds.add(lease.userId);
                }
                for (const sess of streams.listSessions()) {
                    if (!affectedProfileIds.has(sess.profileId)) continue;
                    if (sess.userId) affectedUserIds.add(sess.userId);
                    const full = streams.getSession(sess.profileId);
                    if (full?.wsClients) {
                        for (const entry of full.wsClients) {
                            if (entry && typeof entry === 'object' && entry.userId) {
                                affectedUserIds.add(entry.userId);
                            }
                        }
                    }
                }
                if (typeof streams.hasPendingStarts === 'function' && streams.hasPendingStarts()) {
                    for (const u of cloudDb.listUsers()) {
                        if (!cloudDb.isAdmin(u) && streams.hasPendingStarts(u.id)) {
                            affectedUserIds.add(u.id);
                        }
                    }
                }
                for (const uid of affectedUserIds) {
                    const u = cloudDb.getUserById(uid);
                    if (u && !cloudDb.isAdmin(u)) {
                        await enforceRevocationForUser(uid, user, '所属分组已被管理员删除');
                    }
                }
            }
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'project.delete', target: id });
            sendJson(res, 200, { ok: true });
            return;
        }

        // ---- Presets ----
        if (pathname === '/api/presets' && req.method === 'GET') {
            const presets = await callStudioRpc('suite_presets', {});
            sendJson(res, 200, { ok: true, presets });
            return;
        }

        // ---- Proxies ----
        if (pathname === '/api/proxies' && req.method === 'GET') {
            if (!canReadProxies) {
                sendJson(res, 403, { error: '无权查看代理池列表' });
                return;
            }
            const allProxies = await callStudioRpc('proxies', {});
            const list = Array.isArray(allProxies) ? allProxies : [];
            sendJson(res, 200, {
                ok: true,
                proxies: list
            });
            return;
        }

        if (pathname === '/api/proxies' && req.method === 'POST') {
            if (!canManageProxies) {
                sendJson(res, 403, { error: '无权新增/修改代理池（需要「更换代理」权限）' });
                return;
            }
            const body = await readJsonBody(req);
            const saved = await callStudioRpc('save_proxy', { proxy: body });
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'proxy.save', target: saved?.id, detail: { name: body.name, host: body.host, port: body.port } });
            sendJson(res, 200, { ok: true, proxy: saved });
            return;
        }

        if (pathname === '/api/proxies/batch' && req.method === 'POST') {
            if (!canManageProxies) {
                sendJson(res, 403, { error: '无权批量导入代理池（需要「更换代理」权限）' });
                return;
            }
            const body = await readJsonBody(req);
            const items = Array.isArray(body?.proxies) ? body.proxies.slice(0, 500) : [];
            if (items.length === 0) {
                sendJson(res, 400, { error: '请至少提供一条有效代理' });
                return;
            }
            const added = [];
            const failed = [];
            for (const item of items) {
                try {
                    const saved = await callStudioRpc('save_proxy', { proxy: item });
                    added.push(saved);
                } catch (err) {
                    failed.push({
                        raw: item?.raw || `${item?.host || ''}:${item?.port || ''}`,
                        error: err?.message || String(err)
                    });
                }
            }
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'proxy.batch_import',
                detail: { requested: items.length, added: added.length, failed: failed.length }
            });
            sendJson(res, 200, {
                ok: true,
                added: added.length,
                failedCount: failed.length,
                failed: failed.slice(0, 20),
                proxies: added
            });
            return;
        }

        const proxyIdMatch = pathname.match(/^\/api\/proxies\/([^/]+)$/);
        if (proxyIdMatch && req.method === 'DELETE') {
            if (!canManageProxies) {
                sendJson(res, 403, { error: '无权删除代理（需要「更换代理」权限）' });
                return;
            }
            const id = decodeURIComponent(proxyIdMatch[1]);
            const activeSessions = streams.listSessions();
            if (activeSessions.length > 0) {
                const allProfiles = await callStudioRpc('profiles', {});
                updateProfileCacheFromList(allProfiles);
                const profById = new Map((Array.isArray(allProfiles) ? allProfiles : []).map((p) => [p.id, p]));
                const busy = activeSessions.filter((s) => profById.get(s.profileId)?.proxy_id === id);
                if (busy.length > 0) {
                    sendJson(res, 409, {
                        error: `该代理正被 ${busy.length} 个运行中的云端会话使用，请先关闭对应会话后再删除代理`,
                        activeProfileIds: busy.map((s) => s.profileId)
                    });
                    return;
                }
            }
            await callStudioRpc('delete_proxy', { id });
            invalidateProfileCache();
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'proxy.delete', target: id });
            sendJson(res, 200, { ok: true });
            return;
        }

        const proxyCheckMatch = pathname.match(/^\/api\/proxies\/([^/]+)\/check$/);
        if (proxyCheckMatch && req.method === 'POST') {
            if (!canManageProxies) {
                sendJson(res, 403, { error: '无权检测代理（需要「更换代理」权限）' });
                return;
            }
            const id = decodeRouteParam(proxyCheckMatch[1], '代理 ID');
            const result = await callStudioRpc('check_proxy', { proxyId: id });
            invalidateProfileCache();
            sendJson(res, 200, { ok: true, result });
            return;
        }

        // ---- Profiles ----
        if (pathname === '/api/profiles' && req.method === 'GET') {
            const allProfiles = await callStudioRpc('profiles', {});
            const list = Array.isArray(allProfiles) ? allProfiles : [];
            updateProfileCacheFromList(list);
            const visible = [];
            for (const p of list) {
                const perms = cloudDb.resolveProfilePerms(user, p);
                if (perms.length === 0) continue;
                const unredactedProxy = isAdminUser || canReadProxies || perms.includes('edit_proxy');
                visible.push(redactProfileForUser(p, perms, streams.getSession(p.id), {
                    redactProxy: !unredactedProxy,
                    localLease: getActiveLocalLease(p.id),
                    allowRawSecretReveal: effectiveAllowRawSecretReveal
                }));
            }
            sendJson(res, 200, { ok: true, viewerId: user.id, profiles: visible, directEgressDisabled: disableDirectEgress });
            return;
        }

        if (pathname === '/api/profiles' && req.method === 'POST') {
            const body = await readJsonBody(req);
            if (!body || typeof body !== 'object' || Array.isArray(body)) {
                sendJson(res, 400, { error: '无效的请求体格式' });
                return;
            }
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const existing = body.id ? (allProfiles || []).find((p) => p.id === body.id) : null;
            let sanitizedPayload;
            let effectivePerms;
            let isCredentialOnlyUpdate = false;
            let isNoteOnlyUpdate = false;
            let canManageCredentials = false;

            if (existing) {
                const perms = cloudDb.resolveProfilePerms(user, existing);
                effectivePerms = perms;
                const canNoteOnly = !perms.includes('edit_profile')
                    && !isAdminUser
                    && (perms.includes('view') || perms.includes('launch'))
                    && body.notes !== undefined
                    && [
                        'name', 'status', 'tags', 'account_email', 'account_entries',
                        ...REVEAL_SECRET_FIELDS,
                        ...EDIT_FINGERPRINT_FIELDS,
                        ...EDIT_PROXY_FIELDS,
                        'project_id', 'project_name_new'
                    ].every((f) => body[f] === undefined || JSON.stringify(body[f]) === JSON.stringify(existing[f]));

                if (canNoteOnly) {
                    isNoteOnlyUpdate = true;
                    const cleanNotes = body.notes === null
                        ? ''
                        : String(body.notes).replace(/\0/g, '').trim().slice(0, 2000);
                    sanitizedPayload = {
                        ...existing,
                        id: existing.id,
                        project_id: existing.project_id ?? null,
                        notes: cleanNotes,
                        allow_no_proxy: false
                    };
                } else {
                    if (!perms.includes('edit_profile') && !isAdminUser) {
                        sendJson(res, 403, { error: '无权编辑此环境' });
                        return;
                    }

                    // Detect forbidden field modifications explicitly before building whitelisted payload
                    const hasFingerprintPerm = isAdminUser || perms.includes('edit_fingerprint');
                    const hasProxyPerm = isAdminUser || perms.includes('edit_proxy');
                    const hasRevealPerm = isAdminUser || perms.includes('reveal_secrets');
                    canManageCredentials = hasRevealPerm;

                    const bodyKeys = Object.keys(body);
                    const credOnlyAllowedKeys = new Set([
                        'id',
                        'account_email',
                        'account_password',
                        'account_totp',
                        'account_rt',
                        'account_entries'
                    ]);
                    const touchesSecretField = body.account_password !== undefined
                        || body.account_totp !== undefined
                        || body.account_rt !== undefined
                        || body.account_entries !== undefined;
                    isCredentialOnlyUpdate = bodyKeys.length > 0 && bodyKeys.every((k) => credOnlyAllowedKeys.has(k));
                    if (isCredentialOnlyUpdate && touchesSecretField && !hasRevealPerm) {
                        sendJson(res, 403, { error: '无权修改此环境的账号凭据' });
                        return;
                    }

                    if (!hasFingerprintPerm) {
                        for (const f of EDIT_FINGERPRINT_FIELDS) {
                            if (body[f] !== undefined && JSON.stringify(body[f]) !== JSON.stringify(existing[f])) {
                                sendJson(res, 403, { error: `无权修改环境指纹或启动配置字段（${f}）` });
                                return;
                            }
                        }
                    }
                    if (!hasProxyPerm && body.proxy_id !== undefined && body.proxy_id !== existing.proxy_id) {
                        sendJson(res, 403, { error: '无权更换环境代理' });
                        return;
                    }

                    // Handle project_id reassignment strictly
                    let nextProjectId = existing.project_id ?? null;
                    if (body.project_id !== undefined && body.project_id !== existing.project_id) {
                        const targetProjId = body.project_id || null;
                        const canMove = isAdminUser || (
                            cloudDb.hasProjectPerm(user, targetProjId, 'create_profile')
                            && perms.includes('delete_profile')
                        );
                        if (!canMove) {
                            sendJson(res, 403, { error: '无权将环境移动到目标分组' });
                            return;
                        }
                        nextProjectId = targetProjId;
                    }

                    if (isAdminUser) {
                        sanitizedPayload = { ...existing, ...body, id: existing.id, project_id: nextProjectId };
                    } else {
                        if (body.project_name_new !== undefined && String(body.project_name_new).trim() !== '') {
                            delete body.project_name_new;
                        }
                        sanitizedPayload = { ...existing, id: existing.id, project_id: nextProjectId };
                        delete sanitizedPayload.project_name_new;
                        for (const f of EDIT_PROFILE_FIELDS) {
                            if (body[f] !== undefined) sanitizedPayload[f] = body[f];
                        }
                        if (body.account_entries !== undefined) {
                            sanitizedPayload.account_entries = body.account_entries;
                        }
                        if (hasRevealPerm) {
                            for (const f of REVEAL_SECRET_FIELDS) {
                                if (body[f] !== undefined) sanitizedPayload[f] = body[f];
                            }
                        } else {
                            sanitizedPayload.account_password = existing.account_password;
                            sanitizedPayload.account_totp = existing.account_totp;
                            sanitizedPayload.account_rt = existing.account_rt;
                        }
                        if (hasFingerprintPerm) {
                            for (const f of EDIT_FINGERPRINT_FIELDS) {
                                if (body[f] !== undefined) sanitizedPayload[f] = body[f];
                            }
                        }
                        if (hasProxyPerm) {
                            for (const f of EDIT_PROXY_FIELDS) {
                                if (body[f] !== undefined) sanitizedPayload[f] = body[f];
                            }
                        }
                    }
                }
            } else {
                const projId = body.project_id || null;
                if (!isAdminUser && !cloudDb.hasProjectPerm(user, projId, 'create_profile')) {
                    sendJson(res, 403, { error: '无权在此分组下新建环境' });
                    return;
                }
                canManageCredentials = isAdminUser || cloudDb.hasProjectPerm(user, projId, 'reveal_secrets');
                if (isAdminUser) {
                    sanitizedPayload = { ...body };
                } else {
                    const allowedOnCreate = new Set([
                        'project_id',
                        'preferred_os',
                        'account_entries',
                        ...EDIT_PROFILE_FIELDS,
                        ...EDIT_PROXY_FIELDS,
                        ...EDIT_FINGERPRINT_FIELDS,
                        ...(canManageCredentials ? REVEAL_SECRET_FIELDS : [])
                    ]);
                    sanitizedPayload = {};
                    for (const key of allowedOnCreate) {
                        if (body[key] !== undefined) sanitizedPayload[key] = body[key];
                    }
                    sanitizedPayload.project_id = projId;
                    delete sanitizedPayload.project_name_new;
                }
                // On new profile creation, when persona_id is empty/auto, infer client OS so
                // server.mjs pickBalancedStudioPreset distributes across same-OS SKUs without monoculture.
                const rawCreatePersona = String(sanitizedPayload.persona_id || '').trim();
                const isAutoCreatePersona = !rawCreatePersona
                    || rawCreatePersona.toLowerCase() === 'auto'
                    || rawCreatePersona.toLowerCase() === 'random';
                if (isAutoCreatePersona) {
                    sanitizedPayload.persona_id = '';
                    const resolvedPrefOs = normalizePreferredOsHint(sanitizedPayload.preferred_os || sanitizedPayload.os)
                        || inferPreferredOsFromUserAgent(req.headers['user-agent']);
                    if (resolvedPrefOs) {
                        sanitizedPayload.preferred_os = resolvedPrefOs;
                    } else {
                        delete sanitizedPayload.preferred_os;
                    }
                } else {
                    delete sanitizedPayload.preferred_os;
                }
            }

            const existingEntries = existing ? extractProfileAccountEntries(existing) : [];
            let normalizedEntries = existingEntries;

            if (existing && isNoteOnlyUpdate) {
                // canNoteOnly path: keep existing credentials untouched
                sanitizedPayload.account_email = existing.account_email ?? (existingEntries[0]?.email || '');
                sanitizedPayload.account_password = existing.account_password ?? (existingEntries[0]?.password || '');
                sanitizedPayload.account_totp = existing.account_totp ?? (existingEntries[0]?.totp || '');
                sanitizedPayload.account_rt = existing.account_rt ?? (existingEntries[0]?.rt || '');
                if (existing.account_entries !== undefined || existingEntries.length > 0) {
                    sanitizedPayload.account_entries = existingEntries;
                }
            } else if (body.account_entries !== undefined) {
                if (body.account_entries !== null && !Array.isArray(body.account_entries)) {
                    sendJson(res, 400, { error: 'account_entries 格式无效，必须为数组' });
                    return;
                }
                const rawList = Array.isArray(body.account_entries) ? body.account_entries : [];
                if (rawList.length > PROFILE_MAX_ACCOUNT_ENTRIES) {
                    sendJson(res, 400, { error: `单个环境最多支持绑定 ${PROFILE_MAX_ACCOUNT_ENTRIES} 组平台账号` });
                    return;
                }
                const usedIds = new Set();
                const matchedExistingIds = new Set();
                const builtEntries = [];

                for (let idx = 0; idx < rawList.length; idx += 1) {
                    const item = rawList[idx];
                    if (!item || typeof item !== 'object' || Array.isArray(item)) {
                        sendJson(res, 400, { error: '平台账号条目格式无效' });
                        return;
                    }
                    const matchedExisting = existing
                        ? matchExistingProfileAccountEntry(existingEntries, item.id, idx)
                        : null;
                    if (matchedExisting) {
                        matchedExistingIds.add(matchedExisting.id);
                    }
                    const rawId = typeof item.id === 'string' ? cleanProfileEntryText(item.id, 64) : '';
                    let entryId = rawId || matchedExisting?.id || `acct-${idx + 1}`;
                    if (usedIds.has(entryId)) {
                        entryId = `${entryId.slice(0, 56)}-${idx + 1}`;
                    }
                    usedIds.add(entryId);

                    const platform = cleanProfileEntryText(item.platform, 64);
                    const email = cleanProfileEntryText(item.email, 320);
                    let password = '';
                    let totp = '';
                    let rt = '';

                    if (!canManageCredentials) {
                        password = matchedExisting ? String(matchedExisting.password || '') : '';
                        totp = matchedExisting ? String(matchedExisting.totp || '') : '';
                        rt = matchedExisting ? String(matchedExisting.rt || '') : '';
                    } else {
                        if (item.password === undefined || item.password === PROFILE_SECRET_MASK) {
                            password = matchedExisting ? String(matchedExisting.password || '') : '';
                        } else if (item.password === null || item.password === '') {
                            password = '';
                        } else if (typeof item.password !== 'string') {
                            sendJson(res, 400, { error: '登录密码格式无效' });
                            return;
                        } else {
                            password = cleanProfileEntryText(item.password, 2048, { trim: false });
                        }

                        if (item.totp === undefined || item.totp === PROFILE_SECRET_MASK) {
                            totp = matchedExisting ? String(matchedExisting.totp || '') : '';
                        } else if (item.totp === null || item.totp === '') {
                            totp = '';
                        } else if (typeof item.totp !== 'string') {
                            const entryPrefix = platform
                                ? `平台「${platform}」`
                                : (rawList.length > 1 ? `账号 #${idx + 1} ` : '');
                            sendJson(res, 400, { error: `${entryPrefix}${TOTP_INVALID_FORMAT_ERROR}` });
                            return;
                        } else {
                            const trimmedTotp = cleanProfileEntryText(item.totp, 2048);
                            if (!trimmedTotp) {
                                totp = '';
                            } else if (matchedExisting && trimmedTotp === matchedExisting.totp) {
                                totp = matchedExisting.totp;
                            } else {
                                const labelFallback = [platform, email || sanitizedPayload.name || existing?.id || 'Account']
                                    .filter(Boolean)
                                    .join(':');
                                const parsedTotp = parseAndValidateProfileTotp(trimmedTotp, { labelFallback });
                                if (!parsedTotp.ok) {
                                    const entryPrefix = platform
                                        ? `平台「${platform}」`
                                        : (rawList.length > 1 ? `账号 #${idx + 1} ` : '');
                                    sendJson(res, 400, { error: `${entryPrefix}${parsedTotp.error}` });
                                    return;
                                }
                                totp = parsedTotp.normalized;
                            }
                        }

                        if (item.rt === undefined || item.rt === PROFILE_SECRET_MASK) {
                            rt = matchedExisting ? String(matchedExisting.rt || '') : '';
                        } else if (item.rt === null || item.rt === '') {
                            rt = '';
                        } else if (typeof item.rt !== 'string') {
                            sendJson(res, 400, { error: 'VT / RT Token 格式无效' });
                            return;
                        } else {
                            rt = cleanProfileEntryText(item.rt, 16384);
                        }
                    }

                    if (!email && !password && !totp && !rt) continue;
                    builtEntries.push({ id: entryId, platform, email, password, totp, rt });
                }

                if (existing && !canManageCredentials) {
                    for (const oldEntry of existingEntries) {
                        if (!matchedExistingIds.has(oldEntry.id) && (oldEntry.password || oldEntry.totp || oldEntry.rt)) {
                            let keepId = oldEntry.id;
                            if (usedIds.has(keepId)) keepId = `${keepId.slice(0, 56)}-keep`;
                            usedIds.add(keepId);
                            builtEntries.push({ ...oldEntry, id: keepId });
                        }
                    }
                }

                normalizedEntries = builtEntries;
                const first = normalizedEntries[0] || null;
                sanitizedPayload.account_entries = normalizedEntries;
                sanitizedPayload.account_email = first ? first.email : '';
                sanitizedPayload.account_password = first ? first.password : '';
                sanitizedPayload.account_totp = first ? first.totp : '';
                sanitizedPayload.account_rt = first ? first.rt : '';
            } else {
                const nextEmail = sanitizedPayload.account_email !== undefined
                    ? cleanProfileEntryText(sanitizedPayload.account_email, 320)
                    : (existing ? cleanProfileEntryText(existing.account_email || existingEntries[0]?.email, 320) : '');
                let nextPassword = '';
                let nextTotp = '';
                let nextRt = '';

                if (existing) {
                    const prevPw = String(existing.account_password ?? existingEntries[0]?.password ?? '');
                    const prevTotp = String(existing.account_totp ?? existingEntries[0]?.totp ?? '');
                    const prevRt = String(existing.account_rt ?? existingEntries[0]?.rt ?? '');
                    if (!canManageCredentials) {
                        nextPassword = prevPw;
                        nextTotp = prevTotp;
                        nextRt = prevRt;
                    } else {
                        if (body.account_password === undefined || body.account_password === PROFILE_SECRET_MASK) {
                            nextPassword = prevPw;
                        } else if (body.account_password === null || body.account_password === '') {
                            nextPassword = '';
                        } else if (typeof body.account_password !== 'string') {
                            sendJson(res, 400, { error: '登录密码格式无效' });
                            return;
                        } else {
                            nextPassword = body.account_password.replace(/\0/g, '').trim().slice(0, 2048);
                        }

                        if (body.account_totp === undefined || body.account_totp === PROFILE_SECRET_MASK) {
                            nextTotp = prevTotp;
                        } else if (body.account_totp === null || body.account_totp === '') {
                            nextTotp = '';
                        } else {
                            const parsedTotp = parseAndValidateProfileTotp(body.account_totp, {
                                labelFallback: nextEmail || sanitizedPayload.name || existing.id
                            });
                            if (!parsedTotp.ok) {
                                sendJson(res, 400, { error: parsedTotp.error });
                                return;
                            }
                            nextTotp = parsedTotp.normalized;
                        }

                        if (body.account_rt === undefined || body.account_rt === PROFILE_SECRET_MASK) {
                            nextRt = prevRt;
                        } else if (body.account_rt === null || body.account_rt === '') {
                            nextRt = '';
                        } else if (typeof body.account_rt !== 'string') {
                            sendJson(res, 400, { error: 'VT / RT Token 格式无效' });
                            return;
                        } else {
                            nextRt = cleanProfileEntryText(body.account_rt, 16384);
                        }
                    }
                } else if (canManageCredentials) {
                    if (
                        body.account_password === undefined
                        || body.account_password === null
                        || body.account_password === ''
                        || body.account_password === PROFILE_SECRET_MASK
                    ) {
                        nextPassword = '';
                    } else if (typeof body.account_password !== 'string') {
                        sendJson(res, 400, { error: '登录密码格式无效' });
                        return;
                    } else {
                        nextPassword = body.account_password.replace(/\0/g, '').trim().slice(0, 2048);
                    }

                    if (
                        body.account_totp === undefined
                        || body.account_totp === null
                        || body.account_totp === ''
                        || body.account_totp === PROFILE_SECRET_MASK
                    ) {
                        nextTotp = '';
                    } else {
                        const parsedTotp = parseAndValidateProfileTotp(body.account_totp, {
                            labelFallback: nextEmail || sanitizedPayload.name || 'Account'
                        });
                        if (!parsedTotp.ok) {
                            sendJson(res, 400, { error: parsedTotp.error });
                            return;
                        }
                        nextTotp = parsedTotp.normalized;
                    }

                    if (
                        body.account_rt === undefined
                        || body.account_rt === null
                        || body.account_rt === ''
                        || body.account_rt === PROFILE_SECRET_MASK
                    ) {
                        nextRt = '';
                    } else if (typeof body.account_rt !== 'string') {
                        sendJson(res, 400, { error: 'VT / RT Token 格式无效' });
                        return;
                    } else {
                        nextRt = cleanProfileEntryText(body.account_rt, 16384);
                    }
                }

                const restEntries = existingEntries.slice(1);
                normalizedEntries = (nextEmail || nextPassword || nextTotp || nextRt)
                    ? [{
                        id: existingEntries[0]?.id || 'primary',
                        platform: existingEntries[0]?.platform || '',
                        email: nextEmail,
                        password: nextPassword,
                        totp: nextTotp,
                        rt: nextRt
                    }, ...restEntries]
                    : restEntries;
                const first = normalizedEntries[0] || null;
                sanitizedPayload.account_entries = normalizedEntries;
                sanitizedPayload.account_email = first ? first.email : '';
                sanitizedPayload.account_password = first ? first.password : '';
                sanitizedPayload.account_totp = first ? first.totp : '';
                sanitizedPayload.account_rt = first ? first.rt : '';
            }

            // Enforce no-direct-egress policy: proxy_id is mandatory on server and must exist & be non-wireguard
            if (!isCredentialOnlyUpdate || sanitizedPayload.proxy_id) {
                if (disableDirectEgress && !sanitizedPayload.proxy_id) {
                    sendJson(res, 400, { error: '服务器已禁用直连出口（无直通模式），必须为环境绑定有效代理。' });
                    return;
                }
                if (sanitizedPayload.proxy_id) {
                    const allProxies = await callStudioRpc('proxies', {});
                    const matchedProxy = (Array.isArray(allProxies) ? allProxies : []).find((px) => px && px.id === sanitizedPayload.proxy_id);
                    if (!matchedProxy) {
                        sendJson(res, 400, { error: '绑定的代理不存在，请刷新代理列表后重试。' });
                        return;
                    }
                    if (disableDirectEgress && String(matchedProxy.kind || '').toLowerCase() === 'wireguard') {
                        sendJson(res, 400, { error: '无直通模式下不允许绑定 wireguard 代理类型。' });
                        return;
                    }
                }
            }
            sanitizedPayload.allow_no_proxy = false;

            const prevSecretVector = JSON.stringify(
                existingEntries.map((e) => [e.password || '', e.totp || '', e.rt || ''])
            );
            const nextSecretVector = JSON.stringify(
                normalizedEntries.map((e) => [e.password || '', e.totp || '', e.rt || ''])
            );
            const prevPassword = existing ? String(existing.account_password || '') : '';
            const prevTotp = existing ? String(existing.account_totp || '') : '';
            const prevRt = existing ? String(existing.account_rt || '') : '';
            const nextPassword = String(sanitizedPayload.account_password || '');
            const nextTotp = String(sanitizedPayload.account_totp || '');
            const nextRt = String(sanitizedPayload.account_rt || '');
            const credentialsUpdated = prevSecretVector !== nextSecretVector
                || nextPassword !== prevPassword
                || nextTotp !== prevTotp
                || nextRt !== prevRt;

            const saved = await callStudioRpc('save_profile', { profile: sanitizedPayload });
            invalidateProfileCache();
            const mergedSaved = (saved && typeof saved === 'object')
                ? { ...sanitizedPayload, ...saved }
                : saved;
            const returnedPerms = effectivePerms || cloudDb.resolveProfilePerms(user, mergedSaved || sanitizedPayload);
            const unredactedProxy = isAdminUser || canReadProxies || returnedPerms.includes('edit_proxy');
            const redactedSaved = mergedSaved
                ? redactProfileForUser(mergedSaved, returnedPerms, streams.getSession(mergedSaved.id), {
                    redactProxy: !unredactedProxy,
                    localLease: getActiveLocalLease(mergedSaved.id),
                    allowRawSecretReveal: effectiveAllowRawSecretReveal
                })
                : mergedSaved;

            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: existing ? 'profile.update' : 'profile.create',
                target: mergedSaved?.id || sanitizedPayload.id,
                detail: {
                    name: sanitizedPayload.name,
                    project_id: sanitizedPayload.project_id,
                    proxy_id: sanitizedPayload.proxy_id,
                    ...(credentialsUpdated ? { credentialsUpdated: true } : {})
                }
            });
            sendJson(res, existing ? 200 : 201, { ok: true, profile: redactedSaved });
            return;
        }

        const profileRevealMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/reveal$/);
        if (profileRevealMatch) {
            if (req.method !== 'POST') {
                sendJson(res, 405, { error: 'Method Not Allowed' });
                return;
            }
            const profileId = decodeRouteParam(profileRevealMatch[1], '环境 ID');
            const body = await readJsonBody(req);
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const target = (Array.isArray(allProfiles) ? allProfiles : []).find((p) => p && p.id === profileId);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            const perms = cloudDb.resolveProfilePerms(user, target);
            if (!isAdminUser && !perms.includes('view')) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            if (!effectiveAllowRawSecretReveal || (!isAdminUser && !perms.includes('reveal_secrets'))) {
                sendJson(res, 403, {
                    error: '当前授权未开放凭据查看',
                    ...(!effectiveAllowRawSecretReveal
                        ? { code: 'raw_secret_reveal_disabled', executionPolicy: gatewayExecutionPolicy }
                        : { code: 'reveal_forbidden' })
                });
                return;
            }
            if (!Array.isArray(body?.fields) || body.fields.length === 0) {
                sendJson(res, 400, { error: '请指定要查看的凭据字段' });
                return;
            }
            const requestedFields = [];
            for (const rawField of body.fields) {
                if (typeof rawField !== 'string') {
                    sendJson(res, 400, { error: '凭据字段格式无效' });
                    return;
                }
                const cleanField = rawField.replace(/\0/g, '').trim();
                if (!PROFILE_REVEAL_SUPPORTED_FIELDS.has(cleanField)) {
                    sendJson(res, 400, { error: `不支持的凭据字段: ${cleanField}` });
                    return;
                }
                if (!requestedFields.includes(cleanField)) {
                    requestedFields.push(cleanField);
                }
            }

            let requestedEntryId = '';
            if (body?.entryId !== undefined && body?.entryId !== null && body?.entryId !== '') {
                if (typeof body.entryId !== 'string') {
                    sendJson(res, 400, { error: 'entryId 格式无效' });
                    return;
                }
                requestedEntryId = cleanProfileEntryText(body.entryId, 64);
            }
            const targetEntries = extractProfileAccountEntries(target);
            let matchedEntry = null;
            let resolvedEntryId = 'primary';
            if (requestedEntryId) {
                matchedEntry = targetEntries.find((e) => e.id === requestedEntryId)
                    || (requestedEntryId === 'primary' && targetEntries[0] ? targetEntries[0] : null);
                if (!matchedEntry) {
                    sendJson(res, 404, { error: '未找到指定的平台账号条目' });
                    return;
                }
                resolvedEntryId = matchedEntry.id;
            } else if (targetEntries.length > 0) {
                matchedEntry = targetEntries[0];
                resolvedEntryId = matchedEntry.id;
            }

            const rawTargetEmail = matchedEntry ? matchedEntry.email : String(target.account_email || '').trim();
            const rawTargetPassword = matchedEntry
                ? matchedEntry.password
                : (target.account_password === PROFILE_SECRET_MASK ? '' : String(target.account_password || ''));
            const rawTargetTotp = matchedEntry
                ? matchedEntry.totp
                : (target.account_totp === PROFILE_SECRET_MASK ? '' : String(target.account_totp || '').replace(/\0/g, '').trim());
            const rawTargetRt = matchedEntry
                ? matchedEntry.rt
                : (target.account_rt === PROFILE_SECRET_MASK ? '' : String(target.account_rt || '').replace(/\0/g, '').trim());

            const fields = {};
            let totpSecondsRemaining = null;

            if (requestedFields.includes('password')) {
                fields.password = rawTargetPassword === PROFILE_SECRET_MASK
                    ? ''
                    : String(rawTargetPassword || '');
            }

            if (
                requestedFields.includes('rt')
                || requestedFields.includes('refresh_token')
                || requestedFields.includes('vt')
            ) {
                const cleanRt = rawTargetRt === PROFILE_SECRET_MASK ? '' : String(rawTargetRt || '');
                fields.rt = cleanRt;
                if (requestedFields.includes('refresh_token')) {
                    fields.refresh_token = cleanRt;
                }
                if (requestedFields.includes('vt')) {
                    fields.vt = cleanRt;
                }
            }

            const wantsTotpField = requestedFields.includes('totp_code')
                || requestedFields.includes('totp_secret')
                || requestedFields.includes('otpauth_uri');
            if (wantsTotpField) {
                const rawTotp = rawTargetTotp === PROFILE_SECRET_MASK
                    ? ''
                    : String(rawTargetTotp || '').replace(/\0/g, '').trim();
                if (!rawTotp) {
                    if (requestedFields.includes('totp_code')) fields.totp_code = '';
                    if (requestedFields.includes('totp_secret')) fields.totp_secret = '';
                    if (requestedFields.includes('otpauth_uri')) fields.otpauth_uri = '';
                } else {
                    const labelFallback = [
                        matchedEntry?.platform || '',
                        rawTargetEmail || target.account_email || target.name || target.id
                    ].filter(Boolean).join(':');
                    const parsedTotp = parseAndValidateProfileTotp(rawTotp, {
                        labelFallback
                    });
                    if (!parsedTotp.ok) {
                        if (requestedFields.includes('totp_code')) {
                            sendJson(res, 400, { error: TOTP_CORRUPT_SAVED_ERROR });
                            return;
                        }
                        if (requestedFields.includes('totp_secret')) fields.totp_secret = '';
                        if (requestedFields.includes('otpauth_uri')) fields.otpauth_uri = '';
                    } else {
                        const generated = computeRfc6238Totp(parsedTotp.keyBuf, {
                            digits: parsedTotp.digits,
                            period: parsedTotp.period,
                            algorithm: parsedTotp.algorithm
                        });
                        totpSecondsRemaining = generated.totpSecondsRemaining;
                        if (requestedFields.includes('totp_code')) {
                            fields.totp_code = generated.code;
                        }
                        if (requestedFields.includes('totp_secret')) {
                            fields.totp_secret = parsedTotp.cleanSecret;
                        }
                        if (requestedFields.includes('otpauth_uri')) {
                            fields.otpauth_uri = parsedTotp.otpauthUri;
                        }
                    }
                }
            }

            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'profile.credentials.reveal',
                target: target.id,
                detail: {
                    profileId: target.id,
                    entryId: resolvedEntryId,
                    fields: requestedFields
                }
            });

            sendJson(
                res,
                200,
                {
                    ok: true,
                    profileId: target.id,
                    entryId: resolvedEntryId,
                    fields,
                    totpSecondsRemaining
                },
                { 'Cache-Control': 'no-store', Pragma: 'no-cache' }
            );
            return;
        }

        const profileNotesMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/notes$/);
        if (profileNotesMatch && (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH')) {
            const id = decodeRouteParam(profileNotesMatch[1], '环境 ID');
            const body = await readJsonBody(req).catch(() => ({}));
            if (body?.notes !== undefined && body?.notes !== null && typeof body.notes !== 'string') {
                sendJson(res, 400, { error: '备注格式无效' });
                return;
            }
            const cleanNotes = (body?.notes === null || body?.notes === undefined)
                ? ''
                : String(body.notes).replace(/\0/g, '').trim().slice(0, 2000);
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const target = (allProfiles || []).find((p) => p && p.id === id);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            const perms = cloudDb.resolveProfilePerms(user, target);
            const canEditNote = isAdminUser
                || perms.includes('edit_profile')
                || perms.includes('launch')
                || perms.includes('view');
            if (!canEditNote) {
                sendJson(res, 403, { error: '无权备注此环境' });
                return;
            }
            const saved = await callStudioRpc('save_profile', {
                profile: {
                    ...target,
                    id: target.id,
                    notes: cleanNotes,
                    allow_no_proxy: false
                }
            });
            invalidateProfileCache();
            const unredactedProxy = isAdminUser || canReadProxies || perms.includes('edit_proxy');
            const redactedSaved = saved
                ? redactProfileForUser(saved, perms, streams.getSession(saved.id), {
                    redactProxy: !unredactedProxy,
                    localLease: getActiveLocalLease(saved.id),
                    allowRawSecretReveal: effectiveAllowRawSecretReveal
                })
                : saved;
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'profile.note.update',
                target: id,
                detail: {
                    name: target.name,
                    hasNotes: Boolean(cleanNotes),
                    notesLength: cleanNotes.length
                }
            });
            sendJson(res, 200, { ok: true, profile: redactedSaved, notes: cleanNotes });
            return;
        }

        const profileDeleteMatch = pathname.match(/^\/api\/profiles\/([^/]+)$/);
        if (profileDeleteMatch && req.method === 'DELETE') {
            const id = decodeURIComponent(profileDeleteMatch[1]);
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const target = (allProfiles || []).find((p) => p.id === id);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            if (!cloudDb.hasProfilePerm(user, target, 'delete_profile')) {
                sendJson(res, 403, { error: '无权删除此环境' });
                return;
            }
            await streams.stopStreamSession(id, { reason: 'profile_deleted', actor: user });
            releaseLocalLease(id);
            await callStudioRpc('delete_profile', { id });
            invalidateProfileCache();
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'profile.delete', target: id });
            sendJson(res, 200, { ok: true });
            return;
        }

        // ---- Cloud Stream Launch / Stop ----
        const streamLaunchMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/launch$/);
        if (streamLaunchMatch && req.method === 'POST') {
            const profileId = decodeURIComponent(streamLaunchMatch[1]);
            const body = await readJsonBody(req).catch(() => ({}));
            if (disableDirectEgress) {
                const health = await fetchBackendHealth();
                if (!health.strictEgressVerified) {
                    sendJson(res, 503, { error: '后端未开启严格无直通模式（strictNoDirectEgress），已拒绝启动浏览器环境。' });
                    return;
                }
            }
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const target = (allProfiles || []).find((p) => p.id === profileId);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            if (!cloudDb.hasProfilePerm(user, target, 'launch')) {
                sendJson(res, 403, { error: '无权启动此浏览器环境' });
                return;
            }
            if (disableDirectEgress && !target.proxy_id) {
                sendJson(res, 409, { error: '服务器已禁用直连出口（无直通模式），请先为该环境绑定有效代理后再启动。' });
                return;
            }
            if (inFlightSyncPulls.has(profileId)) {
                sendJson(res, 409, {
                    error: '该环境正在被本地客户端拉取中，请稍候再试。',
                    code: 'local_pull_in_flight'
                });
                return;
            }
            const activeLocal = getActiveLocalLease(profileId);
            if (activeLocal) {
                const canForce = Boolean(body.forceTakeover === true && (isAdminUser || activeLocal.userId === user.id));
                if (canForce) {
                    releaseLocalLease(profileId);
                } else {
                    sendJson(res, 409, {
                        error: `该环境正在被 ${activeLocal.username}${activeLocal.machineName ? ` (${activeLocal.machineName})` : ''} 本地运行中，请先关闭并同步后再在云端打开。`,
                        code: 'local_lease_conflict',
                        localSession: publicLeaseView(activeLocal)
                    });
                    return;
                }
            }
            const sess = await streams.startStreamSession({
                profileId,
                user,
                width: body.width || 1440,
                height: body.height || 900
            });
            // Post-launch TOCTOU re-check: verify session & launch permission were not revoked while launching
            const postSession = cloudDb.verifySessionToken(token);
            if (!postSession || !cloudDb.hasProfilePerm(postSession.user, target, 'launch')) {
                await streams.stopStreamSession(profileId, { reason: 'revoked_during_launch', actor: user });
                sendJson(res, 403, { error: '启动期间会话失效或权限已被收回' });
                return;
            }
            sendJson(res, 200, {
                ok: true,
                stream: {
                    profileId: sess.profileId,
                    display: sess.display,
                    width: sess.width,
                    height: sess.height,
                    wsPath: `/ws/vnc/${encodeURIComponent(sess.profileId)}`,
                    viewerUrl: `/viewer.html?profile=${encodeURIComponent(sess.profileId)}&name=${encodeURIComponent(target.name || profileId)}`
                }
            });
            return;
        }

        const streamStopMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/stop$/);
        if (streamStopMatch && req.method === 'POST') {
            const profileId = decodeURIComponent(streamStopMatch[1]);
            const active = streams.getSession(profileId);
            const isOwnerOfSession = Boolean(active && active.userId === user.id);
            if (!isAdminUser && !isOwnerOfSession) {
                sendJson(res, 403, { error: '仅管理员或当前会话启动者可关闭此浏览器会话' });
                return;
            }
            await streams.stopStreamSession(profileId, { reason: 'user_stopped', actor: user });
            sendJson(res, 200, { ok: true });
            return;
        }

        const exportCookiesMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/cookies$/);
        if (exportCookiesMatch && req.method === 'GET') {
            const profileId = decodeURIComponent(exportCookiesMatch[1]);
            const allProfiles = await callStudioRpc('profiles', {});
            const target = (allProfiles || []).find((p) => p.id === profileId);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            if (!cloudDb.hasProfilePerm(user, target, 'export_cookies')) {
                sendJson(res, 403, { error: '无权导出此环境的 Cookies' });
                return;
            }
            const cookies = await callStudioRpc('export_cookies', { id: profileId });
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'profile.export_cookies', target: profileId });
            sendJson(res, 200, { ok: true, cookies });
            return;
        }

        const profileProxyOpMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/(check-proxy|diagnose-proxy|proxy-qr)$/);
        if (profileProxyOpMatch) {
            const op = profileProxyOpMatch[2];
            if (req.method !== (op === 'proxy-qr' ? 'GET' : 'POST')) {
                sendJson(res, 405, { error: 'Method Not Allowed' });
                return;
            }
            const profileId = decodeRouteParam(profileProxyOpMatch[1], '环境 ID');
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const target = (Array.isArray(allProfiles) ? allProfiles : []).find((p) => p && p.id === profileId);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            const perms = cloudDb.resolveProfilePerms(user, target);
            const allowed = op === 'proxy-qr'
                ? (isAdminUser || canReadProxies || perms.some((k) => k === 'launch' || k === 'edit_proxy' || k === 'reveal_secrets'))
                : (isAdminUser || perms.length > 0);
            if (!allowed) {
                sendJson(res, 403, { error: '无权操作此环境的代理' });
                return;
            }
            const proxyId = target.proxy_id || target.proxy?.id || '';
            if (!proxyId) {
                sendJson(res, 400, { error: '该环境未绑定代理' });
                return;
            }
            if (op === 'proxy-qr') {
                if (!effectiveAllowRawSecretReveal) {
                    sendJson(res, 403, {
                        error: '当前服务策略已禁用明文凭据查看接口',
                        code: 'raw_secret_reveal_disabled',
                        executionPolicy: gatewayExecutionPolicy
                    });
                    return;
                }
                const allProxies = await callStudioRpc('proxies', {}).catch(() => []);
                const found = (Array.isArray(allProxies) ? allProxies : []).find((px) => px && px.id === proxyId)
                    || (target.proxy?.host && target.proxy?.port ? target.proxy : null);
                if (!found) {
                    sendJson(res, 404, { error: '未在代理池中找到该代理' });
                    return;
                }
                cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'profile.proxy_qr', target: profileId, detail: { proxyId } });
                sendJson(res, 200, {
                    ok: true,
                    proxy: {
                        id: found.id || proxyId,
                        name: found.name || target.proxy?.name || '',
                        kind: found.kind || target.proxy?.kind || 'socks5',
                        host: found.host || '',
                        port: Number(found.port) || 0,
                        username: found.username || '',
                        password: found.password || '',
                        sealed: Boolean(found.sealed),
                        country: found.last_country ?? found.country ?? target.proxy?.country ?? null,
                        last_ip: found.last_ip ?? target.proxy?.last_ip ?? null,
                        last_timezone: found.last_timezone ?? target.proxy?.last_timezone ?? null
                    }
                });
                return;
            }
            const rpcRes = await callStudioRpc(op === 'diagnose-proxy' ? 'diagnose_proxy' : 'check_proxy', { proxyId });
            invalidateProfileCache();
            sendJson(res, 200, op === 'diagnose-proxy'
                ? { ok: true, profileId, proxyId, report: rpcRes }
                : { ok: true, profileId, proxyId, result: rpcRes });
            return;
        }

        // ---- Admin: User & Permission Management ----
        if (pathname === '/api/admin/users' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可访问用户列表' });
                return;
            }
            sendJson(res, 200, {
                ok: true,
                users: cloudDb.listUsers(),
                activeStreams: streams.listSessions()
            });
            return;
        }

        if (pathname === '/api/admin/users/generate' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可执行此操作' });
                return;
            }
            const body = await readJsonBody(req).catch(() => ({}));
            const uLen = Math.max(6, Math.min(32, Number(body.usernameLength) || 12));
            const pLen = Math.max(12, Math.min(64, Number(body.passwordLength) || 16));
            sendJson(res, 200, {
                ok: true,
                username: generateAdminUsername(uLen),
                password: generateStrongPassword(pLen)
            });
            return;
        }

        if (pathname === '/api/admin/users' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可创建子用户' });
                return;
            }
            const body = await readJsonBody(req);
            const username = body.username || generateAdminUsername(12);
            const password = body.password || generateStrongPassword(16);
            const created = await cloudDb.createUser({
                username,
                password,
                displayName: body.display_name || body.displayName || username,
                role: body.role || 'member',
                actor: user,
                ip
            });
            if (Array.isArray(body.project_grants)) {
                for (const g of body.project_grants) {
                    if (g?.project_id) {
                        cloudDb.setProjectGrant(created.id, g.project_id, g.perms || ['view', 'launch'], { actor: user, ip });
                    }
                }
            }
            sendJson(res, 201, {
                ok: true,
                user: created,
                credentials: { username, password }
            });
            return;
        }

        const adminUserMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)$/);
        if (adminUserMatch && req.method === 'PATCH') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可修改用户' });
                return;
            }
            const targetId = decodeRouteParam(adminUserMatch[1], '用户 ID');
            const targetUser = cloudDb.getUserById(targetId);
            if (!targetUser) {
                sendJson(res, 404, { error: '用户不存在' });
                return;
            }
            if (targetUser.role === 'owner' && user.role !== 'owner') {
                sendJson(res, 403, { error: '仅主管理员可修改或重置主管理员账号' });
                return;
            }
            const body = await readJsonBody(req);
            const updated = await cloudDb.updateUser(targetId, {
                displayName: body.display_name ?? body.displayName,
                role: body.role,
                disabled: body.disabled,
                banned: body.banned,
                banReason: body.ban_reason ?? body.banReason,
                password: body.password
            }, { actor: user, ip });
            let blacklistedLastIp = null;
            if (body.banned === true && (body.blacklist_last_ip === true || body.blacklistLastIp === true) && targetUser.last_login_ip) {
                const targetLastIp = normalizeClientIp(targetUser.last_login_ip);
                const actorCurIp = normalizeClientIp(ip);
                if (targetLastIp && !targetLastIp.isLoopback && (!actorCurIp || targetLastIp.ip !== actorCurIp.ip)) {
                    blacklistedLastIp = cloudDb.blacklistIp(targetLastIp.ip, {
                        reason: `封禁账号 (${targetUser.username}) 时同步拉黑最近登录 IP`,
                        source: 'admin_ban_last_ip',
                        triggeredUserId: targetUser.id,
                        triggeredUsername: targetUser.username,
                        actor: user,
                        actorIp: ip
                    });
                    if (blacklistedLastIp) {
                        notifyFirewallIpBlock('ban', blacklistedLastIp.ip, blacklistedLastIp);
                    }
                }
            }
            let terminated = [];
            if (body.banned === true || body.disabled === true || body.password || body.role) {
                terminated = await enforceRevocationForUser(
                    targetId,
                    user,
                    body.banned === true ? '您的账号已被管理员封禁' : '管理员已修改或禁用您的账号'
                );
            }
            let terminatedVault = [];
            const roleDemotedToNonAdmin = Boolean(body.role && updated && !cloudDb.isAdmin(updated));
            if (body.disabled === true || body.banned === true || body.password || roleDemotedToNonAdmin) {
                const vaultRunner = getVaultStreamRunner();
                if (vaultRunner && typeof vaultRunner.revokeUserSessions === 'function') {
                    const vaultReason = body.banned === true
                        ? 'user_banned'
                        : (body.disabled === true ? 'user_disabled' : (body.password ? 'password_reset' : 'role_changed'));
                    terminatedVault = await vaultRunner.revokeUserSessions(targetId, {
                        reason: vaultReason,
                        actor: user
                    }) || [];
                }
            }
            sendJson(res, 200, {
                ok: true,
                user: updated,
                terminatedStreams: terminated,
                terminatedVaultSessions: terminatedVault,
                blacklistedLastIp: blacklistedLastIp ? blacklistedLastIp.ip : null
            });
            return;
        }

        if (adminUserMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可删除用户' });
                return;
            }
            const targetId = decodeRouteParam(adminUserMatch[1], '用户 ID');
            const targetUser = cloudDb.getUserById(targetId);
            if (!targetUser) {
                sendJson(res, 404, { error: '用户不存在' });
                return;
            }
            if (targetUser.role === 'owner' && user.role !== 'owner') {
                sendJson(res, 403, { error: '仅主管理员可操作主管理员账号' });
                return;
            }
            // Revoke and delete user in DB FIRST so no concurrent launch/WS upgrade can slip in while stopping streams
            const deleted = cloudDb.deleteUser(targetId, { actor: user, ip });
            let revokedVaultGrants = [];
            try {
                const vaultStore = await getVaultStore();
                if (vaultStore && typeof vaultStore.revokeAllGrantsForUser === 'function') {
                    const revRes = await vaultStore.revokeAllGrantsForUser({
                        userId: targetId,
                        actor: user.username || user.id,
                        ip
                    });
                    if (Array.isArray(revRes?.revoked)) revokedVaultGrants = revRes.revoked;
                }
            } catch {
                // Do not block user deletion if Account Vault is unconfigured or unavailable
            }
            clearLocalLeasesForUser(targetId);
            streams.disconnectUserSockets(targetId, null, '账号已被管理员删除');
            const terminated = await streams.terminateUserSessions(targetId, { reason: 'user_deleted', actor: user });
            let terminatedVault = [];
            const vaultRunner = getVaultStreamRunner();
            if (vaultRunner && typeof vaultRunner.revokeUserSessions === 'function') {
                terminatedVault = await vaultRunner.revokeUserSessions(targetId, {
                    reason: 'user_deleted',
                    actor: user
                }) || [];
            }
            sendJson(res, 200, {
                ok: true,
                deleted,
                terminatedStreams: terminated,
                terminatedVaultSessions: terminatedVault,
                revokedVaultGrants
            });
            return;
        }

        const kickMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/kick$/);
        if (kickMatch && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可强制踢下线' });
                return;
            }
            const targetId = decodeRouteParam(kickMatch[1], '用户 ID');
            const targetUser = cloudDb.getUserById(targetId);
            if (!targetUser) {
                sendJson(res, 404, { error: '用户不存在' });
                return;
            }
            if (targetUser.role === 'owner' && user.role !== 'owner') {
                sendJson(res, 403, { error: '仅主管理员可强制踢下线主管理员账号' });
                return;
            }
            cloudDb.revokeAllUserSessions(targetId, { actor: user });
            clearLocalLeasesForUser(targetId);
            streams.disconnectUserSockets(targetId, null, '已被管理员强制下线');
            const terminated = await streams.terminateUserSessions(targetId, { reason: 'admin_kicked', actor: user });
            let terminatedVault = [];
            const vaultRunner = getVaultStreamRunner();
            if (vaultRunner && typeof vaultRunner.revokeUserSessions === 'function') {
                terminatedVault = await vaultRunner.revokeUserSessions(targetId, {
                    reason: 'admin_kicked',
                    actor: user
                }) || [];
            }
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'user.kick', target: targetId, detail: { terminated, terminatedVault } });
            sendJson(res, 200, { ok: true, terminatedStreams: terminated, terminatedVaultSessions: terminatedVault });
            return;
        }

        const projGrantMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/project-grants$/);
        if (projGrantMatch && req.method === 'PUT') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可调整分组权限' });
                return;
            }
            const targetId = decodeRouteParam(projGrantMatch[1], '用户 ID');
            const body = await readJsonBody(req);
            const grant = cloudDb.setProjectGrant(targetId, body.project_id, body.perms, { actor: user, ip });
            const terminated = await enforceRevocationForUser(targetId, user, '管理员已变更分组权限');
            sendJson(res, 200, { ok: true, grant, terminatedStreams: terminated });
            return;
        }

        const projGrantDelMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/project-grants\/([^/]+)$/);
        if (projGrantDelMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可收回分组权限' });
                return;
            }
            const targetId = decodeRouteParam(projGrantDelMatch[1], '用户 ID');
            const projectId = decodeRouteParam(projGrantDelMatch[2], '分组 ID');
            cloudDb.removeProjectGrant(targetId, projectId, { actor: user, ip });
            const terminated = await enforceRevocationForUser(targetId, user, '管理员已收回分组访问权限');
            sendJson(res, 200, { ok: true, terminatedStreams: terminated });
            return;
        }

        // ---- Admin: IP Blacklist Management ----
        if (pathname === '/api/admin/ip-blacklist' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看 IP 黑名单' });
                return;
            }
            sendJson(res, 200, {
                ok: true,
                items: cloudDb.listBlacklistedIps()
            });
            return;
        }

        if (pathname === '/api/admin/ip-blacklist' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可添加 IP 黑名单' });
                return;
            }
            const body = await readJsonBody(req);
            const rawTargetIp = String(body.ip || '').trim();
            const parsedTarget = normalizeClientIp(rawTargetIp);
            if (!parsedTarget) {
                sendJson(res, 400, { error: 'IP 地址格式无效（仅支持标准 IPv4 或 IPv6 地址）' });
                return;
            }
            const parsedActorIp = normalizeClientIp(ip);
            if (parsedActorIp && parsedActorIp.ip === parsedTarget.ip) {
                sendJson(res, 400, { error: '不能拉黑您当前正在使用的管理端 IP' });
                return;
            }
            const entry = cloudDb.blacklistIp(parsedTarget.ip, {
                reason: body.reason || '管理员手动拉黑',
                source: 'manual_admin',
                expiresAt: body.expires_at ?? body.expiresAt ?? null,
                actor: user,
                actorIp: ip
            });
            if (entry) {
                notifyFirewallIpBlock('ban', entry.ip, entry);
            }
            sendJson(res, 201, { ok: true, entry });
            return;
        }

        const ipBlacklistDelMatch = pathname.match(/^\/api\/admin\/ip-blacklist\/([^/]+)$/);
        if (ipBlacklistDelMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可移除 IP 黑名单' });
                return;
            }
            let targetIp = '';
            try {
                targetIp = decodeURIComponent(ipBlacklistDelMatch[1]);
            } catch {
                sendJson(res, 400, { error: '无效的 IP 参数编码' });
                return;
            }
            const result = cloudDb.unblacklistIp(targetIp, { actor: user, actorIp: ip });
            notifyFirewallIpBlock('unban', result.ip);
            sendJson(res, 200, { ok: true, ...result });
            return;
        }

        const profGrantMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/profile-grants$/);
        if (profGrantMatch && req.method === 'PUT') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可调整单环境权限' });
                return;
            }
            const targetId = decodeRouteParam(profGrantMatch[1], '用户 ID');
            const body = await readJsonBody(req);
            const grant = cloudDb.setProfileGrant(targetId, body.profile_id, body.perms, { actor: user, ip });
            const terminated = await enforceRevocationForUser(targetId, user, '管理员已变更环境权限');
            sendJson(res, 200, { ok: true, grant, terminatedStreams: terminated });
            return;
        }

        const profGrantDelMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/profile-grants\/([^/]+)$/);
        if (profGrantDelMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可收回单环境权限' });
                return;
            }
            const targetId = decodeRouteParam(profGrantDelMatch[1], '用户 ID');
            const profileId = decodeRouteParam(profGrantDelMatch[2], '环境 ID');
            cloudDb.removeProfileGrant(targetId, profileId, { actor: user, ip });
            const terminated = await enforceRevocationForUser(targetId, user, '管理员已收回此环境访问权限');
            sendJson(res, 200, { ok: true, terminatedStreams: terminated });
            return;
        }

        // ---- Admin: Account Vault Grant Management ----
        if (pathname === '/api/admin/account-grants' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看账号授权记录' });
                return;
            }
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            try {
                const userId = String(reqUrl.searchParams.get('userId') || '').trim() || null;
                const accountId = String(reqUrl.searchParams.get('accountId') || '').trim() || null;
                const tenantIdParam = String(reqUrl.searchParams.get('tenantId') || '').trim() || null;
                const productIdParam = String(reqUrl.searchParams.get('productId') || '').trim() || null;
                const executionPolicyParam = String(reqUrl.searchParams.get('executionPolicy') || '').trim() || null;
                const includeRevoked = parseBoolFlag(reqUrl.searchParams.get('includeRevoked'), false);
                const limitParam = reqUrl.searchParams.get('limit');
                const limit = limitParam ? Number(limitParam) : undefined;
                const result = await vaultStore.listAccountGrants({
                    userId,
                    accountId,
                    ...(tenantIdParam ? { tenantId: tenantIdParam } : {}),
                    ...(productIdParam ? { productId: productIdParam } : {}),
                    ...(executionPolicyParam ? { executionPolicy: executionPolicyParam } : {}),
                    includeRevoked,
                    ...(Number.isFinite(limit) ? { limit } : {})
                });
                const grants = Array.isArray(result?.grants) ? result.grants : (Array.isArray(result) ? result : []);
                sendJson(res, 200, { ok: true, grants });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        if (pathname === '/api/admin/account-grants' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可分配账号权限' });
                return;
            }
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            const body = await readJsonBody(req);
            const targetUserId = String(body?.userId || '').trim();
            if (!targetUserId) {
                sendJson(res, 400, { error: '请提供有效的 userId', code: 'vault_invalid_input' });
                return;
            }
            const targetUser = cloudDb.getUserById(targetUserId);
            if (!targetUser) {
                sendJson(res, 404, { error: '目标用户不存在', code: 'user_not_found' });
                return;
            }
            const accountIds = Array.isArray(body?.accountIds)
                ? body.accountIds
                : (body?.accountId ? [body.accountId] : []);
            const resolvedGrantExecutionPolicy = body.executionPolicy !== undefined
                ? body.executionPolicy
                : gatewayExecutionPolicy;
            const normalizedTargetPolicy = String(resolvedGrantExecutionPolicy || '').trim().toLowerCase();
            const resolvedGrantPerms = body.perms !== undefined
                ? body.perms
                : (normalizedTargetPolicy !== 'cloud_only' && effectiveAllowRawSecretReveal
                    ? ['view', 'launch_cloud', 'reveal_credentials']
                    : ['view', 'launch_cloud']);
            const resolvedGrantTenantId = body.tenantId !== undefined ? body.tenantId : gatewayTenantId;
            const resolvedGrantProductId = body.productId !== undefined ? body.productId : gatewayProductId;
            try {
                const granted = await vaultStore.grantAccounts({
                    userId: targetUserId,
                    usernameSnapshot: targetUser.username || '',
                    accountIds,
                    perms: resolvedGrantPerms,
                    ...(body.executionMode !== undefined ? { executionMode: body.executionMode } : {}),
                    executionPolicy: resolvedGrantExecutionPolicy,
                    tenantId: resolvedGrantTenantId,
                    productId: resolvedGrantProductId,
                    ...(body.maxSessionMinutes !== undefined ? { maxSessionMinutes: body.maxSessionMinutes } : {}),
                    ...(body.expiresAt !== undefined ? { expiresAt: body.expiresAt } : {}),
                    ...(body.note !== undefined ? { note: body.note } : {}),
                    ...(body.allowProxyGeoMismatch !== undefined ? { allowProxyGeoMismatch: Boolean(body.allowProxyGeoMismatch) } : {}),
                    actor: user.username || user.id,
                    ip
                });
                const grants = Array.isArray(granted?.grants) ? granted.grants : (Array.isArray(granted) ? granted : []);
                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'vault.account_grant.assign',
                    target: targetUserId,
                    detail: {
                        targetUserId,
                        targetUsername: targetUser.username,
                        accountIds: grants.map((g) => g.accountId),
                        count: grants.length,
                        executionPolicy: grants[0]?.executionPolicy ?? resolvedGrantExecutionPolicy,
                        tenantId: grants[0]?.tenantId ?? resolvedGrantTenantId,
                        productId: grants[0]?.productId ?? resolvedGrantProductId,
                        maxSessionMinutes: body.maxSessionMinutes ?? null,
                        expiresAt: body.expiresAt ?? null,
                        allowProxyGeoMismatch: body.allowProxyGeoMismatch !== undefined ? Boolean(body.allowProxyGeoMismatch) : undefined
                    }
                });
                sendJson(res, 200, { ok: true, grants });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const adminAccountGrantProxyRotateMatch = pathname.match(/^\/api\/admin\/account-grants\/([^/]+)\/proxy\/rotate$/);
        if (adminAccountGrantProxyRotateMatch && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可轮换账号授权代理 IP' });
                return;
            }
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            const grantId = decodeRouteParam(adminAccountGrantProxyRotateMatch[1], '授权 ID');
            try {
                let targetGrant = null;
                if (typeof vaultStore.getAccountGrantById === 'function') {
                    targetGrant = await vaultStore.getAccountGrantById(grantId);
                } else if (typeof vaultStore.listAccountGrants === 'function') {
                    const listed = await vaultStore.listAccountGrants({ includeRevoked: false, limit: 1000 });
                    const grants = Array.isArray(listed?.grants) ? listed.grants : (Array.isArray(listed) ? listed : []);
                    targetGrant = grants.find((g) => g && g.id === grantId) || null;
                }
                if (!targetGrant) {
                    sendJson(res, 404, { error: '授权记录不存在或已回收', code: VAULT_ERROR_CODES.GRANT_NOT_FOUND });
                    return;
                }
                if (targetGrant.expiresAt && Date.parse(targetGrant.expiresAt) <= Date.now()) {
                    sendJson(res, 410, { error: '该账号的授权已过期', code: VAULT_ERROR_CODES.GRANT_EXPIRED });
                    return;
                }
                const vaultRunner = getVaultStreamRunner();
                await executeGrantProxyRotation({
                    res,
                    vaultStore,
                    vaultRunner,
                    user,
                    ip,
                    isAdmin: true,
                    grantId,
                    targetUserId: targetGrant.userId || null,
                    canonicalAccountId: targetGrant.accountId || null,
                    accountSummary: null,
                    grant: targetGrant,
                    auditAction: 'vault.account_grant.proxy_rotate'
                });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const adminAccountGrantProxyDelMatch = pathname.match(/^\/api\/admin\/account-grants\/([^/]+)\/proxy$/);
        if (adminAccountGrantProxyDelMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可清除账号授权代理覆写' });
                return;
            }
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            if (typeof vaultStore.clearGrantProxyOverride !== 'function') {
                sendJson(res, 503, { error: 'Account Vault 代理清除接口未就绪', code: VAULT_ERROR_CODES.NOT_CONFIGURED });
                return;
            }
            const grantId = decodeRouteParam(adminAccountGrantProxyDelMatch[1], '授权 ID');
            try {
                let targetGrant = null;
                if (typeof vaultStore.getAccountGrantById === 'function') {
                    targetGrant = await vaultStore.getAccountGrantById(grantId);
                } else if (typeof vaultStore.listAccountGrants === 'function') {
                    const listed = await vaultStore.listAccountGrants({ includeRevoked: false, limit: 1000 });
                    const grants = Array.isArray(listed?.grants) ? listed.grants : (Array.isArray(listed) ? listed : []);
                    targetGrant = grants.find((g) => g && g.id === grantId) || null;
                }
                if (!targetGrant) {
                    sendJson(res, 404, { error: '授权记录不存在或已回收', code: VAULT_ERROR_CODES.GRANT_NOT_FOUND });
                    return;
                }
                const vaultRunner = getVaultStreamRunner();
                if (targetGrant.accountId && typeof vaultRunner?.isAccountBusy === 'function' && vaultRunner.isAccountBusy(targetGrant.accountId)) {
                    sendJson(res, 409, {
                        error: 'session_running',
                        code: VAULT_ERROR_CODES.SESSION_RUNNING,
                        message: '该账号云端会话运行中，请先停止后再清除代理覆写'
                    });
                    return;
                }
                await vaultStore.clearGrantProxyOverride({
                    grantId,
                    userId: targetGrant.userId || null,
                    accountId: targetGrant.accountId || null,
                    actor: user.username || user.id,
                    ip,
                    isAdmin: true
                });
                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'vault.account_grant.proxy_clear',
                    target: grantId,
                    detail: {
                        grantId,
                        userId: targetGrant.userId || null,
                        accountId: targetGrant.accountId || null
                    }
                });
                sendJson(res, 200, { ok: true, cleared: true, grantId });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const adminAccountGrantDelMatch = pathname.match(/^\/api\/admin\/account-grants\/([^/]+)$/);
        if (adminAccountGrantDelMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可回收账号权限' });
                return;
            }
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            const grantId = decodeRouteParam(adminAccountGrantDelMatch[1], '授权 ID');
            try {
                const result = await vaultStore.revokeAccountGrant({
                    grantId,
                    actor: user.username || user.id,
                    ip
                });
                const revoked = Array.isArray(result?.revoked)
                    ? result.revoked
                    : (result?.revoked ? [result.revoked] : []);
                const vaultRunner = getVaultStreamRunner();
                const terminatedSessions = [];
                for (const rev of revoked) {
                    if (rev?.userId && vaultRunner && typeof vaultRunner.revokeUserSessions === 'function') {
                        try {
                            const stopped = await vaultRunner.revokeUserSessions(rev.userId, {
                                accountId: rev.accountId || null,
                                reason: 'grant_revoked',
                                actor: user
                            });
                            if (Array.isArray(stopped)) terminatedSessions.push(...stopped);
                        } catch {
                            // Keep revoke response resilient even if session cleanup had a transient issue
                        }
                    }
                }
                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'vault.account_grant.revoke',
                    target: grantId,
                    detail: {
                        grantId,
                        revokedCount: revoked.length,
                        revoked: revoked.map((r) => ({ id: r.id, userId: r.userId, accountId: r.accountId })),
                        terminatedSessions
                    }
                });
                sendJson(res, 200, { ok: true, revoked, terminatedSessions });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        if (pathname === '/api/admin/streams' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看活跃云端流' });
                return;
            }
            sendJson(res, 200, {
                ok: true,
                streams: streams.listSessions(),
                vaultStreams: typeof vaultRunnerInstance?.listSessions === 'function' ? vaultRunnerInstance.listSessions() : []
            });
            return;
        }

        if (pathname === '/api/admin/audit' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看审计日志' });
                return;
            }
            const limit = Number(reqUrl.searchParams.get('limit') || 200);
            sendJson(res, 200, { ok: true, logs: cloudDb.listAudit({ limit }) });
            return;
        }

        // ---- Admin: Internal Client Telemetry ----
        if (pathname === '/api/admin/telemetry/events' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看客户端遥测数据' });
                return;
            }
            const limit = Number(reqUrl.searchParams.get('limit') || 100);
            const level = String(reqUrl.searchParams.get('level') || '').trim();
            const category = String(reqUrl.searchParams.get('category') || '').trim();
            const edition = String(reqUrl.searchParams.get('edition') || '').trim();
            const hostname = String(reqUrl.searchParams.get('hostname') || '').trim();
            const q = String(reqUrl.searchParams.get('q') || '').trim();
            const { events, stats } = cloudDb.listTelemetryEvents({ limit, level, category, edition, hostname, q });
            sendJson(res, 200, { ok: true, events, stats });
            return;
        }

        if (pathname === '/api/admin/telemetry/events' && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可清理客户端遥测数据' });
                return;
            }
            const beforeIso = String(reqUrl.searchParams.get('beforeIso') || '').trim();
            const result = cloudDb.clearTelemetryEvents({ beforeIso });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'telemetry.clear',
                target: beforeIso || 'all',
                detail: { beforeIso: beforeIso || null, deleted: result.deleted }
            });
            sendJson(res, 200, { ok: true, deleted: result.deleted });
            return;
        }

        if (pathname === '/api/admin/telemetry/logs' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看客户端遥测日志' });
                return;
            }
            const limit = Number(reqUrl.searchParams.get('limit') || 100);
            const source = String(reqUrl.searchParams.get('source') || '').trim();
            const edition = String(reqUrl.searchParams.get('edition') || '').trim();
            const hostname = String(reqUrl.searchParams.get('hostname') || '').trim();
            const search = String(reqUrl.searchParams.get('search') || reqUrl.searchParams.get('q') || '').trim();
            const { logs, stats } = cloudDb.listTelemetryLogs({ limit, source, edition, hostname, search });
            sendJson(res, 200, {
                ok: true,
                logs,
                stats,
                compression: telemetryDuplex.getStats()
            });
            return;
        }

        if (pathname === '/api/admin/telemetry/logs' && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可清理客户端遥测日志' });
                return;
            }
            const beforeIso = String(reqUrl.searchParams.get('beforeIso') || '').trim();
            const result = cloudDb.clearTelemetryLogs({ beforeIso });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'telemetry_logs.clear',
                target: beforeIso || 'all',
                detail: { beforeIso: beforeIso || null, deleted: result.deleted }
            });
            sendJson(res, 200, { ok: true, deleted: result.deleted });
            return;
        }

        if (pathname === '/api/admin/telemetry/compression' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看遥测字典压缩统计' });
                return;
            }
            sendJson(res, 200, {
                ok: true,
                server: telemetryDuplex.getStats(),
                largeSyncDict: {
                    ...syncDictCatalog.getManifest(),
                    stats: { ...largeTelemetryStats }
                },
                logs: cloudDb.getTelemetryLogStats()
            });
            return;
        }

        // ---- User-Scoped Local Execution & Auto Compressed Profile Sync (Sub-Accounts + Admins) ----
        if (pathname === '/api/sync/pull-profile' && req.method === 'POST') {
            if (gatewayExecutionPolicy === 'cloud_only') {
                req.resume?.();
                sendJson(res, 403, {
                    error: '当前服务策略为仅云端运行（cloud_only），禁止拉取环境到本地',
                    code: 'cloud_only_policy',
                    executionPolicy: gatewayExecutionPolicy
                });
                return;
            }
            let body;
            try {
                const parsed = await readTelemetryRequestBody(req);
                body = parsed.json;
            } catch (err) {
                if (err?.status === 428 || err?.code === 'dict_missing') {
                    sendTelemetryJson(req, res, 428, {
                        error: 'dict_missing',
                        dictSha256: err.dictSha256 || null
                    });
                    return;
                }
                throw err;
            }
            const profileId = String(body?.profileId || '').trim();
            if (!profileId) {
                sendJson(res, 400, { error: '请提供有效的 profileId' });
                return;
            }
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const target = (Array.isArray(allProfiles) ? allProfiles : []).find((p) => p && p.id === profileId);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            if (!cloudDb.hasProfilePerm(user, target, 'launch')) {
                sendJson(res, 403, { error: '无权拉取并本地运行此环境（需要「打开/操作浏览器」权限）' });
                return;
            }
            if (disableDirectEgress && !target.proxy_id) {
                sendJson(res, 409, { error: '服务器已禁用直连出口，请先为该环境绑定有效代理后再本地打开。' });
                return;
            }
            if (inFlightSyncPulls.has(profileId)) {
                sendJson(res, 409, {
                    error: '该环境正在被其他请求拉取中，请稍候再试。',
                    code: 'local_pull_in_flight'
                });
                return;
            }
            const activeCloud = streams.getSession(profileId);
            const hasPendingCloudStart = typeof streams.hasPendingStarts === 'function' && streams.hasPendingStarts();
            if (activeCloud) {
                if (body?.forceStopCloud === true && (isAdminUser || activeCloud.userId === user.id)) {
                    await streams.stopStreamSession(profileId, { reason: 'switched_to_local', actor: user });
                } else {
                    sendJson(res, 409, {
                        error: `该环境正在云端浏览器运行中（${activeCloud.username}），请先关闭云端会话后再本地打开。`,
                        code: 'cloud_session_active'
                    });
                    return;
                }
            } else if (hasPendingCloudStart) {
                sendJson(res, 409, {
                    error: '云端正在启动浏览器会话，请稍候数秒后再试。',
                    code: 'cloud_session_starting'
                });
                return;
            }
            const existingLease = getActiveLocalLease(profileId);
            const suppliedLeaseToken = String(body?.leaseToken || '').trim();
            if (existingLease) {
                const sameToken = Boolean(suppliedLeaseToken && existingLease.leaseToken === suppliedLeaseToken && existingLease.userId === user.id);
                const canForceTakeover = Boolean(body?.forceTakeover === true && (isAdminUser || existingLease.userId === user.id));
                if (!sameToken && !canForceTakeover) {
                    sendJson(res, 409, {
                        error: `该环境正在被 ${existingLease.username}${existingLease.machineName ? ` (${existingLease.machineName})` : ''} 本地运行中，请先关闭并同步后再打开。`,
                        code: 'local_lease_conflict',
                        localSession: publicLeaseView(existingLease)
                    });
                    return;
                }
                if (canForceTakeover) {
                    releaseLocalLease(profileId);
                }
            }

            const clientContentDigest = String(body?.clientContentDigest || '').trim().toLowerCase();
            const clientArchiveSha256 = String(body?.clientArchiveSha256 || '').trim().toLowerCase();
            const metadataOnly = body?.metadataOnly === true;
            const wantsSyncStream = acceptsSyncStream(req);
            applySyncDictResponseHeaders(res);

            if (wantsSyncStream) {
                const reqAcceptDict = normalizeDictSha256(req.headers['x-sync-accept-dict-sha256']);
                const chosenDict = reqAcceptDict ? syncDictCatalog.getDict(reqAcceptDict) : null;
                inFlightSyncPulls.add(profileId);
                if (!metadataOnly) activeSyncDownloads += 1;
                let exported = null;
                try {
                    exported = await openBackendProfileExportStream({
                        profileId,
                        metadataOnly,
                        clientContentDigest,
                        dictSha256: chosenDict ? chosenDict.sha256 : null,
                        timeoutMs: SYNC_STREAM_TIMEOUT_MS
                    });
                    const rawBundle = exported?.bundle;
                    const closePayloadStream = () => {
                        if (exported?.payloadStream && !exported.payloadStream.destroyed) {
                            try { exported.payloadStream.destroy(); } catch {}
                        }
                    };
                    if (!rawBundle || typeof rawBundle !== 'object') {
                        closePayloadStream();
                        sendJson(res, 502, { error: '导出环境同步流失败' });
                        return;
                    }

                    const postSession = cloudDb.verifySessionToken(token);
                    if (!postSession || !cloudDb.hasProfilePerm(postSession.user, target, 'launch')) {
                        closePayloadStream();
                        sendJson(res, 403, { error: '拉取期间会话失效或权限已被收回' });
                        return;
                    }
                    if (streams.getSession(profileId)) {
                        closePayloadStream();
                        sendJson(res, 409, { error: '拉取期间该环境已在云端启动，请先关闭云端会话。', code: 'cloud_session_active' });
                        return;
                    }

                    const canRevealSecrets = effectiveAllowRawSecretReveal && (isAdminUser || cloudDb.hasProfilePerm(postSession.user, target, 'reveal_secrets'));
                    const baseStreamPullProfile = rawBundle.profile && typeof rawBundle.profile === 'object'
                        ? { ...rawBundle.profile, allow_no_proxy: false }
                        : rawBundle.profile;
                    const bundle = {
                        ...rawBundle,
                        dataArchiveBase64: null,
                        profile: canRevealSecrets ? baseStreamPullProfile : stripProfileBundleSecrets(baseStreamPullProfile)
                    };

                    const serverArchiveSha256 = String(bundle.dataArchiveSha256 || '').trim().toLowerCase();
                    const serverContentDigest = String(bundle.dataContentDigest || '').trim().toLowerCase();
                    const effectiveRevision = serverContentDigest || serverArchiveSha256;
                    if (serverContentDigest || serverArchiveSha256) {
                        profileSyncRevisions.set(profileId, {
                            contentDigest: serverContentDigest,
                            archiveSha256: serverArchiveSha256
                        });
                    }
                    const archiveUnchanged = Boolean(
                        metadataOnly ||
                        exported.archiveUnchanged ||
                        bundle.archiveUnchanged === true ||
                        (/^[0-9a-f]{64}$/.test(clientContentDigest) && serverContentDigest && clientContentDigest === serverContentDigest) ||
                        (/^[0-9a-f]{64}$/.test(clientArchiveSha256) && serverArchiveSha256 && clientArchiveSha256 === serverArchiveSha256)
                    );
                    let payloadStream = exported.hasPayloadStream ? exported.payloadStream : null;
                    if (archiveUnchanged) {
                        bundle.archiveUnchanged = true;
                        if (payloadStream) {
                            closePayloadStream();
                            payloadStream = null;
                        }
                    }

                    const acquireLeaseFlag = body?.acquireLease !== false;
                    const lease = acquireLeaseFlag
                        ? acquireLocalLease(profileId, postSession.user, {
                            machineName: body?.machineName || '',
                            leaseToken: suppliedLeaseToken,
                            baseArchiveSha256: effectiveRevision
                        })
                        : getActiveLocalLease(profileId);
                    const leasePayload = publicLeaseView(lease, { includeToken: true });

                    const resolvedProfileId = bundle?.profile?.id || profileId;
                    const profileName = bundle?.profile?.name || target.name || null;
                    const rawBytesHeader = Number.isFinite(Number(bundle?.dataArchiveRawBytes))
                        ? Number(bundle.dataArchiveRawBytes)
                        : 0;
                    const activeDictSha = payloadStream ? exported.dictSha256 : null;
                    const codecHeader = archiveUnchanged
                        ? 'unchanged'
                        : String(bundle?.dataArchiveCodec || (payloadStream ? 'tar.zst' : 'none'));

                    cloudDb.appendAudit({
                        userId: user.id,
                        username: user.username,
                        ip,
                        action: 'sync.user_pull_profile',
                        target: resolvedProfileId,
                        detail: {
                            profileId: resolvedProfileId,
                            profileName,
                            rawBytes: archiveUnchanged ? 0 : rawBytesHeader,
                            archiveUnchanged,
                            stream: true,
                            dictSha256: activeDictSha,
                            machineName: lease?.machineName || null
                        }
                    });

                    const { headerBuf } = encodeSyncStreamHeader({
                        meta: { ok: true, bundle, lease: leasePayload, archiveUnchanged },
                        hasPayloadStream: Boolean(payloadStream),
                        dictSha256: activeDictSha,
                        ldm: Boolean(exported.ldm)
                    });
                    const envelopeStream = createSyncEnvelopeReadStream({
                        headerBuf,
                        payloadStream
                    });
                    const pullLoad = getSyncLoadSnapshot();
                    res.writeHead(200, {
                        'Content-Type': SYNC_STREAM_CONTENT_TYPE,
                        'Transfer-Encoding': 'chunked',
                        'Cache-Control': 'no-store',
                        'X-Content-Type-Options': 'nosniff',
                        'X-Frame-Options': 'SAMEORIGIN',
                        'Referrer-Policy': 'no-referrer',
                        'X-Sync-Codec': codecHeader,
                        'X-Sync-Raw-Bytes': String(archiveUnchanged ? 0 : rawBytesHeader),
                        'X-Sync-Archive-Unchanged': archiveUnchanged ? '1' : '0',
                        'X-Sync-Load-Level': pullLoad.level,
                        'X-Sync-Watermark-Pct': String(pullLoad.bandwidth.watermarkPct),
                        'X-Sync-Recommended-Upload-Bps': String(pullLoad.recommendedUploadBps),
                        ...(activeDictSha ? { 'X-Sync-Payload-Dict-Sha256': activeDictSha } : {})
                    });
                    const pacer = createRatePacedTransform({
                        getRateBps: () => getSyncLoadSnapshot().recommendedDownloadBps,
                        onBytes: recordGatewayTxBytes
                    });
                    await new Promise((resolve, reject) => {
                        pipeline(envelopeStream, pacer, res, (err) => {
                            if (err && !res.writableEnded) reject(err);
                            else resolve();
                        });
                    });
                    return;
                } finally {
                    inFlightSyncPulls.delete(profileId);
                    if (!metadataOnly) activeSyncDownloads = Math.max(0, activeSyncDownloads - 1);
                }
            }

            inFlightSyncPulls.add(profileId);
            if (!metadataOnly) activeSyncDownloads += 1;
            let rawBundle;
            try {
                const rpcResult = await callStudioRpc(
                    'export_profile_sync_bundle',
                    {
                        profileId,
                        ...(metadataOnly ? { metadataOnly: true } : {}),
                        ...(/^[0-9a-f]{64}$/.test(clientContentDigest) ? { clientContentDigest } : {})
                    },
                    { timeoutMs: SYNC_RPC_TIMEOUT_MS }
                );
                rawBundle = (
                    rpcResult &&
                    typeof rpcResult === 'object' &&
                    rpcResult.bundle &&
                    typeof rpcResult.bundle === 'object' &&
                    !rpcResult.format
                )
                    ? rpcResult.bundle
                    : rpcResult;
            } finally {
                inFlightSyncPulls.delete(profileId);
                if (!metadataOnly) activeSyncDownloads = Math.max(0, activeSyncDownloads - 1);
            }
            if (!rawBundle || typeof rawBundle !== 'object') {
                sendJson(res, 502, { error: '导出环境同步包失败' });
                return;
            }

            // Post-export TOCTOU re-check: verify session, permission, and no cloud session started while exporting
            const postSession = cloudDb.verifySessionToken(token);
            if (!postSession || !cloudDb.hasProfilePerm(postSession.user, target, 'launch')) {
                sendJson(res, 403, { error: '拉取期间会话失效或权限已被收回' });
                return;
            }
            if (streams.getSession(profileId)) {
                sendJson(res, 409, { error: '拉取期间该环境已在云端启动，请先关闭云端会话。', code: 'cloud_session_active' });
                return;
            }

            const canRevealSecrets = effectiveAllowRawSecretReveal && (isAdminUser || cloudDb.hasProfilePerm(postSession.user, target, 'reveal_secrets'));
            const baseJsonPullProfile = rawBundle.profile && typeof rawBundle.profile === 'object'
                ? { ...rawBundle.profile, allow_no_proxy: false }
                : rawBundle.profile;
            const bundle = {
                ...rawBundle,
                profile: canRevealSecrets ? baseJsonPullProfile : stripProfileBundleSecrets(baseJsonPullProfile)
            };

            const serverArchiveSha256 = String(bundle.dataArchiveSha256 || '').trim().toLowerCase();
            const serverContentDigest = String(bundle.dataContentDigest || '').trim().toLowerCase();
            const effectiveRevision = serverContentDigest || serverArchiveSha256;
            if (serverContentDigest || serverArchiveSha256) {
                profileSyncRevisions.set(profileId, {
                    contentDigest: serverContentDigest,
                    archiveSha256: serverArchiveSha256
                });
            }
            const archiveUnchanged = Boolean(
                metadataOnly ||
                bundle.archiveUnchanged === true ||
                (/^[0-9a-f]{64}$/.test(clientContentDigest) && serverContentDigest && clientContentDigest === serverContentDigest) ||
                (/^[0-9a-f]{64}$/.test(clientArchiveSha256) && serverArchiveSha256 && clientArchiveSha256 === serverArchiveSha256)
            );

            let archiveBuffer = null;
            if (archiveUnchanged) {
                bundle.archiveUnchanged = true;
                bundle.dataArchiveBase64 = null;
            } else if (typeof bundle.dataArchiveBase64 === 'string' && bundle.dataArchiveBase64.length > 0) {
                archiveBuffer = Buffer.from(bundle.dataArchiveBase64, 'base64');
            }

            const acquireLeaseFlag = body?.acquireLease !== false;
            const lease = acquireLeaseFlag
                ? acquireLocalLease(profileId, postSession.user, {
                    machineName: body?.machineName || '',
                    leaseToken: suppliedLeaseToken,
                    baseArchiveSha256: effectiveRevision
                })
                : getActiveLocalLease(profileId);
            const leasePayload = publicLeaseView(lease, { includeToken: true });

            const resolvedProfileId = bundle?.profile?.id || profileId;
            const profileName = bundle?.profile?.name || target.name || null;
            const dataBytes = archiveUnchanged ? 0 : (Number(bundle?.dataArchiveBytes) || (archiveBuffer ? archiveBuffer.length : 0));

            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'sync.user_pull_profile',
                target: resolvedProfileId,
                detail: {
                    profileId: resolvedProfileId,
                    profileName,
                    dataBytes,
                    archiveUnchanged,
                    machineName: lease?.machineName || null
                }
            });

            const acceptHeader = String(req.headers.accept || '').toLowerCase();
            const acceptsSyncBinary = acceptHeader
                .split(',')
                .some((part) => part.split(';')[0].trim() === SYNC_FRAME_CONTENT_TYPE);

            if (acceptsSyncBinary) {
                const metaBundle = { ...bundle, dataArchiveBase64: null };
                // Never feed credential-bearing sync metadata into shared dictionary trainer; use plain Zstd!
                const encoded = encodeSyncBinaryFrame({
                    meta: { ok: true, bundle: metaBundle, lease: leasePayload, archiveUnchanged },
                    archiveBuffer,
                    duplex: null,
                    allowDict: false,
                    feedToTrainer: false
                });

                const codecHeader = archiveUnchanged
                    ? 'unchanged'
                    : String(metaBundle?.dataArchiveCodec || (archiveBuffer ? (detectSyncArchiveCodecMagic(archiveBuffer) || 'unknown') : 'none'));
                const rawBytesHeader = Number.isFinite(Number(metaBundle?.dataArchiveRawBytes))
                    ? Number(metaBundle.dataArchiveRawBytes)
                    : 0;
                const pullLoad = getSyncLoadSnapshot();
                const headers = {
                    'Content-Type': SYNC_FRAME_CONTENT_TYPE,
                    'Content-Length': String(encoded.frame.length),
                    'Cache-Control': 'no-store',
                    'X-Content-Type-Options': 'nosniff',
                    'X-Frame-Options': 'SAMEORIGIN',
                    'Referrer-Policy': 'no-referrer',
                    'X-Sync-Codec': codecHeader,
                    'X-Sync-Wire-Bytes': String(encoded.frame.length),
                    'X-Sync-Raw-Bytes': String(rawBytesHeader),
                    'X-Sync-Archive-Bytes': String(encoded.archiveBytes),
                    'X-Sync-Meta-Encoding': encoded.metaEncoding,
                    'X-Sync-Archive-Unchanged': archiveUnchanged ? '1' : '0',
                    'X-Sync-Load-Level': pullLoad.level,
                    'X-Sync-Watermark-Pct': String(pullLoad.bandwidth.watermarkPct),
                    'X-Sync-Recommended-Upload-Bps': String(pullLoad.recommendedUploadBps)
                };
                for (const [k, v] of Object.entries(headers)) {
                    res.setHeader(k, v);
                }
                res.writeHead(200);
                if (!archiveUnchanged && encoded.frame.length > 32 * 1024) {
                    activeSyncDownloads += 1;
                    try {
                        await sendPacedBuffer(res, encoded.frame, {
                            getRateBps: () => getSyncLoadSnapshot().recommendedDownloadBps,
                            onBytes: recordGatewayTxBytes
                        });
                    } finally {
                        activeSyncDownloads = Math.max(0, activeSyncDownloads - 1);
                    }
                } else {
                    recordGatewayTxBytes(encoded.frame.length);
                    res.end(encoded.frame);
                }
                return;
            }

            sendTelemetryJson(req, res, 200, { ok: true, bundle, lease: leasePayload, archiveUnchanged });
            return;
        }

        if (pathname === '/api/sync/load' && req.method === 'GET') {
            applySyncDictResponseHeaders(res);
            sendJson(res, 200, getSyncLoadSnapshot());
            return;
        }

        if (pathname === '/api/sync/dict/manifest' && req.method === 'GET') {
            applySyncDictResponseHeaders(res);
            sendJson(res, 200, {
                ok: true,
                ...syncDictCatalog.getManifest()
            });
            return;
        }

        const syncDictObjMatch = pathname.match(/^\/api\/sync\/dict\/objects\/([0-9a-fA-F]{64})$/);
        if (syncDictObjMatch && (req.method === 'GET' || req.method === 'HEAD')) {
            const targetSha = normalizeDictSha256(syncDictObjMatch[1]);
            const entry = targetSha ? syncDictCatalog.getDict(targetSha) : null;
            applySyncDictResponseHeaders(res);
            if (!entry) {
                sendJson(res, 404, {
                    ok: false,
                    error: 'dict_not_found',
                    dictSha256: targetSha
                });
                return;
            }
            const etag = `"${entry.sha256}"`;
            if (String(req.headers['if-none-match'] || '').trim() === etag) {
                res.writeHead(304, {
                    ETag: etag,
                    'Cache-Control': 'private, max-age=604800, immutable',
                    'X-Sync-Dict-Sha256': entry.sha256
                });
                res.end();
                return;
            }
            const dictHeaders = {
                'Content-Type': 'application/zstd',
                'Content-Length': String(entry.size),
                ETag: etag,
                'Cache-Control': 'private, max-age=604800, immutable',
                'X-Content-Type-Options': 'nosniff',
                'X-Sync-Dict-Sha256': entry.sha256,
                'X-Sync-Dict-Id': String(entry.dictId || 0),
                'X-Sync-Window-Log': String(SYNC_LDM_WINDOW_LOG)
            };
            if (req.method === 'HEAD') {
                res.writeHead(200, dictHeaders);
                res.end();
                return;
            }
            res.writeHead(200, dictHeaders);
            const srcStream = (entry.filePath && fs.existsSync(entry.filePath))
                ? fs.createReadStream(entry.filePath, { highWaterMark: 64 * 1024 })
                : Readable.from([entry.dict]);
            const pacer = createRatePacedTransform({
                getRateBps: () => getSyncLoadSnapshot().recommendedDownloadBps,
                onBytes: recordGatewayTxBytes
            });
            activeSyncDownloads += 1;
            try {
                await new Promise((resolve, reject) => {
                    pipeline(srcStream, pacer, res, (err) => {
                        if (err && !res.headersSent) reject(err);
                        else resolve();
                    });
                });
            } finally {
                activeSyncDownloads = Math.max(0, activeSyncDownloads - 1);
            }
            return;
        }

        if (pathname === '/api/admin/sync/dict/train' && req.method === 'POST') {
            if (!isAdminUser) {
                req.resume();
                sendJson(res, 403, { error: '仅管理员可触发 16M 同步字典训练' });
                return;
            }
            if (dictTrainInFlight) {
                req.resume();
                sendJson(res, 409, {
                    error: '16M 同步字典训练任务正在进行中，请稍候再试',
                    code: 'dict_train_in_flight'
                });
                return;
            }
            const trainBody = await readJsonBody(req).catch(() => ({}));
            dictTrainInFlight = true;
            try {
                const { trainAndPublishSyncDictionary } = await loadTrainSyncDictModule();
                const profilesDirs = Array.isArray(trainBody?.profilesDirs)
                    ? trainBody.profilesDirs.map((p) => String(p || '').trim()).filter(Boolean)
                    : [];
                const dictBytes = Number.isFinite(Number(trainBody?.dictBytes)) && Number(trainBody.dictBytes) > 0
                    ? Math.round(Number(trainBody.dictBytes))
                    : undefined;
                const level = Number.isFinite(Number(trainBody?.level))
                    ? Math.round(Number(trainBody.level))
                    : undefined;
                const trainRes = await trainAndPublishSyncDictionary({
                    ...(profilesDirs.length > 0 ? { profilesDirs } : {}),
                    telemetryDbPath: dbPath,
                    outDir: path.join(effectiveDataDir, 'sync-dicts'),
                    ...(dictBytes ? { dictBytes } : {}),
                    ...(level !== undefined ? { level } : {})
                });
                const manifest = syncDictCatalog.getManifest();
                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'sync.admin_train_dict',
                    target: trainRes?.dictSha256 || null,
                    detail: {
                        dictSha256: trainRes?.dictSha256 || null,
                        dictBytes: trainRes?.dictBytes || 0,
                        generation: trainRes?.generation || manifest.generation,
                        profileCount: trainRes?.corpus?.profileCount || 0,
                        elapsedMs: trainRes?.elapsedMs || 0
                    }
                });
                applySyncDictResponseHeaders(res);
                sendJson(res, 200, {
                    ok: true,
                    trained: trainRes,
                    manifest
                });
                return;
            } finally {
                dictTrainInFlight = false;
            }
        }

        if (pathname === '/api/sync/push-profile' && req.method === 'POST') {
            const syncPriority = String(req.headers['x-camoufox-sync-priority'] || 'user').trim().toLowerCase();
            const preLoad = getSyncLoadSnapshot();
            if (
                syncPriority === 'background' &&
                (activeSyncUploads >= maxConcurrentSyncUploads || preLoad.level === 'critical' || preLoad.bandwidth.rxWatermarkPct >= preLoad.bandwidth.highWatermarkPct)
            ) {
                const retryMs = preLoad.recommendedDelayMs || 5000;
                res.setHeader('Retry-After', String(Math.max(3, Math.ceil(retryMs / 1000))));
                res.setHeader('X-Sync-Load-Level', preLoad.level);
                res.setHeader('X-Sync-Watermark-Pct', String(preLoad.bandwidth.watermarkPct));
                res.setHeader('X-Sync-Recommended-Upload-Bps', String(preLoad.recommendedUploadBps));
                res.setHeader('X-Sync-Retry-After-Ms', String(retryMs));
                sendJson(res, 503, {
                    error: `云服务器带宽水位较高（${preLoad.bandwidth.watermarkPct}%），后台将稍后自动异步上传。`,
                    code: 'server_busy',
                    busy: true,
                    retryAfterMs: retryMs,
                    load: preLoad
                });
                return;
            }

            const pushStartedAt = Date.now();
            activeSyncUploads += 1;
            let streamPayload = null;
            let streamPayloadConsumed = false;
            const rejectUploadEarly = (statusCode, payload, { telemetry = false } = {}) => {
                if (streamPayload && !streamPayloadConsumed) {
                    res.setHeader('Connection', 'close');
                    res.once('finish', () => {
                        if (streamPayload && !streamPayload.destroyed) {
                            try { streamPayload.destroy(); } catch {}
                        }
                        if (!req.destroyed) {
                            try { req.destroy(); } catch {}
                        }
                    });
                }
                if (telemetry) {
                    sendTelemetryJson(req, res, statusCode, payload);
                } else {
                    sendJson(res, statusCode, payload);
                }
            };
            try {
            applySyncDictResponseHeaders(res);
            let body;
            let archiveBuffer = null;
            let wireBytes = 0;
            let isStreamUpload = false;
            let streamDictSha256 = null;
            let streamLdm = true;

            if (hasSyncStreamContentType(req)) {
                isStreamUpload = true;
                let parsedHdr;
                try {
                    parsedHdr = await readSyncStreamHeader(req, {
                        onBytes: (n) => {
                            wireBytes += n;
                            recordGatewayRxBytes(n);
                        }
                    });
                } catch (err) {
                    sendJson(res, err?.status || 400, { error: err?.message || '无效的流式同步请求头' });
                    return;
                }
                body = parsedHdr.meta;
                streamPayload = parsedHdr.hasPayloadStream ? parsedHdr.payloadStream : null;
                streamDictSha256 = parsedHdr.dictSha256;
                streamLdm = parsedHdr.ldm;
                if (streamPayload && streamDictSha256 && !syncDictCatalog.getDict(streamDictSha256)) {
                    rejectUploadEarly(428, {
                        error: 'dict_missing',
                        dictSha256: streamDictSha256
                    }, { telemetry: true });
                    return;
                }
                if (streamPayload && body?.bundle?.dataArchiveBase64) {
                    rejectUploadEarly(400, { error: '流式同步帧不允许同时携带 dataArchiveBase64' });
                    return;
                }
            } else if (hasSyncBinaryContentType(req)) {
                const wireBuf = await readRawBody(req, SYNC_MAX_BODY_BYTES, {
                    getRateBps: () => getSyncLoadSnapshot().recommendedUploadBps,
                    onBytes: recordGatewayRxBytes
                });
                wireBytes = wireBuf.length;
                let decoded;
                try {
                    decoded = decodeSyncBinaryFrame(wireBuf, {
                        duplex: telemetryDuplex,
                        maxArchiveBytes: SYNC_MAX_ARCHIVE_BYTES
                    });
                } catch (err) {
                    if (err?.code === 'ERR_ZSTD_DICT_MISSING') {
                        sendTelemetryJson(req, res, 428, {
                            error: 'dict_missing',
                            dictSha256: err.dictSha256 || null
                        });
                        return;
                    }
                    sendJson(res, err?.status || 400, { error: err?.message || '无效的二进制同步帧' });
                    return;
                }
                body = decoded.meta;
                archiveBuffer = decoded.archiveBuffer;
                // Reject ambiguous dual-archive payload (binary frame + inline base64)
                if (archiveBuffer && body?.bundle?.dataArchiveBase64) {
                    sendJson(res, 400, { error: '二进制同步帧不允许同时携带 dataArchiveBase64' });
                    return;
                }
            } else {
                let parsed;
                try {
                    parsed = await readTelemetryRequestBody(req, SYNC_MAX_BODY_BYTES);
                } catch (err) {
                    if (err?.status === 428 || err?.code === 'dict_missing') {
                        sendTelemetryJson(req, res, 428, {
                            error: 'dict_missing',
                            dictSha256: err.dictSha256 || null
                        });
                        return;
                    }
                    throw err;
                }
                body = parsed.json;
                wireBytes = parsed.compressedBytes;
            }

            const incomingBundle = body?.bundle;
            if (!incomingBundle || typeof incomingBundle !== 'object' || incomingBundle.format !== 'camoufox-profile-sync-v1') {
                rejectUploadEarly(400, { error: '无效的环境同步包格式（需要 camoufox-profile-sync-v1）' });
                return;
            }
            if (archiveBuffer && archiveBuffer.length > SYNC_MAX_ARCHIVE_BYTES) {
                rejectUploadEarly(413, { error: `环境同步归档超过 ${Math.round(SYNC_MAX_ARCHIVE_BYTES / (1024 * 1024))} MB 上限` });
                return;
            }
            const incomingProfile = incomingBundle.profile;
            const profileId = String(incomingProfile?.id || '').trim();
            const profileName = String(incomingProfile?.name || '').trim();
            if (!profileId || !profileName) {
                rejectUploadEarly(400, { error: '环境同步包缺少有效的 profile.id 或 profile.name' });
                return;
            }

            const [allProfiles, allProjects, allProxies] = await Promise.all([
                callStudioRpc('profiles', {}),
                callStudioRpc('projects', {}),
                callStudioRpc('proxies', {})
            ]);
            const profileList = Array.isArray(allProfiles) ? allProfiles : [];
            const projectList = Array.isArray(allProjects) ? allProjects : [];
            const proxyList = Array.isArray(allProxies) ? allProxies : [];
            updateProfileCacheFromList(profileList);

            const existing = profileList.find((p) => p && p.id === profileId) || null;
            let sanitizedBundle = incomingBundle;
            let targetProjectId = body?.targetProjectId ?? null;
            let importMode = existing ? 'update' : 'create';
            const suppliedLeaseToken = String(body?.leaseToken || '').trim();
            const baseArchiveSha256 = String(body?.baseArchiveSha256 || '').trim().toLowerCase();
            const forceOverwrite = Boolean(body?.forceOverwrite === true);

            if (existing) {
                const perms = cloudDb.resolveProfilePerms(user, existing);
                if (!isAdminUser && !perms.includes('launch')) {
                    rejectUploadEarly(403, { error: '无权同步更新此环境（需要「打开/操作浏览器」权限）' });
                    return;
                }
                const activeCloud = streams.getSession(existing.id);
                if (activeCloud) {
                    rejectUploadEarly(409, {
                        error: `该环境正在云端运行中（${activeCloud.username}），无法覆盖同步，请先关闭云端会话。`,
                        code: 'cloud_session_active'
                    });
                    return;
                }
                const activeLocal = getActiveLocalLease(existing.id);
                if (activeLocal) {
                    const isSameUser = activeLocal.userId === user.id;
                    const tokenMatches = Boolean(suppliedLeaseToken && activeLocal.leaseToken === suppliedLeaseToken);
                    if (!isSameUser && !isAdminUser) {
                        rejectUploadEarly(409, {
                            error: `该环境当前正由 ${activeLocal.username} 本地占用，拒绝冲突覆盖。`,
                            code: 'local_lease_conflict'
                        });
                        return;
                    }
                    if (suppliedLeaseToken && !tokenMatches && !(isAdminUser && forceOverwrite)) {
                        rejectUploadEarly(409, {
                            error: '该环境的本地占用令牌已变更或被另一台设备接管，拒绝旧会话覆盖最新数据。',
                            code: 'local_lease_mismatch'
                        });
                        return;
                    }
                }
                const latestServerRev = profileSyncRevisions.get(existing.id) || null;
                const latestMatchesBase = !latestServerRev
                    ? true
                    : (typeof latestServerRev === 'string'
                        ? latestServerRev === baseArchiveSha256
                        : Boolean(
                            (latestServerRev.contentDigest && latestServerRev.contentDigest === baseArchiveSha256) ||
                            (latestServerRev.archiveSha256 && latestServerRev.archiveSha256 === baseArchiveSha256)
                        ));
                const latestDisplaySha = typeof latestServerRev === 'string'
                    ? latestServerRev
                    : (latestServerRev?.contentDigest || latestServerRev?.archiveSha256 || '');
                if (
                    baseArchiveSha256 &&
                    /^[0-9a-f]{64}$/.test(baseArchiveSha256) &&
                    latestDisplaySha &&
                    !latestMatchesBase &&
                    !forceOverwrite
                ) {
                    rejectUploadEarly(409, {
                        error: '云端环境在你拉取之后已被更新，为防止旧快照覆盖新数据，已拒绝覆盖（请先刷新/拉取或确认强制覆盖）。',
                        code: 'sync_version_conflict',
                        latestArchiveSha256: latestDisplaySha
                    });
                    return;
                }

                const isDataOnlySync = body?.dataOnly === true;
                targetProjectId = existing.project_id ?? null;
                const existingProj = existing.project_id
                    ? projectList.find((proj) => proj && proj.id === existing.project_id) || null
                    : null;
                const existingProxy = existing.proxy_id
                    ? proxyList.find((px) => px && px.id === existing.proxy_id) || null
                    : null;

                if (isDataOnlySync) {
                    // Local browser close auto-sync: preserve ALL server-authoritative profile/proxy/project metadata
                    // so editing a proxy or name in Cloud Console while a local browser is open can NEVER be reverted!
                    sanitizedBundle = {
                        ...incomingBundle,
                        profile: {
                            ...existing,
                            allow_no_proxy: false
                        },
                        project: existingProj ? { id: existingProj.id, name: existingProj.name } : null,
                        proxy: existingProxy
                    };
                } else if (!isAdminUser) {
                    const canEditProfile = perms.includes('edit_profile');
                    const canEditNotes = canEditProfile || perms.includes('launch') || perms.includes('view');
                    const canEditFp = perms.includes('edit_fingerprint');
                    const canEditProxy = perms.includes('edit_proxy');
                    const canRevealAndEdit = canEditProfile && perms.includes('reveal_secrets');

                    let resolvedProxy = existingProxy;
                    if (canEditProxy && incomingBundle.proxy?.id) {
                        const matchedProxy = proxyList.find((px) => px && px.id === incomingBundle.proxy.id) || null;
                        if (matchedProxy && (!disableDirectEgress || String(matchedProxy.kind || '').toLowerCase() !== 'wireguard')) {
                            resolvedProxy = matchedProxy;
                        }
                    }

                    const mergedCreds = mergeSyncPushProfileCredentials(incomingProfile, existing, {
                        canEditProfile,
                        canRevealSecrets: canRevealAndEdit
                    });

                    const mergedProfile = {
                        ...incomingProfile,
                        id: existing.id,
                        project_id: existing.project_id ?? null,
                        serial_number: existing.serial_number ?? incomingProfile.serial_number ?? null,
                        allow_no_proxy: false,
                        name: canEditProfile && incomingProfile.name ? incomingProfile.name : existing.name,
                        notes: canEditNotes && incomingProfile.notes !== undefined ? incomingProfile.notes : (existing.notes ?? ''),
                        status: canEditProfile && incomingProfile.status !== undefined ? incomingProfile.status : (existing.status ?? ''),
                        tags: canEditProfile && Array.isArray(incomingProfile.tags) ? incomingProfile.tags : (existing.tags ?? []),
                        account_email: mergedCreds.account_email,
                        account_password: mergedCreds.account_password,
                        account_totp: mergedCreds.account_totp,
                        account_rt: mergedCreds.account_rt,
                        account_entries: mergedCreds.account_entries,
                        persona_id: canEditFp && incomingProfile.persona_id !== undefined
                            ? incomingProfile.persona_id
                            : (existing.persona_id ?? null),
                        overrides: canEditFp && incomingProfile.overrides !== undefined
                            ? incomingProfile.overrides
                            : (existing.overrides ?? {}),
                        fp_seed: canEditFp && incomingProfile.fp_seed !== undefined
                            ? incomingProfile.fp_seed
                            : existing.fp_seed,
                        timezone: canEditFp && incomingProfile.timezone !== undefined
                            ? incomingProfile.timezone
                            : (existing.timezone ?? null),
                        languages: canEditFp && incomingProfile.languages !== undefined
                            ? incomingProfile.languages
                            : (existing.languages ?? null),
                        start_urls: canEditFp && Array.isArray(incomingProfile.start_urls)
                            ? incomingProfile.start_urls
                            : (existing.start_urls ?? []),
                        blocklists: canEditFp && Array.isArray(incomingProfile.blocklists)
                            ? incomingProfile.blocklists
                            : (existing.blocklists ?? []),
                        network: canEditFp && incomingProfile.network !== undefined
                            ? incomingProfile.network
                            : (existing.network ?? null)
                    };
                    sanitizedBundle = {
                        ...incomingBundle,
                        profile: mergedProfile,
                        project: existingProj ? { id: existingProj.id, name: existingProj.name } : null,
                        proxy: resolvedProxy
                    };
                } else {
                    const adminMergedCreds = mergeSyncPushProfileCredentials(incomingProfile, existing, {
                        canEditProfile: true,
                        canRevealSecrets: true
                    });
                    sanitizedBundle = {
                        ...incomingBundle,
                        profile: {
                            ...incomingProfile,
                            ...adminMergedCreds,
                            allow_no_proxy: false
                        }
                    };
                }
            } else {
                if (body?.dataOnly === true) {
                    rejectUploadEarly(404, {
                        error: '目标云端环境已被删除，已停止自动回传以免重建已删除环境。',
                        code: 'profile_not_found'
                    });
                    return;
                }
                const projId = targetProjectId || incomingProfile.project_id || null;
                if (!isAdminUser && !cloudDb.hasProjectPerm(user, projId, 'create_profile')) {
                    rejectUploadEarly(403, { error: '无权在该分组下同步创建新环境（需要「新建环境」权限）' });
                    return;
                }
                const matchedProj = projId ? projectList.find((proj) => proj && proj.id === projId) || null : null;
                if (!isAdminUser && projId && !matchedProj) {
                    rejectUploadEarly(404, { error: '目标分组不存在或已被删除' });
                    return;
                }

                let resolvedCreateProxy = incomingBundle.proxy || null;
                if (!isAdminUser) {
                    const reqProxyId = String(incomingBundle.proxy?.id || incomingProfile.proxy_id || '').trim();
                    const matchedProxy = reqProxyId ? proxyList.find((px) => px && px.id === reqProxyId) || null : null;
                    if (disableDirectEgress && !matchedProxy) {
                        rejectUploadEarly(400, { error: '请先在云端代理池添加并选择已有有效代理后再同步创建环境。' });
                        return;
                    }
                    if (disableDirectEgress && matchedProxy && String(matchedProxy.kind || '').toLowerCase() === 'wireguard') {
                        rejectUploadEarly(400, { error: '无直通模式下不允许同步 wireguard 代理类型。' });
                        return;
                    }
                    resolvedCreateProxy = matchedProxy;
                } else {
                    if (disableDirectEgress && !incomingBundle.proxy) {
                        rejectUploadEarly(400, { error: '服务器已禁用直连出口，新环境必须绑定有效代理后才能同步到云端。' });
                        return;
                    }
                    if (disableDirectEgress && String(incomingBundle.proxy?.kind || '').toLowerCase() === 'wireguard') {
                        rejectUploadEarly(400, { error: '无直通模式下不允许同步 wireguard 代理类型。' });
                        return;
                    }
                }

                const canRevealOnCreate = isAdminUser || cloudDb.hasProjectPerm(user, projId, 'reveal_secrets');
                const createCreds = mergeSyncPushProfileCredentials(incomingProfile, null, {
                    canEditProfile: true,
                    canRevealSecrets: canRevealOnCreate
                });
                targetProjectId = projId;
                sanitizedBundle = {
                    ...incomingBundle,
                    profile: {
                        ...incomingProfile,
                        ...createCreds,
                        project_id: projId,
                        allow_no_proxy: false
                    },
                    project: matchedProj ? { id: matchedProj.id, name: matchedProj.name } : (isAdminUser ? incomingBundle.project : null),
                    proxy: resolvedCreateProxy
                };
            }

            const preCommitSession = cloudDb.verifySessionToken(token);
            if (!preCommitSession) {
                rejectUploadEarly(401, { error: '同步提交前登录会话已失效，请重新登录。' });
                return;
            }
            if (!isAdminUser) {
                const stillAllowed = existing
                    ? cloudDb.hasProfilePerm(preCommitSession.user, existing, 'launch')
                    : cloudDb.hasProjectPerm(preCommitSession.user, targetProjectId, 'create_profile');
                if (!stillAllowed) {
                    rejectUploadEarly(403, { error: '同步提交前权限已被收回' });
                    return;
                }
            }

            const isDataOnlySync = Boolean(existing && body?.dataOnly === true);
            let result;
            if (isStreamUpload) {
                let pipedPayload = null;
                let limiter = null;
                if (streamPayload) {
                    streamPayloadConsumed = true;
                    limiter = createByteLimitTransform({
                        maxBytes: SYNC_MAX_ARCHIVE_BYTES,
                        errorStatus: 413,
                        errorMessage: `环境同步归档超过 ${Math.round(SYNC_MAX_ARCHIVE_BYTES / (1024 * 1024))} MB 上限`,
                        computeSha256: true
                    });
                    const pacer = createRatePacedTransform({
                        getRateBps: () => getSyncLoadSnapshot().recommendedUploadBps
                    });
                    const relayed = new PassThrough({ highWaterMark: 64 * 1024 });
                    relayed.on('error', () => {});
                    pipeline(streamPayload, limiter, pacer, relayed, (err) => {
                        if (err) {
                            relayed.__prematureError = err;
                            if (!relayed.destroyed) relayed.destroy(err);
                        }
                    });
                    pipedPayload = relayed;
                }
                result = await pipeBackendProfileImportStream({
                    bundle: sanitizedBundle,
                    payloadStream: pipedPayload,
                    dictSha256: streamDictSha256,
                    ldm: streamLdm,
                    mode: importMode,
                    targetProjectId,
                    allowCreateProject: isAdminUser && !isDataOnlySync,
                    allowCreateProxy: isAdminUser && !isDataOnlySync,
                    dataOnly: isDataOnlySync,
                    timeoutMs: SYNC_STREAM_TIMEOUT_MS
                });
            } else {
                const bundleForRpc = archiveBuffer && !sanitizedBundle.dataArchiveBase64
                    ? { ...sanitizedBundle, dataArchiveBase64: archiveBuffer.toString('base64') }
                    : sanitizedBundle;

                result = await callStudioRpc(
                    'import_profile_sync_bundle',
                    {
                        bundle: bundleForRpc,
                        mode: importMode,
                        targetProjectId,
                        allowCreateProject: isAdminUser && !isDataOnlySync,
                        allowCreateProxy: isAdminUser && !isDataOnlySync,
                        dataOnly: isDataOnlySync
                    },
                    { timeoutMs: SYNC_RPC_TIMEOUT_MS }
                );
            }
            invalidateProfileCache();
            const resolvedProfileId = result?.profileId || profileId;
            const nextContentDigest = String(result?.contentDigest || sanitizedBundle?.dataContentDigest || '').trim().toLowerCase();
            const nextArchiveSha = String(result?.archiveSha256 || sanitizedBundle?.dataArchiveSha256 || '').trim().toLowerCase();
            if (nextContentDigest || nextArchiveSha) {
                profileSyncRevisions.set(resolvedProfileId, {
                    contentDigest: nextContentDigest,
                    archiveSha256: nextArchiveSha
                });
            }
            if (body?.releaseLease !== false) {
                if (isAdminUser && !suppliedLeaseToken) {
                    releaseLocalLease(resolvedProfileId);
                } else {
                    releaseLocalLease(resolvedProfileId, { leaseToken: suppliedLeaseToken });
                }
            }

            const resolvedProfileName = result?.profileName || sanitizedBundle.profile?.name || profileName;
            const dataBytes = Number.isFinite(Number(result?.dataBytes))
                ? Number(result.dataBytes)
                : (Number.isFinite(Number(sanitizedBundle?.dataArchiveBytes))
                    ? Number(sanitizedBundle.dataArchiveBytes)
                    : (archiveBuffer ? archiveBuffer.length : 0));
            const rawBytes = Number.isFinite(Number(result?.rawBytes)) && Number(result.rawBytes) > 0
                ? Number(result.rawBytes)
                : (Number.isFinite(Number(sanitizedBundle?.dataArchiveRawBytes)) ? Number(sanitizedBundle.dataArchiveRawBytes) : 0);
            const codec = result?.codec
                || sanitizedBundle?.dataArchiveCodec
                || (archiveBuffer ? detectSyncArchiveCodecMagic(archiveBuffer) : null);

            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'sync.user_push_profile',
                target: resolvedProfileId,
                detail: {
                    profileId: resolvedProfileId,
                    profileName: resolvedProfileName,
                    action: result?.action || 'updated',
                    codec,
                    rawBytes,
                    dataBytes,
                    wireBytes
                }
            });
            recordSyncUploadMetrics(Date.now() - pushStartedAt, wireBytes || dataBytes);
            const postLoad = getSyncLoadSnapshot();
            res.setHeader('X-Sync-Load-Level', postLoad.level);
            res.setHeader('X-Sync-Watermark-Pct', String(postLoad.bandwidth.watermarkPct));
            res.setHeader('X-Sync-Recommended-Upload-Bps', String(postLoad.recommendedUploadBps));
            res.setHeader('X-Sync-Retry-After-Ms', String(postLoad.recommendedDelayMs || 0));
            sendTelemetryJson(req, res, 200, {
                ...(result && typeof result === 'object' ? result : {}),
                ok: true,
                codec,
                rawBytes,
                dataBytes,
                wireBytes,
                dataContentDigest: nextContentDigest || null,
                dataArchiveSha256: nextArchiveSha || null,
                load: postLoad
            });
            return;
            } finally {
                if (streamPayload && !streamPayloadConsumed && !streamPayload.destroyed && res.writableEnded) {
                    try { streamPayload.destroy(); } catch {}
                }
                activeSyncUploads = Math.max(0, activeSyncUploads - 1);
            }
        }

        const leaseHeartbeatMatch = pathname.match(/^\/api\/sync\/lease\/([^/]+)\/heartbeat$/);
        if (leaseHeartbeatMatch && req.method === 'POST') {
            const profileId = decodeURIComponent(leaseHeartbeatMatch[1]);
            let body;
            try {
                body = await readJsonBody(req);
            } catch (err) {
                sendJson(res, err?.status || 400, { error: err?.message || '无效的 JSON 请求体' });
                return;
            }
            const allProfiles = await callStudioRpc('profiles', {});
            const target = (Array.isArray(allProfiles) ? allProfiles : []).find((p) => p && p.id === profileId);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            if (!isAdminUser && !cloudDb.hasProfilePerm(user, target, 'launch')) {
                sendJson(res, 403, { error: '无权续期此环境的本地占用' });
                return;
            }
            if (streams.getSession(profileId)) {
                sendJson(res, 409, { error: '该环境已在云端运行中，本地占用已失效', code: 'cloud_session_active' });
                return;
            }
            const current = getActiveLocalLease(profileId);
            const suppliedToken = String(body?.leaseToken || '').trim();
            if (!current) {
                sendJson(res, 409, { error: '本地占用已过期或已释放，请重新同步', code: 'lease_expired' });
                return;
            }
            if (current.userId !== user.id && !isAdminUser) {
                sendJson(res, 409, { error: '当前本地占用属于其他用户', code: 'local_lease_conflict' });
                return;
            }
            if (suppliedToken && current.leaseToken !== suppliedToken && !isAdminUser) {
                sendJson(res, 409, { error: '本地占用已被另一台设备接管', code: 'local_lease_mismatch' });
                return;
            }
            const lease = acquireLocalLease(profileId, user, {
                machineName: body?.machineName || current.machineName || '',
                leaseToken: current.leaseToken,
                baseArchiveSha256: current.baseArchiveSha256
            });
            sendJson(res, 200, { ok: true, lease: publicLeaseView(lease, { includeToken: true }) });
            return;
        }

        const leaseReleaseMatch = pathname.match(/^\/api\/sync\/lease\/([^/]+)\/release$/);
        if (leaseReleaseMatch && req.method === 'POST') {
            const profileId = decodeURIComponent(leaseReleaseMatch[1]);
            const body = await readJsonBody(req).catch(() => ({}));
            const current = getActiveLocalLease(profileId);
            const suppliedToken = String(body?.leaseToken || '').trim();
            if (current && current.userId !== user.id && !isAdminUser) {
                sendJson(res, 403, { error: '仅管理员或当前占用者可释放本地运行占用' });
                return;
            }
            if (current && suppliedToken && current.leaseToken !== suppliedToken && !isAdminUser) {
                sendJson(res, 409, { error: '本地占用令牌不匹配，拒绝释放他人设备占用', code: 'local_lease_mismatch' });
                return;
            }
            const released = releaseLocalLease(profileId, { leaseToken: isAdminUser ? '' : suppliedToken });
            if (released) {
                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'sync.lease_release',
                    target: profileId,
                    detail: { previousUser: current?.username || null }
                });
            }
            sendJson(res, 200, { ok: true, released });
            return;
        }

        // ---- Admin: Bidirectional Profile Sync (Local <-> Cloud) ----
        if (pathname === '/api/admin/sync/profiles' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可访问环境同步列表' });
                return;
            }
            const [allProfiles, allProjects, allProxies] = await Promise.all([
                callStudioRpc('profiles', {}),
                callStudioRpc('projects', {}),
                callStudioRpc('proxies', {})
            ]);
            const profileList = Array.isArray(allProfiles) ? allProfiles : [];
            const projectList = Array.isArray(allProjects) ? allProjects : [];
            const proxyList = Array.isArray(allProxies) ? allProxies : [];
            updateProfileCacheFromList(profileList);

            const projectById = new Map();
            for (const proj of projectList) {
                if (proj && proj.id) projectById.set(proj.id, proj);
            }
            const proxyById = new Map();
            for (const px of proxyList) {
                if (px && px.id) proxyById.set(px.id, px);
            }

            const profiles = profileList.map((p) => {
                const proj = p?.project_id ? projectById.get(p.project_id) : null;
                const px = (p?.proxy_id ? proxyById.get(p.proxy_id) : null)
                    || (p?.proxy && typeof p.proxy === 'object' ? p.proxy : null);
                return {
                    id: p.id,
                    name: p.name ?? '',
                    serial_number: Number.isInteger(p.serial_number) ? p.serial_number : undefined,
                    project_id: p.project_id ?? null,
                    project_name: p.project_name ?? proj?.name ?? null,
                    proxy_id: p.proxy_id ?? null,
                    proxy_label: formatSyncProxyLabel(px),
                    status: p.status ? String(p.status) : null,
                    tags: Array.isArray(p.tags) ? p.tags : [],
                    notes: p.notes ? String(p.notes) : null,
                    updated_at: p.updated_at ?? p.last_opened_at ?? null,
                    last_opened_at: p.last_opened_at ?? null,
                    running: Boolean(p.running || streams.getSession(p.id)),
                    local_session_active: Boolean(getActiveLocalLease(p.id)),
                    account_email: p.account_email ? String(p.account_email) : null
                };
            });

            const projects = projectList.map((proj) => ({
                id: proj.id,
                name: proj.name ?? '',
                ...(typeof proj.profile_count === 'number' ? { profile_count: proj.profile_count } : {})
            }));

            const proxies = proxyList.map((px) => ({
                id: px.id,
                name: px.name ?? null,
                kind: px.kind ?? null,
                host: px.host ?? null,
                port: px.port ?? null,
                label: formatSyncProxyLabel(px) || px.name || px.id
            }));

            sendTelemetryJson(req, res, 200, { ok: true, profiles, projects, proxies });
            return;
        }

        if (pathname === '/api/admin/sync/push-profile' && req.method === 'POST') {
            if (!isAdminUser) {
                req.resume();
                sendJson(res, 403, { error: '仅管理员可执行环境推送同步' });
                return;
            }
            applySyncDictResponseHeaders(res);
            let body;
            let archiveBuffer = null;
            let wireBytes = 0;
            let isStreamUpload = false;
            let streamPayload = null;
            let streamPayloadConsumed = false;
            let streamDictSha256 = null;
            let streamLdm = true;
            const rejectAdminUploadEarly = (statusCode, payload, { telemetry = false } = {}) => {
                if (streamPayload && !streamPayloadConsumed) {
                    res.setHeader('Connection', 'close');
                    res.once('finish', () => {
                        if (streamPayload && !streamPayload.destroyed) {
                            try { streamPayload.destroy(); } catch {}
                        }
                        if (!req.destroyed) {
                            try { req.destroy(); } catch {}
                        }
                    });
                }
                if (telemetry) {
                    sendTelemetryJson(req, res, statusCode, payload);
                } else {
                    sendJson(res, statusCode, payload);
                }
            };

            if (hasSyncStreamContentType(req)) {
                isStreamUpload = true;
                let parsedHdr;
                try {
                    parsedHdr = await readSyncStreamHeader(req, {
                        onBytes: (n) => {
                            wireBytes += n;
                            recordGatewayRxBytes(n);
                        }
                    });
                } catch (err) {
                    sendJson(res, err?.status || 400, { error: err?.message || '无效的流式同步请求头' });
                    return;
                }
                body = parsedHdr.meta;
                streamPayload = parsedHdr.hasPayloadStream ? parsedHdr.payloadStream : null;
                streamDictSha256 = parsedHdr.dictSha256;
                streamLdm = parsedHdr.ldm;
                if (streamPayload && streamDictSha256 && !syncDictCatalog.getDict(streamDictSha256)) {
                    rejectAdminUploadEarly(428, {
                        error: 'dict_missing',
                        dictSha256: streamDictSha256
                    }, { telemetry: true });
                    return;
                }
                if (streamPayload && body?.bundle?.dataArchiveBase64) {
                    rejectAdminUploadEarly(400, { error: '流式同步帧不允许同时携带 dataArchiveBase64' });
                    return;
                }
            } else if (hasSyncBinaryContentType(req)) {
                const wireBuf = await readRawBody(req, SYNC_MAX_BODY_BYTES);
                wireBytes = wireBuf.length;
                let decoded;
                try {
                    decoded = decodeSyncBinaryFrame(wireBuf, {
                        duplex: telemetryDuplex,
                        maxArchiveBytes: SYNC_MAX_ARCHIVE_BYTES
                    });
                } catch (err) {
                    if (err?.code === 'ERR_ZSTD_DICT_MISSING') {
                        sendTelemetryJson(req, res, 428, {
                            error: 'dict_missing',
                            dictSha256: err.dictSha256 || null
                        });
                        return;
                    }
                    sendJson(res, err?.status || 400, { error: err?.message || '无效的二进制同步帧' });
                    return;
                }
                body = decoded.meta;
                archiveBuffer = decoded.archiveBuffer;
                if (archiveBuffer && body?.bundle?.dataArchiveBase64) {
                    sendJson(res, 400, { error: '二进制同步帧不允许同时携带 dataArchiveBase64' });
                    return;
                }
            } else {
                let parsed;
                try {
                    parsed = await readTelemetryRequestBody(req, SYNC_MAX_BODY_BYTES);
                } catch (err) {
                    if (err?.status === 428 || err?.code === 'dict_missing') {
                        sendTelemetryJson(req, res, 428, {
                            error: 'dict_missing',
                            dictSha256: err.dictSha256 || null
                        });
                        return;
                    }
                    throw err;
                }
                body = parsed.json;
                wireBytes = parsed.compressedBytes;
            }

            const bundle = body?.bundle;
            if (!bundle || typeof bundle !== 'object' || bundle.format !== 'camoufox-profile-sync-v1') {
                rejectAdminUploadEarly(400, { error: '无效的环境同步包格式（需要 camoufox-profile-sync-v1）' });
                return;
            }
            const profileName = String(bundle?.profile?.name || '').trim();
            if (!profileName) {
                rejectAdminUploadEarly(400, { error: '环境同步包缺少有效的 profile.name' });
                return;
            }
            const mode = body?.mode ? String(body.mode).trim() : 'upsert';
            if (mode !== 'upsert' && mode !== 'clone') {
                rejectAdminUploadEarly(400, { error: '无效的同步模式（仅支持 upsert 或 clone）' });
                return;
            }
            const targetProjectId = body?.targetProjectId ?? null;

            let result;
            if (isStreamUpload) {
                let pipedPayload = null;
                if (streamPayload) {
                    streamPayloadConsumed = true;
                    const limiter = createByteLimitTransform({
                        maxBytes: SYNC_MAX_ARCHIVE_BYTES,
                        errorStatus: 413,
                        errorMessage: `环境同步归档超过 ${Math.round(SYNC_MAX_ARCHIVE_BYTES / (1024 * 1024))} MB 上限`
                    });
                    const relayed = new PassThrough({ highWaterMark: 64 * 1024 });
                    relayed.on('error', () => {});
                    pipeline(streamPayload, limiter, relayed, (err) => {
                        if (err) {
                            relayed.__prematureError = err;
                            if (!relayed.destroyed) relayed.destroy(err);
                        }
                    });
                    pipedPayload = relayed;
                }
                result = await pipeBackendProfileImportStream({
                    bundle,
                    payloadStream: pipedPayload,
                    dictSha256: streamDictSha256,
                    ldm: streamLdm,
                    mode,
                    targetProjectId,
                    allowCreateProject: true,
                    allowCreateProxy: true,
                    dataOnly: false,
                    timeoutMs: SYNC_STREAM_TIMEOUT_MS
                });
            } else {
                const bundleForRpc = archiveBuffer && !bundle.dataArchiveBase64
                    ? { ...bundle, dataArchiveBase64: archiveBuffer.toString('base64') }
                    : bundle;

                result = await callStudioRpc(
                    'import_profile_sync_bundle',
                    { bundle: bundleForRpc, mode, targetProjectId },
                    { timeoutMs: SYNC_RPC_TIMEOUT_MS }
                );
            }
            invalidateProfileCache();
            const resolvedProfileId = result?.profileId || bundle?.profile?.id || null;
            const resolvedProfileName = result?.profileName || profileName;
            const nextContentDigest = String(result?.contentDigest || bundle?.dataContentDigest || '').trim().toLowerCase();
            const nextArchiveSha = String(result?.archiveSha256 || bundle?.dataArchiveSha256 || '').trim().toLowerCase();
            if (resolvedProfileId && (nextContentDigest || nextArchiveSha)) {
                profileSyncRevisions.set(resolvedProfileId, {
                    contentDigest: nextContentDigest,
                    archiveSha256: nextArchiveSha
                });
            }
            const dataBytes = Number.isFinite(Number(result?.dataBytes))
                ? Number(result.dataBytes)
                : (Number.isFinite(Number(bundle?.dataArchiveBytes))
                    ? Number(bundle.dataArchiveBytes)
                    : (archiveBuffer ? archiveBuffer.length : 0));
            const rawBytes = Number.isFinite(Number(result?.rawBytes)) && Number(result.rawBytes) > 0
                ? Number(result.rawBytes)
                : (Number.isFinite(Number(bundle?.dataArchiveRawBytes)) ? Number(bundle.dataArchiveRawBytes) : 0);
            const codec = result?.codec
                || bundle?.dataArchiveCodec
                || (archiveBuffer ? detectSyncArchiveCodecMagic(archiveBuffer) : null);

            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'sync.push_profile',
                target: resolvedProfileId,
                detail: {
                    profileId: resolvedProfileId,
                    profileName: resolvedProfileName,
                    mode,
                    ...(isStreamUpload ? { stream: true, ...(streamDictSha256 ? { dictSha256: streamDictSha256 } : {}) } : {}),
                    dataBytes
                }
            });
            sendTelemetryJson(req, res, 200, {
                ...(result && typeof result === 'object' ? result : {}),
                ok: true,
                codec,
                rawBytes,
                dataBytes,
                wireBytes,
                dataContentDigest: nextContentDigest || null,
                dataArchiveSha256: nextArchiveSha || null
            });
            return;
        }

        if (pathname === '/api/admin/sync/pull-profile' && req.method === 'POST') {
            if (gatewayExecutionPolicy === 'cloud_only') {
                req.resume?.();
                sendJson(res, 403, {
                    error: '当前服务策略为仅云端运行（cloud_only），禁止拉取环境到本地',
                    code: 'cloud_only_policy',
                    executionPolicy: gatewayExecutionPolicy
                });
                return;
            }
            if (!isAdminUser) {
                req.resume();
                sendJson(res, 403, { error: '仅管理员可执行环境拉取同步' });
                return;
            }
            applySyncDictResponseHeaders(res);
            let body;
            try {
                const parsed = await readTelemetryRequestBody(req);
                body = parsed.json;
            } catch (err) {
                if (err?.status === 428 || err?.code === 'dict_missing') {
                    sendTelemetryJson(req, res, 428, {
                        error: 'dict_missing',
                        dictSha256: err.dictSha256 || null
                    });
                    return;
                }
                throw err;
            }
            const profileId = String(body?.profileId || '').trim();
            if (!profileId) {
                sendJson(res, 400, { error: '请提供有效的 profileId' });
                return;
            }

            if (acceptsSyncStream(req)) {
                const reqAcceptDict = normalizeDictSha256(req.headers['x-sync-accept-dict-sha256']);
                const chosenDict = reqAcceptDict ? syncDictCatalog.getDict(reqAcceptDict) : null;
                const clientContentDigest = String(body?.clientContentDigest || '').trim().toLowerCase();
                const metadataOnly = body?.metadataOnly === true;

                const exported = await openBackendProfileExportStream({
                    profileId,
                    metadataOnly,
                    clientContentDigest,
                    dictSha256: chosenDict ? chosenDict.sha256 : null,
                    timeoutMs: SYNC_STREAM_TIMEOUT_MS
                });
                const rawAdminStreamBundle = exported?.bundle ? { ...exported.bundle, dataArchiveBase64: null } : null;
                const bundle = (rawAdminStreamBundle && typeof rawAdminStreamBundle === 'object' && !effectiveAllowRawSecretReveal)
                    ? { ...rawAdminStreamBundle, profile: stripProfileBundleSecrets(rawAdminStreamBundle.profile) }
                    : rawAdminStreamBundle;
                if (!bundle || typeof bundle !== 'object') {
                    if (exported?.payloadStream && !exported.payloadStream.destroyed) {
                        try { exported.payloadStream.destroy(); } catch {}
                    }
                    sendJson(res, 502, { error: '导出环境同步流失败' });
                    return;
                }
                const resolvedProfileId = bundle?.profile?.id || profileId;
                const profileName = bundle?.profile?.name || null;
                const rawBytesHeader = Number.isFinite(Number(bundle?.dataArchiveRawBytes))
                    ? Number(bundle.dataArchiveRawBytes)
                    : 0;
                const payloadStream = exported.hasPayloadStream ? exported.payloadStream : null;
                const activeDictSha = payloadStream ? exported.dictSha256 : null;
                const codecHeader = exported.archiveUnchanged
                    ? 'unchanged'
                    : String(bundle?.dataArchiveCodec || (payloadStream ? 'tar.zst' : 'none'));

                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'sync.pull_profile',
                    target: resolvedProfileId,
                    detail: {
                        profileId: resolvedProfileId,
                        profileName,
                        rawBytes: rawBytesHeader,
                        stream: true,
                        dictSha256: activeDictSha
                    }
                });

                const { headerBuf } = encodeSyncStreamHeader({
                    meta: { ok: true, bundle, archiveUnchanged: Boolean(exported.archiveUnchanged) },
                    hasPayloadStream: Boolean(payloadStream),
                    dictSha256: activeDictSha,
                    ldm: Boolean(exported.ldm)
                });
                const envelopeStream = createSyncEnvelopeReadStream({
                    headerBuf,
                    payloadStream
                });
                res.writeHead(200, {
                    'Content-Type': SYNC_STREAM_CONTENT_TYPE,
                    'Transfer-Encoding': 'chunked',
                    'Cache-Control': 'no-store',
                    'X-Content-Type-Options': 'nosniff',
                    'X-Frame-Options': 'SAMEORIGIN',
                    'Referrer-Policy': 'no-referrer',
                    'X-Sync-Codec': codecHeader,
                    'X-Sync-Raw-Bytes': String(rawBytesHeader),
                    'X-Sync-Archive-Unchanged': exported.archiveUnchanged ? '1' : '0',
                    ...(activeDictSha ? { 'X-Sync-Payload-Dict-Sha256': activeDictSha } : {})
                });
                const pacer = createRatePacedTransform({
                    getRateBps: () => getSyncLoadSnapshot().recommendedDownloadBps,
                    onBytes: recordGatewayTxBytes
                });
                await new Promise((resolve, reject) => {
                    pipeline(envelopeStream, pacer, res, (err) => {
                        if (err && !res.writableEnded) reject(err);
                        else resolve();
                    });
                });
                return;
            }
            const rpcResult = await callStudioRpc(
                'export_profile_sync_bundle',
                { profileId },
                { timeoutMs: SYNC_RPC_TIMEOUT_MS }
            );
            const rawAdminJsonBundle = (
                rpcResult &&
                typeof rpcResult === 'object' &&
                rpcResult.bundle &&
                typeof rpcResult.bundle === 'object' &&
                !rpcResult.format
            )
                ? rpcResult.bundle
                : rpcResult;
            const bundle = (rawAdminJsonBundle && typeof rawAdminJsonBundle === 'object' && !effectiveAllowRawSecretReveal)
                ? { ...rawAdminJsonBundle, profile: stripProfileBundleSecrets(rawAdminJsonBundle.profile) }
                : rawAdminJsonBundle;
            const resolvedProfileId = bundle?.profile?.id || profileId;
            const profileName = bundle?.profile?.name || null;
            const dataBytes = Number.isFinite(Number(bundle?.dataArchiveBytes))
                ? Number(bundle.dataArchiveBytes)
                : 0;
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'sync.pull_profile',
                target: resolvedProfileId,
                detail: {
                    profileId: resolvedProfileId,
                    profileName,
                    dataBytes
                }
            });

            const acceptHeader = String(req.headers.accept || '').toLowerCase();
            const acceptsSyncBinary = acceptHeader
                .split(',')
                .some((part) => part.split(';')[0].trim() === SYNC_FRAME_CONTENT_TYPE);

            if (acceptsSyncBinary) {
                const archiveBuffer = (typeof bundle?.dataArchiveBase64 === 'string' && bundle.dataArchiveBase64.length > 0)
                    ? Buffer.from(bundle.dataArchiveBase64, 'base64')
                    : null;
                const metaBundle = bundle && typeof bundle === 'object'
                    ? { ...bundle, dataArchiveBase64: null }
                    : bundle;

                const acceptDictSha = String(req.headers['x-zstd-accept-dict-sha256'] || '').trim().toLowerCase();
                const canUseServerDict = Boolean(acceptDictSha && telemetryDuplex.getDict(acceptDictSha));
                const encoded = encodeSyncBinaryFrame({
                    meta: { ok: true, bundle: metaBundle },
                    archiveBuffer,
                    duplex: telemetryDuplex,
                    preferredDictSha256: canUseServerDict ? acceptDictSha : null,
                    allowDict: canUseServerDict,
                    feedToTrainer: false
                });

                const codecHeader = String(
                    metaBundle?.dataArchiveCodec
                    || (archiveBuffer ? (detectSyncArchiveCodecMagic(archiveBuffer) || 'unknown') : 'none')
                );
                const rawBytesHeader = Number.isFinite(Number(metaBundle?.dataArchiveRawBytes))
                    ? Number(metaBundle.dataArchiveRawBytes)
                    : 0;
                const headers = {
                    'Content-Type': SYNC_FRAME_CONTENT_TYPE,
                    'Content-Length': String(encoded.frame.length),
                    'Cache-Control': 'no-store',
                    'X-Content-Type-Options': 'nosniff',
                    'X-Frame-Options': 'SAMEORIGIN',
                    'Referrer-Policy': 'no-referrer',
                    'X-Sync-Codec': codecHeader,
                    'X-Sync-Wire-Bytes': String(encoded.frame.length),
                    'X-Sync-Raw-Bytes': String(rawBytesHeader),
                    'X-Sync-Archive-Bytes': String(encoded.archiveBytes),
                    'X-Sync-Meta-Encoding': encoded.metaEncoding
                };
                const serverTxDict = telemetryDuplex.getTxDict();
                if (serverTxDict) {
                    headers['X-Zstd-Server-Dict-Sha256'] = serverTxDict.sha256;
                    headers['X-Zstd-Server-Dict-Gen'] = String(serverTxDict.gen);
                }
                for (const [k, v] of Object.entries(headers)) {
                    res.setHeader(k, v);
                }
                res.writeHead(200);
                res.end(encoded.frame);
                return;
            }

            sendTelemetryJson(req, res, 200, { ok: true, bundle });
            return;
        }

        // ---- Admin: Server Hot-Update & Release Management ----
        if (pathname === '/api/admin/update/status' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看服务器版本与热更新状态' });
                return;
            }
            sendJson(res, 200, { ok: true, status: updater.getStatus() });
            return;
        }

        if (pathname === '/api/admin/update/check' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可检查上游更新' });
                return;
            }
            const body = await readJsonBody(req).catch(() => ({}));
            const result = await updater.checkUpstream({
                remote: body.remote,
                branch: body.branch
            });
            sendJson(res, 200, result);
            return;
        }

        if (pathname === '/api/admin/update/upload' && req.method === 'POST') {
            if (!isAdminUser) {
                req.resume();
                sendJson(res, 403, { error: '仅管理员可上传发版包进行热更新' });
                return;
            }
            const sha256 = String(req.headers['x-release-sha256'] || reqUrl.searchParams.get('sha256') || '').trim();
            const force = parseBoolFlag(
                reqUrl.searchParams.get('force') ?? req.headers['x-release-force'],
                false
            );
            const deferRaw = reqUrl.searchParams.get('defer')
                ?? reqUrl.searchParams.get('deferWhenBusy')
                ?? req.headers['x-release-defer'];
            const deferWhenBusy = force ? false : parseBoolFlag(deferRaw, true);

            let tarBuf;
            if (hasJsonContentType(req)) {
                const body = await readJsonBody(req, DEFAULT_MAX_ARCHIVE_BYTES);
                tarBuf = body?.tarballBase64 ? Buffer.from(String(body.tarballBase64), 'base64') : Buffer.alloc(0);
            } else {
                tarBuf = await readRawBody(req, DEFAULT_MAX_ARCHIVE_BYTES);
            }

            const result = await updater.applyTarballBuffer(tarBuf, {
                sha256,
                deferWhenBusy,
                force,
                actor: user.username || user.id,
                product: String(req.headers['x-release-product'] || '').trim()
            });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'updater.upload_apply',
                target: result.releaseId || null,
                detail: {
                    version: result.version,
                    mode: result.mode,
                    restartRequired: result.restartRequired,
                    deferred: result.deferred,
                    fileCount: result.fileCount
                }
            });
            sendJson(res, 200, result);
            return;
        }

        if (pathname === '/api/admin/update/git-pull' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可执行 Git 拉取更新' });
                return;
            }
            const body = await readJsonBody(req).catch(() => ({}));
            const force = Boolean(body.force);
            const deferWhenBusy = force ? false : (body.deferWhenBusy !== false && body.defer !== false);
            const result = await updater.applyGitPull({
                remote: body.remote,
                branch: body.branch,
                deferWhenBusy,
                force,
                actor: user.username || user.id
            });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'updater.git_pull',
                target: result.releaseId || null,
                detail: {
                    version: result.version || null,
                    upToDate: Boolean(result.upToDate),
                    mode: result.mode || null,
                    deferred: Boolean(result.deferred)
                }
            });
            sendJson(res, 200, result);
            return;
        }

        if (pathname === '/api/admin/update/rollback' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可执行版本回滚' });
                return;
            }
            const body = await readJsonBody(req).catch(() => ({}));
            const force = body.force !== undefined ? Boolean(body.force) : true;
            const deferWhenBusy = force ? false : (body.deferWhenBusy !== false && body.defer !== false);
            const result = await updater.rollback({
                backupName: body.backupName,
                force,
                deferWhenBusy,
                actor: user.username || user.id
            });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'updater.rollback',
                target: result.rolledBackTo || body.backupName || null,
                detail: { version: result.version, mode: result.mode }
            });
            sendJson(res, 200, result);
            return;
        }

        if (pathname === '/api/admin/releases/publish' && req.method === 'POST') {
            if (!isAdminUser) {
                req.resume();
                sendJson(res, 403, { error: '仅管理员可发布客户端安装包' });
                return;
            }
            const version = String(reqUrl.searchParams.get('version') || req.headers['x-release-version'] || '').trim();
            const edition = String(reqUrl.searchParams.get('edition') || req.headers['x-release-edition'] || '').trim();
            const platform = String(reqUrl.searchParams.get('platform') || req.headers['x-release-platform'] || 'universal').trim();
            const filename = String(reqUrl.searchParams.get('filename') || req.headers['x-release-filename'] || '').trim();
            const kind = String(reqUrl.searchParams.get('kind') || req.headers['x-release-kind'] || '').trim();
            const expectedSha256 = String(reqUrl.searchParams.get('sha256') || req.headers['x-release-sha256'] || '').trim().toLowerCase();
            let notes = String(reqUrl.searchParams.get('notes') || '').trim();
            if (!notes && req.headers['x-release-notes']) {
                try {
                    notes = decodeURIComponent(String(req.headers['x-release-notes']));
                } catch {
                    notes = String(req.headers['x-release-notes']);
                }
            }
            const releasesUploadDir = path.join(effectiveDataDir, 'releases');
            const streamed = await streamRequestToTempFile(req, DEFAULT_MAX_CLIENT_ASSET_BYTES, releasesUploadDir);
            if (expectedSha256 && expectedSha256 !== streamed.sha256) {
                try { fs.rmSync(streamed.filePath, { force: true }); } catch {}
                sendJson(res, 400, { error: '发布包 SHA-256 校验失败' });
                return;
            }
            const result = updater.publishClientReleaseFromFile({
                version,
                edition,
                platform,
                filename,
                kind,
                filePath: streamed.filePath,
                size: streamed.size,
                sha256: streamed.sha256,
                notes,
                actor: user.username || user.id
            });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'releases.publish',
                target: `${edition || 'default'}:${version}:${platform}:${filename}`,
                detail: { size: streamed.size, sha256: result.asset?.sha256, kind: result.asset?.kind }
            });
            sendJson(res, 200, result);
            return;
        }

        sendJson(res, 404, { error: `Unknown endpoint: ${req.method} ${pathname}` });
    }

    const requestHandler = async (req, res) => {
        try {
            const clientIp = getClientIp(req, trustProxy);
            if (cloudDb.isIpBlacklisted(clientIp, { recordHit: true })) {
                sendJson(res, 403, {
                    error: '当前 IP 已被安全策略封禁',
                    code: 'IP_BLACKLISTED'
                }, { Connection: 'close' });
                try { req.socket?.destroySoon?.(); } catch {}
                return;
            }
            const bannedTokenHit = checkRequestFromBannedSessionToken(req, clientIp);
            if (bannedTokenHit) {
                const clearCookie = [
                    'cfx_cloud_token=',
                    'Path=/',
                    'HttpOnly',
                    'SameSite=Strict',
                    ...(useTls ? ['Secure'] : []),
                    'Max-Age=0'
                ].join('; ');
                sendJson(res, 403, {
                    error: bannedTokenHit.blacklisted ? '该账号已被封禁，当前 IP 已被拉黑' : '该账号已被管理员封禁',
                    code: 'ACCOUNT_BANNED',
                    ipBlacklisted: Boolean(bannedTokenHit.blacklisted)
                }, {
                    'Set-Cookie': clearCookie,
                    Connection: 'close'
                });
                try { req.socket?.destroySoon?.(); } catch {}
                return;
            }
            const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
            if (reqUrl.pathname.startsWith('/api/')) {
                await handleApi(req, res, reqUrl);
                return;
            }
            if (reqUrl.pathname.startsWith('/novnc/')) {
                // In public_baas mode or when Cloud BaaS ticket viewer is enabled, static noVNC ES modules
                // are served without requiring a login cookie; pure internal_knock keeps the cookie gate.
                if (!isPublicBaasMode && !cloudBaasSessions) {
                    const token = extractSessionToken(req);
                    if (!cloudDb.verifySessionToken(token)) {
                        sendJson(res, 401, { error: '请先登录' });
                        return;
                    }
                }
                serveStaticFile(req, res, novncDir, reqUrl.pathname.slice('/novnc/'.length));
                return;
            }
            if (reqUrl.pathname === '/viewer.html') {
                const ancestors = cloudBaasSessions
                    ? cloudBaasSessions.peekFrameAncestorsForRequest(reqUrl)
                    : globalFrameAncestors;
                const { csp, omitXFrameOptions } = buildDynamicViewerCsp(ancestors, {
                    isPublicBaas: isPublicBaasMode
                });
                serveStaticFile(req, res, PUBLIC_DIR, 'viewer.html', {
                    csp,
                    omitXFrameOptions,
                    cacheControl: reqUrl.searchParams.has('ticket') ? 'no-store' : 'no-cache'
                });
                return;
            }
            if (isPublicBaasMode) {
                if (resolvedPublicWebDistDir) {
                    const rel = reqUrl.pathname === '/' ? 'index.html' : reqUrl.pathname.slice(1);
                    const candidate = path.resolve(resolvedPublicWebDistDir, rel);
                    if (
                        (candidate === resolvedPublicWebDistDir || candidate.startsWith(resolvedPublicWebDistDir + path.sep))
                        && fs.existsSync(candidate)
                        && fs.statSync(candidate).isFile()
                    ) {
                        serveStaticFile(req, res, resolvedPublicWebDistDir, rel);
                        return;
                    }
                    const fallbackIndex = path.join(resolvedPublicWebDistDir, 'index.html');
                    if (!reqUrl.pathname.includes('.') && fs.existsSync(fallbackIndex)) {
                        serveStaticFile(req, res, resolvedPublicWebDistDir, 'index.html');
                        return;
                    }
                }
                if (reqUrl.pathname === '/' && (req.method === 'GET' || req.method === 'HEAD')) {
                    const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${gatewayProductId}</title></head><body style="margin:0;background:#0b0e14;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh"><main style="text-align:center;padding:24px"><h1 style="font-size:20px;margin:0 0 8px">${gatewayProductId}</h1><p style="color:#8b949e;font-size:13px">Cloud-Only Pure Web Gateway</p></main></body></html>`;
                    res.writeHead(200, {
                        'Content-Type': 'text/html; charset=utf-8',
                        'Content-Length': String(Buffer.byteLength(html)),
                        'Cache-Control': 'no-cache',
                        'X-Content-Type-Options': 'nosniff',
                        'X-Frame-Options': 'SAMEORIGIN',
                        'Referrer-Policy': 'no-referrer',
                        'Content-Security-Policy': HTML_CSP
                    });
                    if (req.method === 'HEAD') res.end();
                    else res.end(html);
                    return;
                }
                sendJson(res, 404, { error: 'Not found' });
                return;
            }
            if (reqUrl.pathname === '/shared/proxy-qr.mjs') {
                serveStaticFile(req, res, SHARED_DIR, 'proxy-qr.mjs');
                return;
            }
            const targetFile = reqUrl.pathname === '/' ? 'index.html' : reqUrl.pathname.slice(1);
            serveStaticFile(req, res, PUBLIC_DIR, targetFile);
        } catch (err) {
            if (res.headersSent || res.writableEnded || res.destroyed) {
                try { res.destroy(); } catch {}
                return;
            }
            const status = typeof err?.status === 'number' ? err.status : 500;
            if (status === 428 && err?.code === 'dict_missing') {
                sendJson(res, 428, {
                    ok: false,
                    error: 'dict_missing',
                    code: 'dict_missing',
                    dictSha256: err.dictSha256 || null
                });
                return;
            }
            sendJson(res, status, { error: err?.message || 'Internal Server Error', code: err?.code || null });
        }
    };

    const server = useTls
        ? https.createServer({
            cert: fs.readFileSync(tlsCertPath),
            key: fs.readFileSync(tlsKeyPath)
        }, requestHandler)
        : http.createServer(requestHandler);
    server.requestTimeout = 600_000;
    server.headersTimeout = 15_000;
    server.keepAliveTimeout = 65_000;

    // Dedicated Knock-Free Update-Only Server:
    // Hard-jailed strictly to /api/releases/auth, /api/releases/latest, and /api/releases/download/*
    // so desktop clients can verify credentials and download updates without port knocking while
    // keeping the main Cloud Gateway (console, profiles, VNC streams, admin APIs, vault) 100% stealth-locked.
    const updateOnlyRequestHandler = async (req, res) => {
        try {
            const clientIp = getClientIp(req, trustProxy);
            if (cloudDb.isIpBlacklisted(clientIp, { recordHit: true })) {
                sendJson(res, 403, {
                    error: '当前 IP 已被安全策略封禁',
                    code: 'IP_BLACKLISTED'
                }, { Connection: 'close' });
                try { req.socket?.destroySoon?.(); } catch {}
                return;
            }
            const bannedTokenHit = checkRequestFromBannedSessionToken(req, clientIp);
            if (bannedTokenHit) {
                sendJson(res, 403, {
                    error: bannedTokenHit.blacklisted ? '该账号已被封禁，当前 IP 已被拉黑' : '该账号已被管理员封禁',
                    code: 'ACCOUNT_BANNED',
                    ipBlacklisted: Boolean(bannedTokenHit.blacklisted)
                }, { Connection: 'close' });
                try { req.socket?.destroySoon?.(); } catch {}
                return;
            }
            const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
            const p = reqUrl.pathname;
            if ((p === '/download' || p === '/download/') && req.method === 'GET') {
                const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Camoufox Studio 融合版下载</title><style>body{margin:0;min-height:100vh;background:#0c0d10;color:#f3f4f6;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:flex;align-items:center;justify-content:center;padding:20px;box-sizing:border-box}.card{width:100%;max-width:460px;background:#151821;border:1px solid #262b38;border-radius:14px;padding:26px;box-shadow:0 18px 48px rgba(0,0,0,.4)}h1{margin:0 0 6px;font-size:19px}.sub{color:#9ca3af;font-size:13px;margin-bottom:18px}label{display:block;font-size:12px;color:#9ca3af;margin:12px 0 6px}input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #2e3444;background:#0e1017;color:#f9fafb;font-size:14px}button{width:100%;margin-top:16px;padding:11px;border-radius:8px;border:none;background:#ef6640;color:#fff;font-weight:600;font-size:14px;cursor:pointer}button:disabled{opacity:.6;cursor:default}.err{margin-top:12px;padding:10px;border-radius:8px;background:rgba(239,68,68,.14);border:1px solid rgba(239,68,68,.35);color:#fca5a5;font-size:13px;display:none}.list{margin-top:16px;display:flex;flex-direction:column;gap:10px}a.dl{display:flex;justify-content:space-between;align-items:center;padding:12px 14px;border-radius:10px;background:rgba(34,197,94,.12);border:1px solid rgba(34,197,94,.35);color:#86efac;text-decoration:none;font-weight:600;font-size:13px}a.dl span.meta{color:#9ca3af;font-weight:400;font-size:12px}</style></head><body><div class="card"><h1>Camoufox Studio 融合版下载</h1><div class="sub">输入云端账号与密码（支持管理员与普通用户），免敲门直接下载最新融合版安装包</div><form id="f"><label>账号</label><input id="u" autocomplete="username" required><label>密码</label><input id="p" type="password" autocomplete="current-password" required><button id="b" type="submit">验证并获取下载链接</button></form><div id="e" class="err"></div><div id="l" class="list"></div></div><script>const f=document.getElementById("f"),b=document.getElementById("b"),e=document.getElementById("e"),l=document.getElementById("l");f.onsubmit=async(ev)=>{ev.preventDefault();e.style.display="none";l.innerHTML="";b.disabled=true;b.textContent="正在验证…";try{const r=await fetch("/api/releases/auth",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:document.getElementById("u").value.trim(),password:document.getElementById("p").value})});const j=await r.json();if(!r.ok||!j.updateToken)throw new Error(j.error||"认证失败");const ir=await fetch("/api/releases/installers",{headers:{Authorization:"Bearer "+j.updateToken}});const ij=await ir.json();const items=ij.installers||[];if(!items.length){e.textContent="当前暂无可下载的安装包";e.style.display="block";}for(const it of items){const a=document.createElement("a");a.className="dl";a.href="/api/releases/download/"+encodeURIComponent(it.filename)+"?token="+encodeURIComponent(j.updateToken);const mb=(it.size/1048576).toFixed(1)+" MB";a.innerHTML="<span>⬇ "+it.platform+"<br><small style=\\"font-weight:400;opacity:.8\\">"+it.filename+"</small></span><span class=\\"meta\\">"+mb+"</span>";l.appendChild(a);}}catch(err){e.textContent=err.message||String(err);e.style.display="block";}finally{b.disabled=false;b.textContent="验证并获取下载链接";}};</script></body></html>`;
                res.writeHead(200, {
                    'Content-Type': 'text/html; charset=utf-8',
                    'Cache-Control': 'no-store',
                    'X-Content-Type-Options': 'nosniff'
                });
                res.end(html);
                return;
            }
            const isAllowedUpdateRoute =
                (p === '/api/releases/auth' && req.method === 'POST')
                || (p === '/api/releases/latest' && req.method === 'GET')
                || (p === '/api/releases/installers' && req.method === 'GET')
                || (/^\/api\/releases\/download\/[^/]+$/.test(p) && (req.method === 'GET' || req.method === 'HEAD'));
            if (!isAllowedUpdateRoute) {
                req.resume?.();
                sendJson(res, 404, { error: 'Not Found' }, { Connection: 'close' });
                return;
            }
            await handleApi(req, res, reqUrl);
        } catch (err) {
            if (res.headersSent || res.writableEnded || res.destroyed) {
                try { res.destroy(); } catch {}
                return;
            }
            const status = typeof err?.status === 'number' ? err.status : 500;
            sendJson(res, status, { error: err?.message || 'Internal Server Error', code: err?.code || null });
        }
    };

    const updateServer = effectiveEnableUpdateServer
        ? (useTls
            ? https.createServer({
                cert: fs.readFileSync(tlsCertPath),
                key: fs.readFileSync(tlsKeyPath)
            }, updateOnlyRequestHandler)
            : http.createServer(updateOnlyRequestHandler))
        : null;
    if (updateServer) {
        updateServer.requestTimeout = 300_000;
        updateServer.headersTimeout = 15_000;
        updateServer.keepAliveTimeout = 30_000;
        updateServer.on('upgrade', (_req, socket) => {
            try {
                socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
                socket.destroy();
            } catch {}
        });
    }

    const wss = new WebSocketServer({ noServer: true, perMessageDeflate: false });

    server.on('upgrade', async (req, socket, head) => {
        try {
            const upgradeIp = getClientIp(req, trustProxy);
            if (cloudDb.isIpBlacklisted(upgradeIp, { recordHit: true })) {
                socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
                socket.destroy();
                return;
            }
            const bannedWsHit = checkRequestFromBannedSessionToken(req, upgradeIp);
            if (bannedWsHit) {
                socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
                socket.destroy();
                return;
            }
            const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
            if (reqUrl.pathname.startsWith('/ws/cloud-vnc/')) {
                if (!cloudBaasSessions) {
                    socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
                    socket.destroy();
                    return;
                }
                await ensureCloudPluginsReady();
                const handled = await cloudBaasSessions.handleCloudVncUpgrade(req, socket, head);
                if (!handled) {
                    socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
                    socket.destroy();
                }
                return;
            }
            if (isPublicBaasMode) {
                socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
                socket.destroy();
                return;
            }
            const match = reqUrl.pathname.match(/^\/ws\/vnc\/([^/]+)$/);
            const vaultVncMatch = reqUrl.pathname.match(/^\/ws\/vault-vnc\/([^/]+)$/);
            if (!match && !vaultVncMatch) {
                socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
                socket.destroy();
                return;
            }
            // CSWSH protection: strictly validate Origin & Sec-Fetch-Site on WebSocket upgrade
            if (!isOriginAllowed(req, { requireOrigin: true, allowedOrigins: normalizedAllowedOrigins })) {
                socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
                socket.destroy();
                return;
            }
            if (vaultVncMatch) {
                let vaultSessionId = '';
                try {
                    vaultSessionId = decodeURIComponent(vaultVncMatch[1]);
                } catch {
                    socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
                    socket.destroy();
                    return;
                }
                const token = extractSessionToken(req);
                const session = cloudDb.verifySessionToken(token);
                if (!session) {
                    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
                    socket.destroy();
                    return;
                }
                const user = session.user;
                const vaultRunner = getVaultStreamRunner();
                const activeStream = vaultRunner?.getSessionById?.(vaultSessionId) || null;
                if (!activeStream) {
                    socket.write('HTTP/1.1 409 Conflict\r\n\r\n');
                    socket.destroy();
                    return;
                }
                if (activeStream.userId !== user.id && !cloudDb.isAdmin(user)) {
                    socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
                    socket.destroy();
                    return;
                }
                if (!cloudDb.isAdmin(user)) {
                    let vaultStore = null;
                    try {
                        vaultStore = await getVaultStore();
                    } catch {
                        vaultStore = null;
                    }
                    if (!vaultStore) {
                        socket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
                        socket.destroy();
                        return;
                    }
                    const grantCheck = await vaultStore.checkUserAccountGrant({
                        userId: user.id,
                        accountId: activeStream.accountId,
                        requiredPerm: 'launch_cloud'
                    });
                    if (!grantCheck?.allowed) {
                        socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
                        socket.destroy();
                        return;
                    }
                }

                wss.handleUpgrade(req, socket, head, (ws) => {
                    try { ws._socket?.setNoDelay?.(true); } catch {}
                    const registered = vaultRunner.registerWsClient(vaultSessionId, { ws, userId: user.id, sessionId: session.sessionId });
                    if (!registered) {
                        try { ws.close(4003, '会话已结束'); } catch {}
                        return;
                    }

                    const vncSock = activeStream.rfbUnixPath
                        ? net.createConnection({ path: activeStream.rfbUnixPath })
                        : net.createConnection({ host: '127.0.0.1', port: activeStream.rfbPort, noDelay: true });
                    try { vncSock.setNoDelay?.(true); } catch {}

                    let vncPaused = false;
                    let wsPaused = false;
                    let wsAlive = true;
                    let permCheckInFlight = false;

                    ws.on('pong', () => {
                        wsAlive = true;
                    });

                    const heartbeatTimer = setInterval(() => {
                        if (ws.readyState !== ws.OPEN) return;
                        if (!wsAlive) {
                            try { ws.terminate(); } catch {}
                            if (!vncSock.destroyed) vncSock.destroy();
                            return;
                        }
                        wsAlive = false;
                        try { ws.ping(); } catch {}
                    }, WS_HEARTBEAT_INTERVAL_MS);
                    heartbeatTimer.unref?.();

                    const permCheckTimer = setInterval(async () => {
                        if (permCheckInFlight) return;
                        permCheckInFlight = true;
                        try {
                            if (cloudDb.isIpBlacklisted(upgradeIp)) {
                                ws.close(4003, 'IP 已被安全策略封禁');
                                vncSock.destroy();
                                return;
                            }
                            const stillAuthed = cloudDb.verifySessionToken(token);
                            if (!stillAuthed) {
                                ws.close(4001, '会话已过期或被踢下线');
                                vncSock.destroy();
                                return;
                            }
                            if (!cloudDb.isAdmin(stillAuthed.user)) {
                                const store = await getVaultStore();
                                const check = store
                                    ? await store.checkUserAccountGrant({
                                        userId: stillAuthed.user.id,
                                        accountId: activeStream.accountId,
                                        requiredPerm: 'launch_cloud'
                                    })
                                    : { allowed: false };
                                if (!check?.allowed) {
                                    ws.close(4003, '管理员已收回此账号访问权限或授权已过期');
                                    vncSock.destroy();
                                    vaultRunner.stopAccountSession(activeStream.accountId, {
                                        reason: check?.reason === 'expired' ? 'grant_expired' : 'grant_revoked'
                                    }).catch(() => {});
                                }
                            }
                        } catch {
                            // Ignore transient errors on periodic check
                        } finally {
                            permCheckInFlight = false;
                        }
                    }, 5000);
                    permCheckTimer.unref?.();

                    const cleanupTimers = () => {
                        clearInterval(permCheckTimer);
                        clearInterval(heartbeatTimer);
                    };

                    vncSock.on('data', (chunk) => {
                        if (ws.readyState !== ws.OPEN) return;
                        if (ws.bufferedAmount > WS_HIGH_WATERMARK && !vncPaused) {
                            vncPaused = true;
                            vncSock.pause();
                        }
                        ws.send(chunk, { binary: true }, () => {
                            if (vncPaused && ws.bufferedAmount < WS_LOW_WATERMARK && !vncSock.destroyed) {
                                vncPaused = false;
                                vncSock.resume();
                            }
                        });
                    });
                    vncSock.on('error', () => {
                        cleanupTimers();
                        try { ws.close(1011, 'VNC backend error'); } catch {}
                    });
                    vncSock.on('close', () => {
                        cleanupTimers();
                        try { ws.close(1000, 'VNC session closed'); } catch {}
                    });

                    ws.on('message', (data) => {
                        if (vncSock.destroyed) return;
                        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
                        const ok = vncSock.write(buf);
                        if (!ok && !wsPaused) {
                            wsPaused = true;
                            try { ws.pause?.(); } catch {}
                            vncSock.once('drain', () => {
                                wsPaused = false;
                                if (ws.readyState === ws.OPEN) {
                                    try { ws.resume?.(); } catch {}
                                }
                            });
                        }
                    });
                    ws.on('close', () => {
                        cleanupTimers();
                        if (!vncSock.destroyed) vncSock.destroy();
                    });
                    ws.on('error', () => {
                        cleanupTimers();
                        if (!vncSock.destroyed) vncSock.destroy();
                    });
                });
                return;
            }
            let profileId = '';
            try {
                profileId = decodeURIComponent(match[1]);
            } catch {
                socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
                socket.destroy();
                return;
            }
            const token = extractSessionToken(req);
            const session = cloudDb.verifySessionToken(token);
            if (!session) {
                socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
                socket.destroy();
                return;
            }
            const user = session.user;
            const target = await getProfileMeta(profileId);
            if (!target || !cloudDb.hasProfilePerm(user, target, 'launch')) {
                socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
                socket.destroy();
                return;
            }
            const activeStream = streams.getSession(profileId);
            if (!activeStream) {
                socket.write('HTTP/1.1 409 Conflict\r\n\r\n');
                socket.destroy();
                return;
            }
            if (activeStream.userId !== user.id && !cloudDb.isAdmin(user)) {
                socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
                socket.destroy();
                return;
            }

            wss.handleUpgrade(req, socket, head, (ws) => {
                try { ws._socket?.setNoDelay?.(true); } catch {}
                streams.registerWsClient(profileId, { ws, userId: user.id, sessionId: session.sessionId });

                const vncSock = activeStream.rfbUnixPath
                    ? net.createConnection({ path: activeStream.rfbUnixPath })
                    : net.createConnection({ host: '127.0.0.1', port: activeStream.rfbPort, noDelay: true });
                try { vncSock.setNoDelay?.(true); } catch {}

                let vncPaused = false;
                let wsPaused = false;
                let wsAlive = true;
                let permCheckInFlight = false;

                ws.on('pong', () => {
                    wsAlive = true;
                });

                const heartbeatTimer = setInterval(() => {
                    if (ws.readyState !== ws.OPEN) return;
                    if (!wsAlive) {
                        try { ws.terminate(); } catch {}
                        if (!vncSock.destroyed) vncSock.destroy();
                        return;
                    }
                    wsAlive = false;
                    try { ws.ping(); } catch {}
                }, WS_HEARTBEAT_INTERVAL_MS);
                heartbeatTimer.unref?.();

                // Re-validate auth & permission every 5s locally in SQLite using cached profile metadata (no 5s RPC storm)
                const permCheckTimer = setInterval(async () => {
                    if (permCheckInFlight) return;
                    permCheckInFlight = true;
                    try {
                        if (cloudDb.isIpBlacklisted(upgradeIp)) {
                            ws.close(4003, 'IP 已被安全策略封禁');
                            vncSock.destroy();
                            return;
                        }
                        const stillAuthed = cloudDb.verifySessionToken(token);
                        if (!stillAuthed) {
                            ws.close(4001, '会话已过期或被踢下线');
                            vncSock.destroy();
                            return;
                        }
                        if (!cloudDb.isAdmin(stillAuthed.user)) {
                            const prof = await getProfileMeta(profileId);
                            if (!prof || !cloudDb.hasProfilePerm(stillAuthed.user, prof, 'launch')) {
                                ws.close(4003, '管理员已收回此环境权限');
                                vncSock.destroy();
                            }
                        }
                    } catch {
                        // Ignore transient errors on periodic check
                    } finally {
                        permCheckInFlight = false;
                    }
                }, 5000);
                permCheckTimer.unref?.();

                const cleanupTimers = () => {
                    clearInterval(permCheckTimer);
                    clearInterval(heartbeatTimer);
                };

                vncSock.on('data', (chunk) => {
                    if (ws.readyState !== ws.OPEN) return;
                    if (ws.bufferedAmount > WS_HIGH_WATERMARK && !vncPaused) {
                        vncPaused = true;
                        vncSock.pause();
                    }
                    ws.send(chunk, { binary: true }, () => {
                        if (vncPaused && ws.bufferedAmount < WS_LOW_WATERMARK && !vncSock.destroyed) {
                            vncPaused = false;
                            vncSock.resume();
                        }
                    });
                });
                vncSock.on('error', () => {
                    cleanupTimers();
                    try { ws.close(1011, 'VNC backend error'); } catch {}
                });
                vncSock.on('close', () => {
                    cleanupTimers();
                    try { ws.close(1000, 'VNC session closed'); } catch {}
                });

                ws.on('message', (data) => {
                    if (vncSock.destroyed) return;
                    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
                    const ok = vncSock.write(buf);
                    if (!ok && !wsPaused) {
                        wsPaused = true;
                        try { ws.pause?.(); } catch {}
                        vncSock.once('drain', () => {
                            wsPaused = false;
                            if (ws.readyState === ws.OPEN) {
                                try { ws.resume?.(); } catch {}
                            }
                        });
                    }
                });
                ws.on('close', () => {
                    cleanupTimers();
                    if (!vncSock.destroyed) vncSock.destroy();
                });
                ws.on('error', () => {
                    cleanupTimers();
                    if (!vncSock.destroyed) vncSock.destroy();
                });
            });
        } catch {
            try {
                socket.write('HTTP/1.1 500 Internal Server Error\r\n\r\n');
                socket.destroy();
            } catch {}
        }
    });

    async function close() {
        isClosingGateway = true;
        clearInterval(maintenanceTimer);
        if (inFlightAntigravityRefreshes.size > 0) {
            await Promise.allSettled([...inFlightAntigravityRefreshes.values()]);
        }
        if (cloudBaasSessions && typeof cloudBaasSessions.close === 'function') {
            await cloudBaasSessions.close();
        }
        await streams.shutdownAll();
        if (vaultRunnerInstance && typeof vaultRunnerInstance.shutdownAll === 'function') {
            await vaultRunnerInstance.shutdownAll();
        }
        try { server.closeIdleConnections?.(); } catch {}
        try { server.closeAllConnections?.(); } catch {}
        await new Promise((resolve) => server.close(() => resolve()));
        if (updateServer) {
            try { updateServer.closeIdleConnections?.(); } catch {}
            try { updateServer.closeAllConnections?.(); } catch {}
            await new Promise((resolve) => {
                if (!updateServer.listening) {
                    resolve();
                    return;
                }
                updateServer.close(() => resolve());
            });
        }
        if (vaultInitPromise) {
            try { await vaultInitPromise; } catch {}
        }
        if (ownedVaultDb && typeof ownedVaultDb.close === 'function') {
            try { await ownedVaultDb.close(); } catch {}
            ownedVaultDb = null;
        }
        cloudDb.close();
    }

    return {
        server,
        updateServer,
        wss,
        cloudDb,
        streams,
        vaultStreamRunner: vaultRunnerInstance,
        updater,
        telemetryDuplex,
        boot,
        product: gatewayProductId,
        mode: gatewayMode,
        executionPolicy: gatewayExecutionPolicy,
        allowRawSecretReveal: effectiveAllowRawSecretReveal,
        cloudBaasSessions,
        registerCloudPlugin,
        getLoadedPlugins: () => [...loadedPluginsMap.values()].map((p) => p.id),
        ensureCloudPluginsReady,
        close
    };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
    let envVault = null;
    if (hasAccountVaultEnvConfig()) {
        envVault = await initAccountVaultFromEnv();
    }
    const enableKnockFreeUpdatePort = Number.isInteger(UPDATE_LISTEN_PORT)
        && UPDATE_LISTEN_PORT > 0
        && UPDATE_LISTEN_PORT <= 65535
        && UPDATE_LISTEN_PORT !== LISTEN_PORT;
    const gateway = createCloudGateway({
        accountVaultStore: envVault?.store || null,
        enableUpdateServer: enableKnockFreeUpdatePort
    });
    gateway.server.listen(LISTEN_PORT, LISTEN_HOST, () => {
        const proto = (TLS_CERT_PATH && TLS_KEY_PATH && fs.existsSync(TLS_CERT_PATH) && fs.existsSync(TLS_KEY_PATH)) ? 'https' : 'http';
        console.log(`[Camoufox Cloud Gateway] Listening on ${proto}://${LISTEN_HOST}:${LISTEN_PORT}`);
        console.log(`[Camoufox Cloud Gateway] Backend: ${BACKEND_URL} | Direct Egress Disabled: ${DISABLE_DIRECT_EGRESS}`);
        if (envVault) {
            console.log('[Camoufox Cloud Gateway] Account Vault: enabled (PostgreSQL)');
        }
        if (gateway.boot.created) {
            console.log(`[Camoufox Cloud Gateway] Initialized owner account "${gateway.boot.user.username}" (credentials saved to ${CREDENTIALS_FILE} with 0600 permissions)`);
        }
    });
    if (gateway.updateServer && enableKnockFreeUpdatePort) {
        gateway.updateServer.listen(UPDATE_LISTEN_PORT, LISTEN_HOST, () => {
            const proto = (TLS_CERT_PATH && TLS_KEY_PATH && fs.existsSync(TLS_CERT_PATH) && fs.existsSync(TLS_KEY_PATH)) ? 'https' : 'http';
            console.log(`[Camoufox Cloud Gateway] Knock-free Auth Update Server listening on ${proto}://${LISTEN_HOST}:${UPDATE_LISTEN_PORT}`);
        });
    }

    const shutdown = async () => {
        console.log('[Camoufox Cloud Gateway] Shutting down...');
        await gateway.close();
        if (envVault?.db && typeof envVault.db.close === 'function') {
            try { await envVault.db.close(); } catch {}
        }
        process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
}
