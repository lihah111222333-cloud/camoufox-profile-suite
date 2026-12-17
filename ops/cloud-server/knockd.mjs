#!/usr/bin/env node
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const DEFAULT_CONFIG_PATH = path.join(__dirname, 'data', 'knock-config.json');
export const DEFAULT_WINDOW_MS = 30_000;
export const DEFAULT_CLOCK_SKEW_MS = 60_000;
export const MIN_CLOCK_SKEW_MS = 500;
export const MAX_CLOCK_SKEW_MS = 300_000;
export const DEFAULT_ALLOW_TTL_SEC = 3600;
export const MIN_ALLOW_TTL_SEC = 5;
export const MAX_ALLOW_TTL_SEC = 86400;
export const DEFAULT_TARGET_PORT = 8443;
export const DEFAULT_NFT_TABLE = 'inet tp5_guard';
export const DEFAULT_NFT_SET4 = 'knock_allow4';
export const DEFAULT_NFT_SET6 = 'knock_allow6';
export const DEFAULT_NFT_BLOCK_SET4 = 'ip_block4';
export const DEFAULT_NFT_BLOCK_SET6 = 'ip_block6';
export const MAX_PACKET_BYTES = 256;
export const MAX_NONCE_CACHE = 10_000;
export const MAX_TRACKED_IPS = 5_000;
export const DEFAULT_MAX_PACKETS_PER_WINDOW = 60;
export const DEFAULT_ROTATION_GRACE_MS = 72 * 60 * 60 * 1000;
const REJECT_LOG_COOLDOWN_MS = 5_000;

const NFT_TABLE_RE = /^(inet|ip|ip6)\s+([a-zA-Z_][a-zA-Z0-9_-]{0,63})$/;
const NFT_SET_RE = /^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$/;
const NONCE_HEX_RE = /^[0-9a-f]{16}$/;
const HMAC_HEX_RE = /^[0-9a-f]{64}$/;
const STEP_RE = /^[123]$/;
const TIMESTAMP_RE = /^\d{10,16}$/;
const SAFE_IP_CHARS_RE = /^[0-9a-fA-F:.]+$/;

function clampInt(value, fallback, min, max) {
    const num = Number(value);
    if (!Number.isFinite(num)) return fallback;
    const rounded = Math.trunc(num);
    if (rounded < min) return min;
    if (rounded > max) return max;
    return rounded;
}

/**
 * Normalize and strictly validate an IPv4 or IPv6 address.
 * Canonicalizes IPv6 to RFC 5952 lowercase compressed form and unwraps all
 * IPv4-mapped IPv6 addresses (both dotted ::ffff:a.b.c.d and hex ::ffff:xxxx:yyyy -> a.b.c.d).
 * Returns { ip, family: 4 | 6 } or null if invalid.
 */
export function normalizeAndValidateIp(rawIp) {
    if (typeof rawIp !== 'string') return null;
    let trimmed = rawIp.trim();
    if (!trimmed || trimmed.length > 64) return null;
    const zoneIdx = trimmed.indexOf('%');
    if (zoneIdx >= 0) {
        if (zoneIdx === 0) return null;
        const zone = trimmed.slice(zoneIdx + 1);
        if (!/^[A-Za-z0-9._-]{1,32}$/.test(zone)) return null;
        trimmed = trimmed.slice(0, zoneIdx);
    }
    if (!trimmed || trimmed.length > 45) return null;
    if (!SAFE_IP_CHARS_RE.test(trimmed)) return null;

    const rawFamily = net.isIP(trimmed);
    if (rawFamily === 4) {
        return { ip: trimmed, family: 4 };
    }
    if (rawFamily !== 6) return null;

    let canonical6 = '';
    try {
        const host = new URL(`http://[${trimmed}]/`).hostname;
        if (!host.startsWith('[') || !host.endsWith(']')) return null;
        canonical6 = host.slice(1, -1).toLowerCase();
    } catch {
        return null;
    }
    if (!canonical6 || !SAFE_IP_CHARS_RE.test(canonical6) || net.isIP(canonical6) !== 6) {
        return null;
    }

    const mappedHexMatch = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(canonical6);
    if (mappedHexMatch) {
        const hi = Number.parseInt(mappedHexMatch[1], 16);
        const lo = Number.parseInt(mappedHexMatch[2], 16);
        const mappedV4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        if (net.isIPv4(mappedV4)) {
            return { ip: mappedV4, family: 4 };
        }
    }
    if (canonical6.startsWith('::ffff:')) {
        const mappedTail = canonical6.slice(7);
        if (net.isIPv4(mappedTail)) {
            return { ip: mappedTail, family: 4 };
        }
    }

    return { ip: canonical6, family: 6 };
}

export function validateNftIdentifiers({
    nftTable,
    nftSet4,
    nftSet6,
    nftBlockSet4 = DEFAULT_NFT_BLOCK_SET4,
    nftBlockSet6 = DEFAULT_NFT_BLOCK_SET6
}) {
    const tableMatch = typeof nftTable === 'string' ? NFT_TABLE_RE.exec(nftTable.trim()) : null;
    if (!tableMatch) {
        throw new Error(`Invalid nftTable identifier: ${String(nftTable)}`);
    }
    if (typeof nftSet4 !== 'string' || !NFT_SET_RE.test(nftSet4)) {
        throw new Error(`Invalid nftSet4 identifier: ${String(nftSet4)}`);
    }
    if (typeof nftSet6 !== 'string' || !NFT_SET_RE.test(nftSet6)) {
        throw new Error(`Invalid nftSet6 identifier: ${String(nftSet6)}`);
    }
    if (typeof nftBlockSet4 !== 'string' || !NFT_SET_RE.test(nftBlockSet4)) {
        throw new Error(`Invalid nftBlockSet4 identifier: ${String(nftBlockSet4)}`);
    }
    if (typeof nftBlockSet6 !== 'string' || !NFT_SET_RE.test(nftBlockSet6)) {
        throw new Error(`Invalid nftBlockSet6 identifier: ${String(nftBlockSet6)}`);
    }
    return {
        nftFamily: tableMatch[1],
        nftTableName: tableMatch[2],
        nftTable: `${tableMatch[1]} ${tableMatch[2]}`,
        nftSet4,
        nftSet6,
        nftBlockSet4,
        nftBlockSet6
    };
}

export function generateRandomPorts(count = 3, minPort = 30000, maxPort = 60000) {
    const n = Number(count);
    const lo = Number(minPort);
    const hi = Number(maxPort);
    if (!Number.isInteger(n) || n < 1 || n > 64) {
        throw new Error(`Invalid port count: ${String(count)}`);
    }
    if (!Number.isInteger(lo) || !Number.isInteger(hi) || lo < 1 || hi > 65535 || hi - lo + 1 < n) {
        throw new Error(`Invalid knock port range [${String(minPort)}..${String(maxPort)}] for ${n} distinct ports`);
    }
    const chosen = new Set();
    while (chosen.size < n) {
        chosen.add(crypto.randomInt(lo, hi + 1));
    }
    return Array.from(chosen);
}

export function validatePorts(ports, { allowEphemeralZero = false } = {}) {
    if (!Array.isArray(ports) || ports.length !== 3) {
        throw new Error('Knock config requires exactly 3 UDP ports');
    }
    const parsed = ports.map((p) => Number(p));
    const nonZeroSeen = new Set();
    for (const p of parsed) {
        if (!Number.isInteger(p)) {
            throw new Error(`Invalid UDP port: ${String(p)}`);
        }
        if (p === 0) {
            if (!allowEphemeralZero) {
                throw new Error('UDP port 0 is only allowed when ephemeral binding is enabled');
            }
            continue;
        }
        if (p < 1 || p > 65535) {
            throw new Error(`UDP port out of range (1..65535): ${p}`);
        }
        if (nonZeroSeen.has(p)) {
            throw new Error(`Duplicate UDP knock port: ${p}`);
        }
        nonZeroSeen.add(p);
    }
    return parsed;
}

export function computeKnockHmac(secret, step, port, timestampMs, nonceHex) {
    if (typeof secret !== 'string' || secret.length === 0) {
        throw new Error('Knock secret must be a non-empty string');
    }
    const payload = `v1:${step}:${port}:${timestampMs}:${nonceHex}`;
    return crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

export function buildKnockPacket({ step, port, secret, timestampMs = Date.now(), nonce = crypto.randomBytes(8).toString('hex') }) {
    const stepNum = Number(step);
    if (!Number.isInteger(stepNum) || stepNum < 1 || stepNum > 3) {
        throw new Error(`Invalid knock step: ${String(step)}`);
    }
    const portNum = Number(port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        throw new Error(`Invalid knock port: ${String(port)}`);
    }
    const tsNum = Math.trunc(Number(timestampMs));
    if (!Number.isFinite(tsNum) || !TIMESTAMP_RE.test(String(tsNum))) {
        throw new Error(`Invalid knock timestamp: ${String(timestampMs)}`);
    }
    if (typeof nonce !== 'string' || !NONCE_HEX_RE.test(nonce)) {
        throw new Error('Knock nonce must be 16 lowercase hex characters');
    }
    const hmacHex = computeKnockHmac(secret, stepNum, portNum, tsNum, nonce);
    return `v1:${stepNum}:${tsNum}:${nonce}:${hmacHex}`;
}

export function parseAndVerifyKnockPacket(rawBufferOrString, { secret, expectedPort }) {
    const buf = Buffer.isBuffer(rawBufferOrString)
        ? rawBufferOrString
        : Buffer.from(String(rawBufferOrString), 'utf8');

    if (buf.length === 0 || buf.length > MAX_PACKET_BYTES) {
        return { ok: false, reason: 'size' };
    }

    const text = buf.toString('utf8').trim();
    const parts = text.split(':');
    if (parts.length !== 5) {
        return { ok: false, reason: 'format' };
    }

    const [version, stepStr, tsStr, nonceHex, hmacHex] = parts;
    if (version !== 'v1') return { ok: false, reason: 'version' };
    if (!STEP_RE.test(stepStr)) return { ok: false, reason: 'step' };
    if (!TIMESTAMP_RE.test(tsStr)) return { ok: false, reason: 'timestamp' };
    if (!NONCE_HEX_RE.test(nonceHex)) return { ok: false, reason: 'nonce' };
    if (!HMAC_HEX_RE.test(hmacHex)) return { ok: false, reason: 'hmac_format' };

    const step = Number(stepStr);
    const timestampMs = Number(tsStr);
    if (!Number.isSafeInteger(timestampMs)) {
        return { ok: false, reason: 'timestamp' };
    }

    const expectedHex = computeKnockHmac(secret, step, expectedPort, timestampMs, nonceHex);
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    const actualBuf = Buffer.from(hmacHex, 'hex');
    if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
        return { ok: false, reason: 'hmac' };
    }

    return {
        ok: true,
        version,
        step,
        timestampMs,
        nonce: nonceHex
    };
}

/**
 * A previous knock generation kept alive during the rotation grace window.
 * Old clients keep knocking on the previous ports with the previous secret
 * until `expiresAt`, so rotating never locks out installed apps immediately.
 */
export function normalizePreviousKnockGeneration(previous, { currentPorts } = {}) {
    if (!previous || typeof previous !== 'object') return null;
    try {
        const ports = validatePorts(previous.ports, { allowEphemeralZero: false });
        const secret = String(previous.secret || '');
        const expiresAt = Number(previous.expiresAt);
        if (!secret || secret.length < 32) return null;
        if (!Number.isFinite(expiresAt) || expiresAt <= 0) return null;
        if (Array.isArray(currentPorts)) {
            const currentSet = new Set(currentPorts.map((p) => Number(p)));
            if (ports.some((p) => currentSet.has(p))) return null;
        }
        return { ports, secret, expiresAt };
    } catch {
        return null;
    }
}

export function loadOrCreateKnockConfig(configPath = process.env.CLOUD_KNOCK_CONFIG || DEFAULT_CONFIG_PATH, overrides = {}) {
    const resolvedPath = path.resolve(configPath);
    let existing = null;
    let created = false;

    if (fs.existsSync(resolvedPath)) {
        const raw = fs.readFileSync(resolvedPath, 'utf8');
        existing = JSON.parse(raw);
    } else {
        created = true;
        existing = {
            ports: generateRandomPorts(3, 30000, 60000),
            secret: crypto.randomBytes(32).toString('hex'),
            windowMs: clampInt(process.env.KNOCK_WINDOW_MS, DEFAULT_WINDOW_MS, 500, 60_000),
            clockSkewMs: clampInt(process.env.KNOCK_CLOCK_SKEW_MS, DEFAULT_CLOCK_SKEW_MS, MIN_CLOCK_SKEW_MS, MAX_CLOCK_SKEW_MS),
            allowTtlSec: clampInt(process.env.KNOCK_ALLOW_TTL_SEC, DEFAULT_ALLOW_TTL_SEC, MIN_ALLOW_TTL_SEC, MAX_ALLOW_TTL_SEC),
            targetPort: clampInt(process.env.CLOUD_PORT, DEFAULT_TARGET_PORT, 1, 65535),
            nftTable: DEFAULT_NFT_TABLE,
            nftSet4: DEFAULT_NFT_SET4,
            nftSet6: DEFAULT_NFT_SET6,
            nftBlockSet4: DEFAULT_NFT_BLOCK_SET4,
            nftBlockSet6: DEFAULT_NFT_BLOCK_SET6
        };
    }

    const merged = {
        ports: validatePorts(overrides.ports ?? existing.ports, { allowEphemeralZero: false }),
        secret: String(overrides.secret ?? existing.secret ?? ''),
        windowMs: clampInt(overrides.windowMs ?? existing.windowMs ?? process.env.KNOCK_WINDOW_MS, DEFAULT_WINDOW_MS, 50, 60_000),
        clockSkewMs: clampInt(
            overrides.clockSkewMs ?? existing.clockSkewMs ?? process.env.KNOCK_CLOCK_SKEW_MS,
            DEFAULT_CLOCK_SKEW_MS,
            MIN_CLOCK_SKEW_MS,
            MAX_CLOCK_SKEW_MS
        ),
        allowTtlSec: clampInt(overrides.allowTtlSec ?? existing.allowTtlSec ?? process.env.KNOCK_ALLOW_TTL_SEC, DEFAULT_ALLOW_TTL_SEC, MIN_ALLOW_TTL_SEC, MAX_ALLOW_TTL_SEC),
        targetPort: clampInt(overrides.targetPort ?? existing.targetPort ?? process.env.CLOUD_PORT, DEFAULT_TARGET_PORT, 1, 65535),
        nftTable: String(overrides.nftTable ?? existing.nftTable ?? DEFAULT_NFT_TABLE),
        nftSet4: String(overrides.nftSet4 ?? existing.nftSet4 ?? DEFAULT_NFT_SET4),
        nftSet6: String(overrides.nftSet6 ?? existing.nftSet6 ?? DEFAULT_NFT_SET6),
        nftBlockSet4: String(overrides.nftBlockSet4 ?? existing.nftBlockSet4 ?? DEFAULT_NFT_BLOCK_SET4),
        nftBlockSet6: String(overrides.nftBlockSet6 ?? existing.nftBlockSet6 ?? DEFAULT_NFT_BLOCK_SET6),
        previous: normalizePreviousKnockGeneration(existing.previous, { currentPorts: overrides.ports ?? existing.ports })
    };

    if (!merged.secret || merged.secret.length < 32) {
        throw new Error('Knock secret must be at least 32 characters (64 hex chars recommended)');
    }
    const nft = validateNftIdentifiers(merged);
    merged.nftTable = nft.nftTable;

    if (created) {
        const dir = path.dirname(resolvedPath);
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        const tmpPath = `${resolvedPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
        fs.writeFileSync(tmpPath, `${JSON.stringify(merged, null, 2)}\n`, { mode: 0o600 });
        fs.chmodSync(tmpPath, 0o600);
        fs.renameSync(tmpPath, resolvedPath);
        fs.chmodSync(resolvedPath, 0o600);
    }

    return { config: merged, configPath: resolvedPath, created };
}

export function rotateKnockConfig(configPath = process.env.CLOUD_KNOCK_CONFIG || DEFAULT_CONFIG_PATH, {
    minPort = 30000,
    maxPort = 60000,
    graceMs = DEFAULT_ROTATION_GRACE_MS,
    nowMs = Date.now()
} = {}) {
    let nextPorts = generateRandomPorts(3, minPort, maxPort);
    const { config: current, configPath: resolvedPath } = loadOrCreateKnockConfig(configPath);
    const oldPortSet = new Set(current.ports || []);
    let guard = 0;
    while (nextPorts.some((p) => oldPortSet.has(p)) && guard < 20) {
        nextPorts = generateRandomPorts(3, minPort, maxPort);
        guard += 1;
    }
    const grace = Math.trunc(Number(graceMs));
    const previous = Number.isFinite(grace) && grace > 0
        ? { ports: [...current.ports], secret: current.secret, expiresAt: nowMs + grace }
        : null;
    const nextConfig = {
        ...current,
        ports: nextPorts,
        secret: crypto.randomBytes(32).toString('hex'),
        previous
    };
    const dir = path.dirname(resolvedPath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${resolvedPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(nextConfig, null, 2)}\n`, { mode: 0o600 });
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, resolvedPath);
    fs.chmodSync(resolvedPath, 0o600);
    return {
        previousPorts: current.ports,
        previousExpiresAt: previous ? previous.expiresAt : null,
        config: nextConfig,
        configPath: resolvedPath
    };
}

export async function applyNftIpBlock({
    ip: rawIp,
    action = 'ban',
    config,
    execFileFn = execFileAsync
}) {
    const parsed = normalizeAndValidateIp(rawIp);
    if (!parsed) {
        throw new Error(`Invalid IP address: ${String(rawIp)}`);
    }
    const lowerIp = parsed.ip.toLowerCase();
    if (lowerIp === '127.0.0.1' || lowerIp === '::1' || lowerIp.startsWith('127.')) {
        throw new Error(`Refusing to block loopback IP: ${parsed.ip}`);
    }
    const nftIds = validateNftIdentifiers(config || {
        nftTable: DEFAULT_NFT_TABLE,
        nftSet4: DEFAULT_NFT_SET4,
        nftSet6: DEFAULT_NFT_SET6,
        nftBlockSet4: DEFAULT_NFT_BLOCK_SET4,
        nftBlockSet6: DEFAULT_NFT_BLOCK_SET6
    });
    const allowSet = parsed.family === 4 ? nftIds.nftSet4 : nftIds.nftSet6;
    const blockSet = parsed.family === 4 ? nftIds.nftBlockSet4 : nftIds.nftBlockSet6;

    if (action === 'unban') {
        let removedFromBlock = false;
        try {
            await execFileFn('nft', [
                'delete', 'element', nftIds.nftFamily, nftIds.nftTableName, blockSet, `{ ${parsed.ip} }`
            ]);
            removedFromBlock = true;
        } catch {
            // Element or set may not exist
        }
        return { ip: parsed.ip, family: parsed.family, removedFromBlock };
    }

    let evictedFromAllow = false;
    try {
        await execFileFn('nft', [
            'delete', 'element', nftIds.nftFamily, nftIds.nftTableName, allowSet, `{ ${parsed.ip} }`
        ]);
        evictedFromAllow = true;
    } catch {
        // Not currently in knock_allow
    }

    let addedToBlock = false;
    try {
        await execFileFn('nft', [
            'add', 'element', nftIds.nftFamily, nftIds.nftTableName, blockSet, `{ ${parsed.ip} }`
        ]);
        addedToBlock = true;
    } catch (err) {
        const detail = `${err?.stderr || ''} ${err?.message || ''}`;
        if (/file exists/i.test(detail)) {
            addedToBlock = true;
        }
    }

    return { ip: parsed.ip, family: parsed.family, evictedFromAllow, addedToBlock };
}

export function encodeKnockToken({ host, ports, secret, url }) {
    if (typeof host !== 'string' || !host.trim()) {
        throw new Error('Token host is required');
    }
    const validPorts = validatePorts(ports, { allowEphemeralZero: false });
    if (typeof secret !== 'string' || secret.length < 16) {
        throw new Error('Token secret is required');
    }
    const payload = {
        host: host.trim(),
        ports: validPorts,
        secret
    };
    if (url) {
        payload.url = String(url).trim();
    }
    return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
}

export function createKnockServer(options = {}) {
    const hasInlineConfig = options.ports !== undefined || options.secret !== undefined;
    let baseConfig;
    let resolvedConfigPath = null;

    if (hasInlineConfig && !options.configPath) {
        baseConfig = {
            ports: validatePorts(options.ports ?? generateRandomPorts(3, 30000, 60000), { allowEphemeralZero: true }),
            secret: String(options.secret ?? crypto.randomBytes(32).toString('hex')),
            windowMs: clampInt(options.windowMs, DEFAULT_WINDOW_MS, 50, 60_000),
            clockSkewMs: clampInt(
                options.clockSkewMs ?? process.env.KNOCK_CLOCK_SKEW_MS,
                DEFAULT_CLOCK_SKEW_MS,
                MIN_CLOCK_SKEW_MS,
                MAX_CLOCK_SKEW_MS
            ),
            allowTtlSec: clampInt(options.allowTtlSec ?? process.env.KNOCK_ALLOW_TTL_SEC, DEFAULT_ALLOW_TTL_SEC, MIN_ALLOW_TTL_SEC, MAX_ALLOW_TTL_SEC),
            targetPort: clampInt(options.targetPort ?? process.env.CLOUD_PORT, DEFAULT_TARGET_PORT, 1, 65535),
            nftTable: String(options.nftTable ?? DEFAULT_NFT_TABLE),
            nftSet4: String(options.nftSet4 ?? DEFAULT_NFT_SET4),
            nftSet6: String(options.nftSet6 ?? DEFAULT_NFT_SET6),
            nftBlockSet4: String(options.nftBlockSet4 ?? DEFAULT_NFT_BLOCK_SET4),
            nftBlockSet6: String(options.nftBlockSet6 ?? DEFAULT_NFT_BLOCK_SET6)
        };
    } else {
        const loaded = loadOrCreateKnockConfig(options.configPath || process.env.CLOUD_KNOCK_CONFIG || DEFAULT_CONFIG_PATH, {
            ports: options.ports,
            secret: options.secret,
            windowMs: options.windowMs,
            clockSkewMs: options.clockSkewMs,
            allowTtlSec: options.allowTtlSec,
            targetPort: options.targetPort,
            nftTable: options.nftTable,
            nftSet4: options.nftSet4,
            nftSet6: options.nftSet6,
            nftBlockSet4: options.nftBlockSet4,
            nftBlockSet6: options.nftBlockSet6
        });
        baseConfig = loaded.config;
        resolvedConfigPath = loaded.configPath;
    }

    const effectiveClockSkewMs = Math.max(baseConfig.windowMs, baseConfig.clockSkewMs);
    // Keep nonces across the full timestamp validity window so skewed packets cannot be replayed.
    const nonceTtlMs = Math.max(baseConfig.windowMs * 3, effectiveClockSkewMs * 2 + baseConfig.windowMs);

    if (!baseConfig.secret || baseConfig.secret.length < 16) {
        throw new Error('Knock secret must be at least 16 characters');
    }

    const nftIds = validateNftIdentifiers(baseConfig);
    const bindHost = String(options.bindHost || process.env.KNOCK_BIND_HOST || '0.0.0.0');
    const rawProtocol = String(options.protocol || process.env.KNOCK_PROTOCOL || 'both').trim().toLowerCase();
    const protocol = (rawProtocol === 'tcp' || rawProtocol === 'udp' || rawProtocol === 'both') ? rawProtocol : 'both';
    const enableTcp = protocol === 'tcp' || protocol === 'both';
    const enableUdp = protocol === 'udp' || protocol === 'both';
    const tcpIdleTimeoutMs = clampInt(options.tcpIdleTimeoutMs, 2500, 200, 15_000);
    const maxActiveTcp = clampInt(options.maxActiveTcp, 256, 8, 4096);
    const nowFn = typeof options.now === 'function' ? options.now : () => Date.now();
    const maxNonces = clampInt(options.maxNonces, MAX_NONCE_CACHE, 100, 100_000);
    const maxTrackedIps = clampInt(options.maxTrackedIps, MAX_TRACKED_IPS, 10, 100_000);
    const maxPacketsPerWindow = clampInt(options.maxPacketsPerWindow, DEFAULT_MAX_PACKETS_PER_WINDOW, 3, 10_000);
    const execFileFn = typeof options.execFileFn === 'function' ? options.execFileFn : execFileAsync;
    const onAllowIp = typeof options.onAllowIp === 'function' ? options.onAllowIp : null;
    const onRevokeIp = typeof options.onRevokeIp === 'function' ? options.onRevokeIp : null;
    const onEvent = typeof options.onEvent === 'function' ? options.onEvent : null;
    const externalIsIpBlocked = typeof options.isIpBlocked === 'function' ? options.isIpBlocked : null;
    const logger = options.logger ?? null;

    // Active knock generations. The current generation is always accepted; the
    // previous one stays accepted until its grace expiry so that a config
    // rotation never locks out already-installed clients immediately.
    const generations = [{ key: 'current', ports: [...baseConfig.ports], secret: baseConfig.secret, expiresAt: null }];
    if (baseConfig.previous && nowFn() < baseConfig.previous.expiresAt) {
        generations.push({
            key: 'previous',
            ports: [...baseConfig.previous.ports],
            secret: baseConfig.previous.secret,
            expiresAt: baseConfig.previous.expiresAt
        });
    }

    const blockedIps = new Set();
    if (Array.isArray(options.blockedIps)) {
        for (const raw of options.blockedIps) {
            const p = normalizeAndValidateIp(raw);
            if (p) blockedIps.add(p.ip);
        }
    }

    function isIpBlocked(rawIp) {
        const parsed = normalizeAndValidateIp(rawIp);
        if (!parsed) return false;
        if (blockedIps.has(parsed.ip)) return true;
        if (externalIsIpBlocked) {
            try {
                return Boolean(externalIsIpBlocked(parsed.ip));
            } catch {
                return false;
            }
        }
        return false;
    }

    async function blockIp(rawIp, { applyNft = false } = {}) {
        const parsed = normalizeAndValidateIp(rawIp);
        if (!parsed) throw new Error(`Invalid IP address for blockIp: ${String(rawIp)}`);
        blockedIps.add(parsed.ip);
        ipStates.delete(parsed.ip);
        allowedIps.delete(parsed.ip);
        if (applyNft) {
            await applyNftIpBlock({ ip: parsed.ip, action: 'ban', config: baseConfig, execFileFn });
        }
        emitEvent('block', { ip: parsed.ip, family: parsed.family === 4 ? 'ipv4' : 'ipv6' });
        return { ip: parsed.ip, blocked: true };
    }

    async function unblockIp(rawIp, { applyNft = false } = {}) {
        const parsed = normalizeAndValidateIp(rawIp);
        if (!parsed) throw new Error(`Invalid IP address for unblockIp: ${String(rawIp)}`);
        blockedIps.delete(parsed.ip);
        if (applyNft) {
            await applyNftIpBlock({ ip: parsed.ip, action: 'unban', config: baseConfig, execFileFn });
        }
        emitEvent('unblock', { ip: parsed.ip, family: parsed.family === 4 ? 'ipv4' : 'ipv6' });
        return { ip: parsed.ip, blocked: false };
    }

    // Per-IP in-progress knock state: Map<ip, { step, startedAt, lastAt }>
    const ipStates = new Map();
    // Replay protection nonce cache: Map<nonce, expiresAt>
    const seenNonces = new Map();
    // Per-IP packet rate cap: Map<ip, { windowStart, count }>
    const rateBuckets = new Map();
    // Recently allowed IPs: Map<ip, { ip, family, allowedAt, expiresAt, ttlSec }>
    const allowedIps = new Map();
    // Rate-limit local diagnostic reject logs per IP (wire behavior remains 100% silent)
    const rejectLogLastAt = new Map();

    const sockets = [];
    const tcpServers = [];
    const activeTcpSockets = new Set();
    let boundPorts = [...baseConfig.ports];
    let boundMeta = [];
    let sweepTimer = null;
    let running = false;

    function emitEvent(type, details) {
        if (onEvent) {
            try {
                onEvent({ type, ts: nowFn(), ...details });
            } catch {
                // ignore listener errors
            }
        }
    }

    function logInfo(msg) {
        if (logger && typeof logger.info === 'function') {
            logger.info(msg);
        } else if (logger === console) {
            console.log(msg);
        }
    }

    function logError(msg, err) {
        if (logger && typeof logger.error === 'function') {
            logger.error(msg, err);
        } else if (logger === console) {
            console.error(msg, err);
        }
    }

    function logReject(ip, socketIndex, reason, detail = '') {
        if (!logger) return;
        const now = nowFn();
        const lastAt = rejectLogLastAt.get(ip);
        if (lastAt !== undefined && now - lastAt < REJECT_LOG_COOLDOWN_MS) {
            return;
        }
        if (!rejectLogLastAt.has(ip) && rejectLogLastAt.size >= maxTrackedIps) {
            const oldestKey = rejectLogLastAt.keys().next().value;
            if (oldestKey !== undefined) rejectLogLastAt.delete(oldestKey);
        }
        rejectLogLastAt.delete(ip);
        rejectLogLastAt.set(ip, now);
        const suffix = detail ? ` (${detail})` : '';
        logInfo(`[knockd] Rejected ${ip} step=${socketIndex + 1} reason=${reason}${suffix}`);
    }

    function sweepExpired(now = nowFn()) {
        for (const [ip, st] of ipStates) {
            if (now - st.startedAt > baseConfig.windowMs) {
                ipStates.delete(ip);
            }
        }
        for (const [nonce, exp] of seenNonces) {
            if (exp <= now) {
                seenNonces.delete(nonce);
            }
        }
        for (const [ip, bucket] of rateBuckets) {
            if (now - bucket.windowStart > baseConfig.windowMs) {
                rateBuckets.delete(ip);
            }
        }
        for (const [ip, entry] of allowedIps) {
            if (entry.expiresAt <= now) {
                allowedIps.delete(ip);
            }
        }
        for (const [ip, lastAt] of rejectLogLastAt) {
            if (now - lastAt >= REJECT_LOG_COOLDOWN_MS) {
                rejectLogLastAt.delete(ip);
            }
        }
    }

    function checkRateLimit(ip, now) {
        let bucket = rateBuckets.get(ip);
        if (!bucket || now - bucket.windowStart > baseConfig.windowMs) {
            if (!bucket && rateBuckets.size >= maxTrackedIps) {
                sweepExpired(now);
                if (rateBuckets.size >= maxTrackedIps) {
                    const oldestKey = rateBuckets.keys().next().value;
                    if (oldestKey !== undefined) rateBuckets.delete(oldestKey);
                }
            }
            bucket = { windowStart: now, count: 1 };
            rateBuckets.set(ip, bucket);
            return true;
        }
        bucket.count += 1;
        return bucket.count <= maxPacketsPerWindow;
    }

    function recordNonce(nonce, now) {
        if (seenNonces.size >= maxNonces) {
            sweepExpired(now);
            if (seenNonces.size >= maxNonces) {
                const oldestNonce = seenNonces.keys().next().value;
                if (oldestNonce !== undefined) seenNonces.delete(oldestNonce);
            }
        }
        seenNonces.set(nonce, now + nonceTtlMs);
    }

    function setIpState(ip, state, now) {
        if (!ipStates.has(ip) && ipStates.size >= maxTrackedIps) {
            sweepExpired(now);
            if (ipStates.size >= maxTrackedIps) {
                const oldestIp = ipStates.keys().next().value;
                if (oldestIp !== undefined) ipStates.delete(oldestIp);
            }
        }
        // Refresh insertion order
        ipStates.delete(ip);
        ipStates.set(ip, state);
    }

    async function allowIp(rawIp, ttlSec = baseConfig.allowTtlSec, extra = {}) {
        const parsed = normalizeAndValidateIp(rawIp);
        if (!parsed) {
            throw new Error(`Invalid IP address for allowIp: ${String(rawIp)}`);
        }
        const validTtl = Number(ttlSec);
        if (!Number.isInteger(validTtl) || validTtl < MIN_ALLOW_TTL_SEC || validTtl > MAX_ALLOW_TTL_SEC) {
            throw new Error(`Invalid allowTtlSec (${MIN_ALLOW_TTL_SEC}..${MAX_ALLOW_TTL_SEC}): ${String(ttlSec)}`);
        }

        const setName = parsed.family === 4 ? nftIds.nftSet4 : nftIds.nftSet6;
        const transport = extra?.transport === 'tcp' ? 'tcp' : (extra?.transport === 'udp' ? 'udp' : 'manual');
        const meta = {
            family: parsed.family === 4 ? 'ipv4' : 'ipv6',
            setName,
            nftTable: nftIds.nftTable,
            targetPort: baseConfig.targetPort,
            transport
        };

        if (onAllowIp) {
            await onAllowIp(parsed.ip, validTtl, meta);
        } else {
            const addArgs = [
                'add',
                'element',
                nftIds.nftFamily,
                nftIds.nftTableName,
                setName,
                `{ ${parsed.ip} timeout ${validTtl}s }`
            ];
            try {
                await execFileFn('nft', addArgs);
            } catch (err) {
                const detail = `${err?.stderr || ''} ${err?.message || ''}`;
                if (!/file exists/i.test(detail)) {
                    throw err;
                }
                const delArgs = [
                    'delete',
                    'element',
                    nftIds.nftFamily,
                    nftIds.nftTableName,
                    setName,
                    `{ ${parsed.ip} }`
                ];
                try {
                    await execFileFn('nft', delArgs);
                } catch {
                    // Element may have expired between add and delete; proceed to re-add.
                }
                await execFileFn('nft', addArgs);
            }
        }

        const now = nowFn();
        const entry = {
            ip: parsed.ip,
            family: meta.family,
            allowedAt: now,
            expiresAt: now + validTtl * 1000,
            ttlSec: validTtl
        };
        allowedIps.set(parsed.ip, entry);
        emitEvent('allow', { ip: parsed.ip, ttlSec: validTtl, family: meta.family, transport });
        logInfo(`[knockd] Allowed ${parsed.ip} (${meta.family}, ${transport}) on port ${baseConfig.targetPort} for ${validTtl}s`);
        return entry;
    }

    async function revokeIp(rawIp) {
        const parsed = normalizeAndValidateIp(rawIp);
        if (!parsed) {
            throw new Error(`Invalid IP address for revokeIp: ${String(rawIp)}`);
        }

        const setName = parsed.family === 4 ? nftIds.nftSet4 : nftIds.nftSet6;
        const meta = {
            family: parsed.family === 4 ? 'ipv4' : 'ipv6',
            setName,
            nftTable: nftIds.nftTable
        };

        if (onRevokeIp) {
            await onRevokeIp(parsed.ip, meta);
        } else {
            const args = [
                'delete',
                'element',
                nftIds.nftFamily,
                nftIds.nftTableName,
                setName,
                `{ ${parsed.ip} }`
            ];
            await execFileFn('nft', args);
        }

        allowedIps.delete(parsed.ip);
        emitEvent('revoke', { ip: parsed.ip, family: meta.family });
        logInfo(`[knockd] Revoked ${parsed.ip} (${meta.family})`);
        return { ip: parsed.ip, revoked: true };
    }

    function listAllowedIps() {
        const now = nowFn();
        const result = [];
        for (const [ip, entry] of allowedIps) {
            if (entry.expiresAt <= now) {
                allowedIps.delete(ip);
                continue;
            }
            result.push({
                ...entry,
                remainingSec: Math.max(0, Math.ceil((entry.expiresAt - now) / 1000))
            });
        }
        return result;
    }

    function handleDatagram(socketIndex, msg, rinfo) {
        // NEVER send any response bytes under any condition (100% stealth).
        const now = nowFn();
        const transport = rinfo?.transport === 'tcp' ? 'tcp' : 'udp';
        const parsedIp = normalizeAndValidateIp(rinfo?.address);
        if (!parsedIp) return;
        const ip = parsedIp.ip;

        if (isIpBlocked(ip)) {
            ipStates.delete(ip);
            emitEvent('reject', { ip, reason: 'blacklisted', socketIndex, transport });
            logReject(ip, socketIndex, 'blacklisted', transport);
            return;
        }

        if (!checkRateLimit(ip, now)) {
            ipStates.delete(ip);
            emitEvent('reject', { ip, reason: 'rate_limit', socketIndex, transport });
            logReject(ip, socketIndex, 'rate_limit', transport);
            return;
        }

        const meta = boundMeta[socketIndex];
        const gen = meta ? generations[meta.genIndex] : null;
        if (!meta || !gen) {
            emitEvent('reject', { ip, reason: 'unknown_socket', socketIndex, transport });
            return;
        }
        if (gen.expiresAt && now >= gen.expiresAt) {
            ipStates.delete(ip);
            emitEvent('reject', { ip, reason: 'generation_expired', socketIndex, transport, generation: gen.key });
            logReject(ip, socketIndex, 'generation_expired', transport);
            return;
        }
        const expectedPort = meta.port;
        const expectedStep = meta.step + 1;
        const verified = parseAndVerifyKnockPacket(msg, {
            secret: gen.secret,
            expectedPort
        });

        if (!verified.ok) {
            ipStates.delete(ip);
            emitEvent('reject', { ip, reason: verified.reason, socketIndex, transport });
            logReject(ip, socketIndex, verified.reason, transport);
            return;
        }

        // Timestamp skew check (±clockSkewMs, decoupled from 5s sequence windowMs)
        const skewMs = now - verified.timestampMs;
        if (Math.abs(skewMs) > effectiveClockSkewMs) {
            ipStates.delete(ip);
            emitEvent('reject', { ip, reason: 'timestamp_skew', socketIndex, skewMs, transport });
            logReject(ip, socketIndex, 'timestamp_skew', `${transport} skew=${skewMs}ms limit=±${effectiveClockSkewMs}ms`);
            return;
        }

        // Replay cache check (only after HMAC verification so attackers cannot pollute cache)
        const cachedExp = seenNonces.get(verified.nonce);
        if (cachedExp !== undefined && cachedExp > now) {
            ipStates.delete(ip);
            emitEvent('reject', { ip, reason: 'replay', socketIndex, transport });
            logReject(ip, socketIndex, 'replay', transport);
            return;
        }
        recordNonce(verified.nonce, now);

        // Port/step binding check
        if (verified.step !== expectedStep) {
            ipStates.delete(ip);
            emitEvent('reject', { ip, reason: 'wrong_step_for_port', socketIndex, transport });
            logReject(ip, socketIndex, 'wrong_step_for_port', `${transport} got=${verified.step} expected=${expectedStep}`);
            return;
        }

        let current = ipStates.get(ip);
        if (current && current.gen !== gen.key) {
            // Steps must stay inside one generation (current vs grace-previous).
            ipStates.delete(ip);
            current = undefined;
        }
        if (current && now - current.startedAt > baseConfig.windowMs) {
            ipStates.delete(ip);
            current = undefined;
            if (expectedStep !== 1) {
                emitEvent('reject', { ip, reason: 'window_expired', socketIndex, transport });
                logReject(ip, socketIndex, 'window_expired', transport);
                return;
            }
        }

        if (expectedStep === 1) {
            setIpState(ip, { gen: gen.key, step: 1, startedAt: now, lastAt: now }, now);
            emitEvent('step', { ip, step: 1, transport, generation: gen.key });
            return;
        }

        if (expectedStep === 2) {
            if (!current || current.step !== 1 || now - current.startedAt > baseConfig.windowMs) {
                ipStates.delete(ip);
                emitEvent('reject', { ip, reason: 'out_of_order', socketIndex, transport });
                logReject(ip, socketIndex, 'out_of_order', transport);
                return;
            }
            setIpState(ip, { gen: gen.key, step: 2, startedAt: current.startedAt, lastAt: now }, now);
            emitEvent('step', { ip, step: 2, transport, generation: gen.key });
            return;
        }

        if (expectedStep === 3) {
            if (!current || current.step !== 2 || now - current.startedAt > baseConfig.windowMs) {
                ipStates.delete(ip);
                emitEvent('reject', { ip, reason: 'out_of_order', socketIndex, transport });
                logReject(ip, socketIndex, 'out_of_order', transport);
                return;
            }
            // Completed 3-step sequence within strict windowMs!
            ipStates.delete(ip);
            emitEvent('step', { ip, step: 3, transport, generation: gen.key });
            Promise.resolve()
                .then(() => allowIp(ip, baseConfig.allowTtlSec, { transport }))
                .catch((err) => {
                    emitEvent('allow_error', { ip, error: err?.message || String(err), transport });
                    logError(`[knockd] Failed to allow IP ${ip}:`, err);
                });
        }
    }

    function createSocketForHost() {
        const ipVersion = net.isIP(bindHost);
        if (ipVersion === 6) {
            return dgram.createSocket({ type: 'udp6', ipv6Only: bindHost !== '::' });
        }
        return dgram.createSocket('udp4');
    }

    function bindUdpPort(portToBind) {
        const sock = createSocketForHost();
        return new Promise((resolve, reject) => {
            const onError = (err) => {
                sock.removeListener('listening', onListening);
                try { sock.close(); } catch {}
                reject(err);
            };
            const onListening = () => {
                sock.removeListener('error', onError);
                resolve({ sock, port: sock.address().port });
            };
            sock.once('error', onError);
            sock.once('listening', onListening);
            sock.bind(portToBind, bindHost);
        });
    }

    function bindTcpPort(portToBind) {
        const srv = net.createServer({ allowHalfOpen: true });
        return new Promise((resolve, reject) => {
            const onError = (err) => {
                srv.removeListener('listening', onListening);
                try { srv.close(); } catch {}
                reject(err);
            };
            const onListening = () => {
                srv.removeListener('error', onError);
                resolve({ srv, port: srv.address().port });
            };
            srv.once('error', onError);
            srv.once('listening', onListening);
            const listenOpts = { port: portToBind, host: bindHost };
            if (net.isIP(bindHost) === 6 && bindHost !== '::') {
                listenOpts.ipv6Only = true;
            }
            srv.listen(listenOpts);
        });
    }

    function attachTcpHandler(srv, socketIndex) {
        srv.on('error', (err) => {
            emitEvent('socket_error', { socketIndex, transport: 'tcp', error: err?.message || String(err) });
            logError(`[knockd] TCP socket ${socketIndex} error:`, err);
        });
        srv.on('connection', (conn) => {
            if (activeTcpSockets.size >= maxActiveTcp) {
                conn.destroy();
                return;
            }
            activeTcpSockets.add(conn);
            const remoteAddress = conn.remoteAddress;
            const chunks = [];
            let totalBytes = 0;
            let handled = false;

            const finalize = (rawBuf) => {
                if (handled) return;
                handled = true;
                // Graceful zero-byte FIN so TCP proxies/TUNs flush the knock cleanly back to the client
                try { conn.end(); } catch {}
                const forceClose = setTimeout(() => {
                    try { conn.destroy(); } catch {}
                }, 200);
                if (typeof forceClose.unref === 'function') forceClose.unref();
                handleDatagram(socketIndex, rawBuf, { address: remoteAddress, transport: 'tcp' });
            };

            conn.setTimeout(tcpIdleTimeoutMs, () => {
                if (!handled) {
                    handled = true;
                    conn.destroy();
                }
            });

            conn.on('data', (chunk) => {
                if (handled) return;
                chunks.push(chunk);
                totalBytes += chunk.length;
                if (totalBytes > MAX_PACKET_BYTES + 2) {
                    finalize(Buffer.concat(chunks, totalBytes));
                    return;
                }
                const nlIdx = chunk.indexOf(0x0a);
                if (nlIdx !== -1) {
                    const combined = Buffer.concat(chunks, totalBytes);
                    const fullNl = combined.indexOf(0x0a);
                    const line = fullNl >= 0 ? combined.subarray(0, fullNl) : combined;
                    const trimmed = (line.length > 0 && line[line.length - 1] === 0x0d)
                        ? line.subarray(0, line.length - 1)
                        : line;
                    finalize(trimmed);
                }
            });

            conn.on('end', () => {
                if (handled) return;
                const combined = totalBytes > 0 ? Buffer.concat(chunks, totalBytes) : Buffer.alloc(0);
                finalize(combined);
            });

            conn.on('error', () => {
                handled = true;
                conn.destroy();
            });

            conn.on('close', () => {
                activeTcpSockets.delete(conn);
            });
        });
    }

    async function start() {
        if (running) return server;

        const createdUdp = [];
        const createdTcp = [];
        const closeAllCreated = async () => {
            await Promise.all([
                ...createdUdp.map(
                    (s) =>
                        new Promise((resolve) => {
                            try {
                                s.close(() => resolve());
                            } catch {
                                resolve();
                            }
                        })
                ),
                ...createdTcp.map(
                    (s) =>
                        new Promise((resolve) => {
                            try {
                                s.close(() => resolve());
                            } catch {
                                resolve();
                            }
                        })
                )
            ]);
        };

        try {
            const bindPlan = [];
            for (let g = 0; g < generations.length; g++) {
                for (let step = 0; step < 3; step++) {
                    bindPlan.push({ genIndex: g, step, port: generations[g].ports[step] });
                }
            }
            const actualPorts = [];
            for (let i = 0; i < bindPlan.length; i++) {
                const portToBind = bindPlan[i].port;
                if (enableTcp && enableUdp) {
                    const maxAttempts = portToBind === 0 ? 10 : 1;
                    let bound = null;
                    let lastErr = null;
                    for (let attempt = 0; attempt < maxAttempts; attempt++) {
                        let tcpRes = null;
                        try {
                            tcpRes = await bindTcpPort(portToBind);
                            const udpRes = await bindUdpPort(tcpRes.port);
                            bound = { port: tcpRes.port, tcp: tcpRes.srv, udp: udpRes.sock };
                            break;
                        } catch (err) {
                            lastErr = err;
                            if (tcpRes?.srv) {
                                await new Promise((r) => {
                                    try { tcpRes.srv.close(() => r()); } catch { r(); }
                                });
                            }
                            if (portToBind !== 0 || err?.code !== 'EADDRINUSE') {
                                throw err;
                            }
                        }
                    }
                    if (!bound) throw lastErr || new Error('Failed to bind matched TCP+UDP knock port');
                    createdTcp.push(bound.tcp);
                    createdUdp.push(bound.udp);
                    actualPorts.push(bound.port);
                } else if (enableTcp) {
                    const tcpRes = await bindTcpPort(portToBind);
                    createdTcp.push(tcpRes.srv);
                    actualPorts.push(tcpRes.port);
                } else {
                    const udpRes = await bindUdpPort(portToBind);
                    createdUdp.push(udpRes.sock);
                    actualPorts.push(udpRes.port);
                }
            }

            // Ensure every bound port is distinct (current binds first, grace-previous after)
            if (new Set(actualPorts).size !== actualPorts.length) {
                throw new Error(`Bound knock ports are not distinct: ${actualPorts.join(',')}`);
            }

            boundPorts = actualPorts.slice(0, 3);
            boundMeta = bindPlan.map((plan, i) => ({ genIndex: plan.genIndex, step: plan.step, port: actualPorts[i] }));
            sockets.length = 0;
            for (let i = 0; i < createdUdp.length; i++) {
                const sock = createdUdp[i];
                sockets.push(sock);
                sock.on('error', (err) => {
                    emitEvent('socket_error', { socketIndex: i, transport: 'udp', error: err?.message || String(err) });
                    logError(`[knockd] UDP socket ${i} error:`, err);
                });
                sock.on('message', (msg, rinfo) => {
                    handleDatagram(i, msg, { address: rinfo?.address, transport: 'udp' });
                });
            }

            tcpServers.length = 0;
            for (let i = 0; i < createdTcp.length; i++) {
                const srv = createdTcp[i];
                tcpServers.push(srv);
                attachTcpHandler(srv, i);
            }

            const sweepIntervalMs = Math.max(250, Math.min(baseConfig.windowMs, 15_000));
            sweepTimer = setInterval(() => sweepExpired(), sweepIntervalMs);
            if (typeof sweepTimer.unref === 'function') {
                sweepTimer.unref();
            }

            running = true;
            const protoLabel = enableTcp && enableUdp ? 'TCP+UDP' : (enableTcp ? 'TCP' : 'UDP');
            const previousGen = generations.find((g) => g.key === 'previous');
            const graceLabel = previousGen
                ? ` + grace-previous [${previousGen.ports.join(', ')}] until ${new Date(previousGen.expiresAt).toISOString()}`
                : '';
            logInfo(
                `[knockd] Listening on ${bindHost} ${protoLabel} ports [${boundPorts.join(', ')}]${graceLabel} ` +
                `(window=${baseConfig.windowMs}ms, skew=±${effectiveClockSkewMs}ms, ttl=${baseConfig.allowTtlSec}s, target=${baseConfig.targetPort})`
            );
            return server;
        } catch (err) {
            await closeAllCreated();
            throw err;
        }
    }

    async function stop() {
        if (sweepTimer) {
            clearInterval(sweepTimer);
            sweepTimer = null;
        }
        running = false;
        for (const conn of activeTcpSockets) {
            try { conn.destroy(); } catch {}
        }
        activeTcpSockets.clear();
        const toCloseUdp = sockets.splice(0, sockets.length);
        const toCloseTcp = tcpServers.splice(0, tcpServers.length);
        await Promise.all([
            ...toCloseUdp.map(
                (sock) =>
                    new Promise((resolve) => {
                        try {
                            sock.close(() => resolve());
                        } catch {
                            resolve();
                        }
                    })
            ),
            ...toCloseTcp.map(
                (srv) =>
                    new Promise((resolve) => {
                        try {
                            srv.close(() => resolve());
                        } catch {
                            resolve();
                        }
                    })
            )
        ]);
    }

    const server = {
        start,
        stop,
        close: stop,
        allowIp,
        revokeIp,
        blockIp,
        unblockIp,
        isIpBlocked,
        listAllowedIps,
        sweepExpired,
        get ports() {
            return [...boundPorts];
        },
        get activePorts() {
            return boundMeta.map((m) => m.port);
        },
        get running() {
            return running;
        },
        get configPath() {
            return resolvedConfigPath;
        },
        getConfig() {
            return {
                ...baseConfig,
                ports: [...boundPorts],
                activePorts: boundMeta.map((m) => m.port),
                bindHost,
                protocol
            };
        },
        // Exposed for diagnostics/tests
        _getStats() {
            return {
                trackedIps: ipStates.size,
                cachedNonces: seenNonces.size,
                rateBuckets: rateBuckets.size,
                allowedIps: allowedIps.size
            };
        }
    };

    return server;
}

function parseDaemonArgs(argv) {
    const opts = {
        configPath: process.env.CLOUD_KNOCK_CONFIG || DEFAULT_CONFIG_PATH,
        dbPath: process.env.CLOUD_DB_PATH || path.join(__dirname, 'data', 'cloud-gateway.sqlite'),
        bindHost: process.env.KNOCK_BIND_HOST || '0.0.0.0',
        printToken: false,
        initOnly: false,
        rotate: false,
        graceMs: process.env.KNOCK_ROTATE_GRACE_MS !== undefined
            ? Number(process.env.KNOCK_ROTATE_GRACE_MS)
            : DEFAULT_ROTATION_GRACE_MS,
        banIp: '',
        unbanIp: '',
        host: process.env.KNOCK_PUBLIC_HOST || '',
        url: ''
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--config' && argv[i + 1]) {
            opts.configPath = argv[++i];
        } else if (arg.startsWith('--config=')) {
            opts.configPath = arg.slice('--config='.length);
        } else if (arg === '--db' && argv[i + 1]) {
            opts.dbPath = argv[++i];
        } else if (arg.startsWith('--db=')) {
            opts.dbPath = arg.slice('--db='.length);
        } else if (arg === '--bind' && argv[i + 1]) {
            opts.bindHost = argv[++i];
        } else if (arg.startsWith('--bind=')) {
            opts.bindHost = arg.slice('--bind='.length);
        } else if (arg === '--print-token') {
            opts.printToken = true;
        } else if (arg === '--init-only') {
            opts.initOnly = true;
        } else if (arg === '--rotate') {
            opts.rotate = true;
        } else if (arg === '--grace-ms' && argv[i + 1]) {
            opts.graceMs = Number(argv[++i]);
        } else if (arg.startsWith('--grace-ms=')) {
            opts.graceMs = Number(arg.slice('--grace-ms='.length));
        } else if (arg === '--ban-ip' && argv[i + 1]) {
            opts.banIp = argv[++i];
        } else if (arg.startsWith('--ban-ip=')) {
            opts.banIp = arg.slice('--ban-ip='.length);
        } else if (arg === '--unban-ip' && argv[i + 1]) {
            opts.unbanIp = argv[++i];
        } else if (arg.startsWith('--unban-ip=')) {
            opts.unbanIp = arg.slice('--unban-ip='.length);
        } else if (arg === '--host' && argv[i + 1]) {
            opts.host = argv[++i];
        } else if (arg.startsWith('--host=')) {
            opts.host = arg.slice('--host='.length);
        } else if (arg === '--url' && argv[i + 1]) {
            opts.url = argv[++i];
        } else if (arg.startsWith('--url=')) {
            opts.url = arg.slice('--url='.length);
        }
    }
    return opts;
}

async function runMain() {
    const opts = parseDaemonArgs(process.argv.slice(2));

    if (opts.rotate) {
        const rotated = rotateKnockConfig(opts.configPath, { graceMs: opts.graceMs });
        console.log(
            `[knockd] Rotated knock config at ${rotated.configPath} ` +
            `(previousPorts=[${rotated.previousPorts.join(', ')}] -> newPorts=[${rotated.config.ports.join(', ')}], ` +
            `graceUntil=${rotated.previousExpiresAt ? new Date(rotated.previousExpiresAt).toISOString() : 'disabled'})`
        );
        console.log(
            '[knockd] Restart camoufox-knockd now so the new ports/secret and grace-previous generation take effect; ' +
            'installed apps keep working with the old token until graceUntil, then must switch to the new token. ' +
            'Also add the new ports to camoufox-guard.nft dport lists so they stay rate-limited after grace.'
        );
        if (opts.host) {
            const url = opts.url || `https://${opts.host}:${rotated.config.targetPort}`;
            const token = encodeKnockToken({
                host: opts.host,
                ports: rotated.config.ports,
                secret: rotated.config.secret,
                url
            });
            console.log(token);
        } else {
            console.error(
                '[knockd] --host not provided: the new Knock Token was NOT printed. ' +
                'Run again with --print-token --host <public-ip-or-domain> (or --url) to get the token clients must paste.'
            );
        }
        return;
    }

    const { config, configPath, created } = loadOrCreateKnockConfig(opts.configPath);

    if (opts.banIp) {
        const res = await applyNftIpBlock({ ip: opts.banIp, action: 'ban', config });
        console.log(JSON.stringify({ ok: true, action: 'ban', ...res }));
        return;
    }

    if (opts.unbanIp) {
        const res = await applyNftIpBlock({ ip: opts.unbanIp, action: 'unban', config });
        console.log(JSON.stringify({ ok: true, action: 'unban', ...res }));
        return;
    }

    if (opts.printToken) {
        if (!opts.host) {
            console.error('Error: --print-token requires --host <public-ip-or-domain> (or KNOCK_PUBLIC_HOST)');
            process.exit(1);
        }
        const url = opts.url || `https://${opts.host}:${config.targetPort}`;
        const token = encodeKnockToken({
            host: opts.host,
            ports: config.ports,
            secret: config.secret,
            url
        });
        console.log(token);
        return;
    }

    if (opts.initOnly) {
        console.log(
            `[knockd] Config ${created ? 'created' : 'loaded'} at ${configPath} ` +
            `(ports=[${config.ports.join(', ')}], windowMs=${config.windowMs}, clockSkewMs=${config.clockSkewMs}, allowTtlSec=${config.allowTtlSec}, targetPort=${config.targetPort})`
        );
        return;
    }

    // Optional read-only SQLite blacklist integration so knockd rejects blacklisted IPs & restores nft block sets on boot
    let roDb = null;
    let checkStmt = null;
    const openReadOnlyBlacklistDb = () => {
        if (roDb || !opts.dbPath || !fs.existsSync(opts.dbPath)) return null;
        try {
            roDb = new DatabaseSync(opts.dbPath, { readOnly: true });
            checkStmt = roDb.prepare(`
                SELECT 1 FROM ip_blacklist
                WHERE ip = ? AND (expires_at IS NULL OR expires_at > ?)
                LIMIT 1
            `);
            const activeRows = roDb.prepare(`
                SELECT ip FROM ip_blacklist
                WHERE expires_at IS NULL OR expires_at > ?
            `).all(new Date().toISOString());
            for (const row of activeRows) {
                if (row?.ip) {
                    applyNftIpBlock({ ip: row.ip, action: 'ban', config }).catch(() => {});
                }
            }
            if (activeRows.length > 0) {
                console.log(`[knockd] Restored ${activeRows.length} blacklisted IP(s) into nftables block set`);
            }
        } catch {
            roDb = null;
            checkStmt = null;
        }
        return checkStmt;
    };
    openReadOnlyBlacklistDb();

    const server = createKnockServer({
        configPath,
        bindHost: opts.bindHost,
        logger: console,
        isIpBlocked: (candidateIp) => {
            const stmt = checkStmt || openReadOnlyBlacklistDb();
            if (!stmt) return false;
            try {
                return Boolean(stmt.get(candidateIp, new Date().toISOString()));
            } catch {
                return false;
            }
        }
    });

    await server.start();

    let shuttingDown = false;
    const shutdown = async (signal) => {
        if (shuttingDown) return;
        shuttingDown = true;
        console.log(`[knockd] Received ${signal}, stopping...`);
        try {
            await server.stop();
        } finally {
            try { roDb?.close(); } catch {}
            process.exit(0);
        }
    };

    process.on('SIGINT', () => shutdown('SIGINT'));
    process.on('SIGTERM', () => shutdown('SIGTERM'));
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isDirectRun) {
    runMain().catch((err) => {
        console.error('[knockd] Fatal error:', err?.message || err);
        process.exit(1);
    });
}
