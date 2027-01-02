// SPDX-License-Identifier: AGPL-3.0-or-later
// xfrpc-ios (NexusEdge netd) Native Engine + Private Encrypted DNS (nexus-doh + DoT RFC 7858)
// + TCP<->UDP (0xF1/0xF2) Bridge.
// Integrates auto-linked xfrpc-ios `netd` + plugins (tls, dot, router, fwd_local, revhttp)
// and `nexus-doh` (RFC 8484 private encrypted DoH over proxy uplink) with a zero-dependency
// Node.js fallback relay and 0xF1/0xF2 TCP<->UDP bridge.

import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http2 from 'node:http2';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
    ensurePrivateDirectory,
    writePrivateFile
} from '../utils/private-storage.js';
import { ensureStateDirectory } from '../utils/state-paths.js';
import { startLocalProxyRelay } from './proxy-relay.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function fallbackSanitizeTelemetryText(str, maxLen = 400) {
    const clean = String(str ?? '')
        .replace(/[\r\n\t]+/g, ' ')
        .replace(/(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, '[REDACTED]')
        .replace(/((?:password|passwd|pwd|secret|token|cookie|authorization)\s*[:=]\s*)[^\s,;'"&]+/gi, '$1[REDACTED]')
        .replace(/(https?:\/\/|socks5h?:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, '$1[REDACTED]:[REDACTED]@')
        .trim();
    if (!clean) return '';
    return clean.length > maxLen ? clean.slice(0, maxLen) : clean;
}

function fallbackParseNetdLogLine(line) {
    const trimmed = String(line || '').trim();
    if (!trimmed) return null;
    if (/sk5_upstream_fail/i.test(trimmed)) {
        return { category: 'net-anomaly', code: 'sk5_upstream_fail', message: fallbackSanitizeTelemetryText(trimmed, 300) };
    }
    return null;
}

async function loadOptionalBrowserTelemetry() {
    const candidates = [
        path.resolve(__dirname, '..', '..', 'desktop', 'browser-telemetry.mjs'),
        path.resolve(__dirname, '..', 'desktop', 'browser-telemetry.mjs')
    ];
    for (const cand of candidates) {
        if (!fs.existsSync(cand)) continue;
        try {
            const mod = await import(pathToFileURL(cand).href);
            if (typeof mod?.parseNetdLogLine === 'function' && typeof mod?.sanitizeTelemetryText === 'function') {
                return {
                    parseNetdLogLine: mod.parseNetdLogLine,
                    sanitizeTelemetryText: mod.sanitizeTelemetryText
                };
            }
        } catch {
            // Fall through to zero-dependency fallback when running headless without desktop/
        }
    }
    return {
        parseNetdLogLine: fallbackParseNetdLogLine,
        sanitizeTelemetryText: fallbackSanitizeTelemetryText
    };
}

const { parseNetdLogLine, sanitizeTelemetryText } = await loadOptionalBrowserTelemetry();

function resolveVendorNetdDir() {
    const envDir = String(process.env.CAMOUFOX_VENDOR_NETD_DIR || '').trim();
    if (envDir) return path.resolve(envDir);
    const candidates = [
        path.resolve(__dirname, '..', '..', 'desktop', 'vendor', 'netd'),
        path.join(__dirname, 'vendor', 'netd'),
        path.resolve(__dirname, '..', 'desktop', 'vendor', 'netd')
    ];
    for (const cand of candidates) {
        if (fs.existsSync(cand)) return cand;
    }
    return candidates[0];
}

const VENDOR_NETD_DIR = resolveVendorNetdDir();
const NETD_BIN = path.join(VENDOR_NETD_DIR, 'netd');
const NETD_LIB = path.join(VENDOR_NETD_DIR, process.platform === 'darwin' ? 'libnetd.dylib' : 'libnetd.so');
const NEXUS_DOH_BIN = path.join(VENDOR_NETD_DIR, process.platform === 'win32' ? 'nexus-doh.exe' : 'nexus-doh');
const NETD_PLUGINS_DIR = path.join(VENDOR_NETD_DIR, 'plugins');
const XFRPC_LINK_MANIFEST = path.join(VENDOR_NETD_DIR, 'xfrpc-link.json');

const CORE_PLUGIN_NAMES = [
    'libnetd_tls.dylib',
    'libnetd_dot.dylib',
    'libnetd_router.dylib',
    'libnetd_fwd_local.dylib'
];
const OPTIONAL_PLUGIN_NAMES = [
    'libnetd_revhttp.dylib'
];

function readLinkManifest() {
    try {
        return JSON.parse(fs.readFileSync(XFRPC_LINK_MANIFEST, 'utf8'));
    } catch {
        return null;
    }
}

const _pluginPinCache = new Map();
const _binaryCapabilityCache = new Map();

const NETD_CDHASH_PIN_MARKERS = [
    Buffer.from('local plugin cdhash pin mismatch', 'utf8'),
    Buffer.from('local plugin requires 64-hex cdhash pin', 'utf8')
];
const NETD_TLS_BASELINE_MARKER = Buffer.from('baseline_path', 'utf8');

function isMachOBinaryBuffer(buf) {
    if (!Buffer.isBuffer(buf) || buf.length < 4) return false;
    const be = buf.readUInt32BE(0);
    const le = buf.readUInt32LE(0);
    return (
        le === 0xfeedfacf
        || le === 0xfeedface
        || be === 0xfeedfacf
        || be === 0xfeedface
        || be === 0xcafebabe
        || be === 0xcafebabf
    );
}

function isNativeBinaryBuffer(buf) {
    if (isMachOBinaryBuffer(buf)) return true;
    return Buffer.isBuffer(buf)
        && buf.length >= 4
        && buf[0] === 0x7f
        && buf[1] === 0x45
        && buf[2] === 0x4c
        && buf[3] === 0x46;
}

export function detectNetdLocalPluginPinMode(netdBinPath, platform = process.platform) {
    if (platform !== 'darwin') return 'sha256';
    try {
        const st = fs.statSync(netdBinPath);
        if (!st.isFile() || st.size <= 0 || st.size > 32 * 1024 * 1024) return 'cdhash';
        const cacheKey = `pin-mode|${netdBinPath}|${st.size}|${Math.trunc(st.mtimeMs)}`;
        const cached = _binaryCapabilityCache.get(cacheKey);
        if (cached) return cached;
        const buf = fs.readFileSync(netdBinPath);
        let mode = 'cdhash';
        if (isMachOBinaryBuffer(buf)) {
            const supportsCdhash = NETD_CDHASH_PIN_MARKERS.some((marker) => buf.includes(marker));
            mode = supportsCdhash ? 'cdhash' : 'sha256';
        }
        if (_binaryCapabilityCache.size > 64) _binaryCapabilityCache.clear();
        _binaryCapabilityCache.set(cacheKey, mode);
        return mode;
    } catch {
        return 'cdhash';
    }
}

export function detectNetdTlsBaselineSupport(tlsPluginPath) {
    try {
        const st = fs.statSync(tlsPluginPath);
        if (!st.isFile() || st.size <= 0 || st.size > 32 * 1024 * 1024) return true;
        const cacheKey = `tls-baseline|${tlsPluginPath}|${st.size}|${Math.trunc(st.mtimeMs)}`;
        const cached = _binaryCapabilityCache.get(cacheKey);
        if (typeof cached === 'boolean') return cached;
        const buf = fs.readFileSync(tlsPluginPath);
        const supported = isNativeBinaryBuffer(buf)
            ? buf.includes(NETD_TLS_BASELINE_MARKER)
            : true;
        if (_binaryCapabilityCache.size > 64) _binaryCapabilityCache.clear();
        _binaryCapabilityCache.set(cacheKey, supported);
        return supported;
    } catch {
        return true;
    }
}

export function classifyNetdContractMismatch(errOrText, { pinMode = 'cdhash', includeTlsBaseline = true } = {}) {
    const text = typeof errOrText === 'string'
        ? errOrText
        : [errOrText?.netdStderr, errOrText?.message].filter(Boolean).join('\n');
    if (!text) return null;
    if (/\[netd:plugin\]\s*sha256:/i.test(text) && pinMode !== 'sha256') {
        return {
            nextPinMode: 'sha256',
            nextIncludeTlsBaseline: includeTlsBaseline,
            reason: 'legacy-file-sha256-pin'
        };
    }
    if (/local plugin (?:cdhash pin mismatch|requires 64-hex cdhash pin)/i.test(text) && pinMode !== 'cdhash') {
        return {
            nextPinMode: 'cdhash',
            nextIncludeTlsBaseline: includeTlsBaseline,
            reason: 'modern-cdhash-pin'
        };
    }
    if (/(?:invalid_config:[^\s]*baseline_|unknown[^\n]*baseline_)/i.test(text) && includeTlsBaseline) {
        return {
            nextPinMode: pinMode,
            nextIncludeTlsBaseline: false,
            reason: 'legacy-tls-no-baseline'
        };
    }
    if (/(?:missing[^\n]*baseline|baseline_path[^\n]*required|baseline_required)/i.test(text) && !includeTlsBaseline) {
        return {
            nextPinMode: pinMode,
            nextIncludeTlsBaseline: true,
            reason: 'modern-tls-baseline-required'
        };
    }
    return null;
}

export function computeMachOCodeDirectorySha256Hex(buf, arch = process.arch) {
    if (!Buffer.isBuffer(buf) || buf.length < 64) return null;
    let sliceOff = 0;
    let sliceSize = buf.length;
    if (buf.readUInt32BE(0) === 0xcafebabe) {
        const nfat = buf.readUInt32BE(4);
        if (nfat === 0 || nfat > 16 || 8 + nfat * 20 > buf.length) return null;
        const wantCpu = arch === 'arm64' ? 0x0100000c : 0x01000007;
        let found = false;
        for (let i = 0; i < nfat; i += 1) {
            const base = 8 + i * 20;
            const cpu = buf.readUInt32BE(base);
            const off = buf.readUInt32BE(base + 8);
            const sz = buf.readUInt32BE(base + 12);
            if (cpu === wantCpu && off + sz <= buf.length && sz >= 64) {
                sliceOff = off;
                sliceSize = sz;
                found = true;
                break;
            }
        }
        if (!found) return null;
    }
    if (sliceOff + 32 > buf.length || buf.readUInt32LE(sliceOff) !== 0xfeedfacf) {
        return null;
    }
    const ncmds = buf.readUInt32LE(sliceOff + 16);
    const sizeofcmds = buf.readUInt32LE(sliceOff + 20);
    if (32 + sizeofcmds > sliceSize) return null;
    let sigOff = 0;
    let sigSize = 0;
    let cmdOff = sliceOff + 32;
    const cmdEnd = cmdOff + sizeofcmds;
    for (let i = 0; i < ncmds && cmdOff + 8 <= cmdEnd; i += 1) {
        const cmd = buf.readUInt32LE(cmdOff);
        const cmdSize = buf.readUInt32LE(cmdOff + 4);
        if (cmdSize < 8 || cmdOff + cmdSize > cmdEnd) return null;
        if (cmd === 0x1d && cmdSize === 16) {
            sigOff = buf.readUInt32LE(cmdOff + 8);
            sigSize = buf.readUInt32LE(cmdOff + 12);
            break;
        }
        cmdOff += cmdSize;
    }
    if (!sigOff || sigSize < 12 || sigOff + sigSize > sliceSize) return null;
    const sig = buf.subarray(sliceOff + sigOff, sliceOff + sigOff + sigSize);
    if (sig.readUInt32BE(0) !== 0xfade0cc0) return null;
    const sbTotal = sig.readUInt32BE(4);
    const sbCount = sig.readUInt32BE(8);
    if (sbTotal < 12 || sbTotal > sig.length || sbCount === 0 || sbCount > 64 || 12 + sbCount * 8 > sbTotal) {
        return null;
    }
    let bestCd = null;
    let bestHtype = 0;
    let bestPrimary = false;
    for (let i = 0; i < sbCount; i += 1) {
        const idx = 12 + i * 8;
        const slotType = sig.readUInt32BE(idx);
        if (slotType !== 0 && (slotType < 0x1000 || slotType >= 0x1006)) continue;
        const cdOff = sig.readUInt32BE(idx + 4);
        if (cdOff < 12 + sbCount * 8 || cdOff + 44 > sbTotal) return null;
        if (sig.readUInt32BE(cdOff) !== 0xfade0c02) return null;
        const cdLen = sig.readUInt32BE(cdOff + 4);
        if (cdLen < 44 || cdOff + cdLen > sbTotal) return null;
        const htype = sig[cdOff + 37];
        if (htype !== 2 && htype !== 3) continue;
        const primary = slotType === 0;
        if (
            !bestCd
            || (htype === 2 && bestHtype !== 2)
            || (htype === bestHtype && primary && !bestPrimary)
        ) {
            bestCd = sig.subarray(cdOff, cdOff + cdLen);
            bestHtype = htype;
            bestPrimary = primary;
        }
    }
    if (!bestCd) return null;
    return crypto.createHash('sha256').update(bestCd).digest('hex');
}

export function computeNetdLocalPluginPinHex(pluginPath, { mode = 'cdhash' } = {}) {
    try {
        const st = fs.statSync(pluginPath);
        if (!st.isFile() || st.size <= 0) return '0'.repeat(64);
        const normalizedMode = mode === 'sha256' ? 'sha256' : 'cdhash';
        const cacheKey = `${normalizedMode}|${pluginPath}|${st.size}|${Math.trunc(st.mtimeMs)}`;
        const cached = _pluginPinCache.get(cacheKey);
        if (cached) return cached;
        const buf = fs.readFileSync(pluginPath);
        const pin = normalizedMode === 'sha256'
            ? crypto.createHash('sha256').update(buf).digest('hex')
            : (computeMachOCodeDirectorySha256Hex(buf)
                || crypto.createHash('sha256').update(buf).digest('hex'));
        if (_pluginPinCache.size > 128) _pluginPinCache.clear();
        _pluginPinCache.set(cacheKey, pin);
        return pin;
    } catch {
        return '0'.repeat(64);
    }
}

function collectDarwinBinaryDiagnostics(execBinPath, pluginsDirPath = null, extraPaths = []) {
    if (process.platform !== 'darwin') return '';
    const lines = [];
    const runQuick = (cmd, args) => {
        try {
            const res = spawnSync(cmd, args, {
                stdio: ['ignore', 'pipe', 'pipe'],
                encoding: 'utf8',
                timeout: 1500
            });
            const out = [res.stdout, res.stderr].filter(Boolean).join('\n').trim();
            return { status: res.status, out };
        } catch (err) {
            return { status: -1, out: err?.message || String(err) };
        }
    };

    try {
        const inspectPaths = Array.from(new Set(
            [
                execBinPath,
                execBinPath ? path.dirname(execBinPath) : null,
                execBinPath ? path.dirname(path.dirname(execBinPath)) : null,
                pluginsDirPath,
                ...extraPaths
            ].filter((p) => typeof p === 'string' && p.length > 0 && fs.existsSync(p))
        ));
        if (inspectPaths.length > 0) {
            const lsRes = runQuick('/bin/ls', ['-ldO@', ...inspectPaths]);
            if (lsRes.out) lines.push(`[ls -ldO@]\n${lsRes.out.slice(0, 800)}`);
        }
        if (execBinPath && fs.existsSync(execBinPath)) {
            const xattrRes = runQuick('/usr/bin/xattr', ['-l', execBinPath]);
            if (xattrRes.out) lines.push(`[xattr -l]\n${xattrRes.out.slice(0, 400)}`);
            const csRes = runQuick('/usr/bin/codesign', ['-dv', '--verbose=2', execBinPath]);
            if (csRes.out) lines.push(`[codesign status=${csRes.status}]\n${csRes.out.slice(0, 600)}`);
        }
        if (pluginsDirPath && fs.existsSync(pluginsDirPath)) {
            const plugRes = runQuick('/bin/ls', ['-la', pluginsDirPath]);
            if (plugRes.out) lines.push(`[plugins]\n${plugRes.out.slice(0, 500)}`);
        }
    } catch {
        // diagnostics are strictly best-effort
    }
    return lines.length > 0 ? `[darwin-diag]\n${lines.join('\n')}`.slice(0, 2048) : '';
}

function stripDarwinQuarantineAndAcl(targetPath) {
    if (process.platform !== 'darwin' || !targetPath) return;
    try {
        execFileSync('/usr/bin/xattr', ['-d', 'com.apple.quarantine', targetPath], { stdio: 'ignore' });
    } catch {
        // not quarantined or xattr unavailable
    }
    try {
        execFileSync('/bin/chmod', ['-N', targetPath], { stdio: 'ignore' });
    } catch {
        // no extended ACL
    }
}

function resolveDarwinTrustedBaseDir() {
    const uid = typeof process.getuid === 'function' ? process.getuid() : 'user';
    const candidates = [
        path.join('/private/tmp', `camoufox-netd-${uid}`),
        path.join(os.homedir(), 'Library', 'Caches', 'CamoufoxStudio')
    ];
    for (const candidate of candidates) {
        try {
            ensurePrivateDirectory(candidate, { requireOwner: true });
            stripDarwinQuarantineAndAcl(candidate);
            return candidate;
        } catch (err) {
            console.warn(`[netd-bridge] resolveDarwinTrustedBaseDir candidate ${candidate} failed: ${err?.message || err}`);
        }
    }
    return path.join(os.homedir(), 'Library', 'Caches', 'CamoufoxStudio');
}

/**
 * Mirror vendored `netd` + `nexus-doh` + plugins into a private user-owned 0700 directory under
 * `/private/tmp/camoufox-netd-<uid>/netd/` (fallback `~/Library/Caches/CamoufoxStudio/netd/`)
 * so netd's strict `trusted_path.h` ancestor-permission & macOS extended-ACL checks ALWAYS pass —
 * even when Camoufox Studio is launched from `/Applications/Camoufox Studio.app` (group-writable `/Applications`
 * + space in path) or on Macs whose `~` / `~/Library/Caches` carries MDM/Finder ACLs or quarantine xattrs.
 */
function resolveExecutableNetdPaths({ forceRefresh = false, resignAdhoc = false } = {}) {
    if (process.platform !== 'darwin' || !fs.existsSync(NETD_BIN)) {
        return {
            bin: NETD_BIN,
            dohBin: fs.existsSync(NEXUS_DOH_BIN) ? NEXUS_DOH_BIN : null,
            pluginsDir: NETD_PLUGINS_DIR
        };
    }
    try {
        const base = resolveDarwinTrustedBaseDir();
        const dstRoot = path.join(base, 'netd');
        const dstPlugins = path.join(dstRoot, 'plugins');
        ensurePrivateDirectory(dstRoot, { requireOwner: true });
        ensurePrivateDirectory(dstPlugins, { requireOwner: true });
        stripDarwinQuarantineAndAcl(dstRoot);
        stripDarwinQuarantineAndAcl(dstPlugins);

        const copyIfChanged = (src, dst, mode) => {
            const sst = fs.statSync(src);
            let need = Boolean(forceRefresh);
            if (!need) {
                try {
                    const dstStat = fs.statSync(dst);
                    if (dstStat.size !== sst.size || Math.abs(dstStat.mtimeMs - sst.mtimeMs) >= 1000 || (dstStat.mode & 0o022) !== 0) {
                        need = true;
                    }
                } catch {
                    need = true;
                }
            }
            if (need) {
                const tmp = `${dst}.mirror-${process.pid}-${Date.now()}.tmp`;
                fs.copyFileSync(src, tmp);
                fs.chmodSync(tmp, mode);
                stripDarwinQuarantineAndAcl(tmp);
                if (resignAdhoc) {
                    try {
                        execFileSync('/usr/bin/codesign', ['--force', '--sign', '-', tmp], { stdio: 'ignore' });
                    } catch {
                        // best effort
                    }
                }
                fs.renameSync(tmp, dst);
                if (!resignAdhoc) {
                    try {
                        fs.utimesSync(dst, sst.atime, sst.mtime);
                    } catch {
                        // ignore
                    }
                }
            } else {
                stripDarwinQuarantineAndAcl(dst);
            }
        };

        const dstBin = path.join(dstRoot, 'netd');
        copyIfChanged(NETD_BIN, dstBin, 0o755);
        if (fs.existsSync(NETD_LIB)) {
            copyIfChanged(NETD_LIB, path.join(dstRoot, path.basename(NETD_LIB)), 0o755);
        }
        let dstDohBin = null;
        if (fs.existsSync(NEXUS_DOH_BIN)) {
            dstDohBin = path.join(dstRoot, path.basename(NEXUS_DOH_BIN));
            copyIfChanged(NEXUS_DOH_BIN, dstDohBin, 0o755);
        }
        for (const name of [...CORE_PLUGIN_NAMES, ...OPTIONAL_PLUGIN_NAMES]) {
            const s = path.join(NETD_PLUGINS_DIR, name);
            if (fs.existsSync(s)) copyIfChanged(s, path.join(dstPlugins, name), 0o755);
        }
        return { bin: dstBin, dohBin: dstDohBin, pluginsDir: dstPlugins, mirrorError: null };
    } catch (err) {
        const mirrorError = err?.message || String(err);
        console.warn(`[netd-bridge] resolveExecutableNetdPaths mirror failed (${mirrorError}); falling back to vendored path ${NETD_BIN}`);
        return {
            bin: NETD_BIN,
            dohBin: fs.existsSync(NEXUS_DOH_BIN) ? NEXUS_DOH_BIN : null,
            pluginsDir: NETD_PLUGINS_DIR,
            mirrorError
        };
    }
}

export const DNS_DISGUISE_PRESETS = {
    'xfrpc-private-dns': {
        id: 'xfrpc-private-dns',
        label: '自建私有加密 DNS (xfrpc-ios DoH/DoT · 走代理出口)',
        sni: 'localhost',
        // IP-bootstrapped DoH + DoT failover so encrypted DNS never depends on the exit node's plain DNS.
        servers: 'https://1.1.1.1/dns-query,https://8.8.8.8/dns-query,1.0.0.1:853#cloudflare-dns.com,8.8.4.4:853#dns.google',
        mode: 'private-doh-tunnel'
    },
    'dot-private': {
        id: 'dot-private',
        label: '自定义私有加密 DNS (DoT/DoH · 仅用自定义节点)',
        sni: 'private-dns',
        servers: '',
        mode: 'custom-private'
    },
    'dot-cloudflare': {
        id: 'dot-cloudflare',
        label: 'Cloudflare DoT (1.1.1.1:853)',
        sni: 'cloudflare-dns.com',
        servers: '1.1.1.1:853#cloudflare-dns.com,1.0.0.1:853#cloudflare-dns.com',
        mode: 'dot'
    },
    'dot-google': {
        id: 'dot-google',
        label: 'Google DoT (8.8.8.8:853)',
        sni: 'dns.google',
        servers: '8.8.8.8:853#dns.google,8.8.4.4:853#dns.google',
        mode: 'dot'
    },
    'dot-quad9': {
        id: 'dot-quad9',
        label: 'Quad9 DoT (9.9.9.9:853)',
        sni: 'dns.quad9.net',
        servers: '9.9.9.9:853#dns.quad9.net,149.112.112.112:853#dns.quad9.net',
        mode: 'dot'
    },
    'dot-adguard': {
        id: 'dot-adguard',
        label: 'AdGuard DoT (94.140.14.14:853)',
        sni: 'dns.adguard-dns.com',
        servers: '94.140.14.14:853#dns.adguard-dns.com,1.1.1.1:853#cloudflare-dns.com',
        mode: 'dot'
    },
    'remote-proxy': {
        id: 'remote-proxy',
        label: 'Remote Exit DNS (交由上游代理直接解析)',
        sni: 'remote-proxy',
        servers: '1.1.1.1:853#cloudflare-dns.com,8.8.8.8:853#dns.google',
        mode: 'remote-proxy'
    }
};

const DEFAULT_ENGINE_FOR_PLATFORM = process.platform === 'darwin' ? 'xfrpc-netd' : 'node-relay';

export const DEFAULT_NETWORK_CONFIG = {
    engine: DEFAULT_ENGINE_FOR_PLATFORM, // 'xfrpc-netd' | 'node-relay'
    udp_mode: 'socks5-udp',              // 'socks5-udp' | 'udp-over-tcp' | 'block-udp'
    dns_disguise: 'xfrpc-private-dns',
    dns_custom_servers: '',              // e.g. https://dns.private.example/dns-query or 203.0.113.53:853#dns.private.example
    dns_custom_ca_file: '',              // optional absolute PEM path for private CA verification
    dns_split_rules: '',
    egress: 'v4',                        // 'v4' | 'v6' | 'prefer_v4' | 'prefer_v6'
    tcp2udp_enable: true
};

export function normalizeNetworkConfig(raw = {}, { platform = process.platform, netdAvailable = undefined } = {}) {
    const isDarwin = platform === 'darwin';
    const nativeAvailable = typeof netdAvailable === 'boolean'
        ? netdAvailable
        : (isDarwin ? true : detectNetdAvailability({ platform }).available);
    const engine = raw?.engine === 'node-relay'
        ? 'node-relay'
        : raw?.engine === 'xfrpc-netd'
            ? (isDarwin || nativeAvailable ? 'xfrpc-netd' : 'node-relay')
            : (isDarwin ? 'xfrpc-netd' : (nativeAvailable ? 'xfrpc-netd' : 'node-relay'));
    const udp_mode = ['socks5-udp', 'udp-over-tcp', 'block-udp'].includes(raw?.udp_mode)
        ? raw.udp_mode
        : DEFAULT_NETWORK_CONFIG.udp_mode;
    const dns_disguise = DNS_DISGUISE_PRESETS[raw?.dns_disguise]
        ? raw.dns_disguise
        : DEFAULT_NETWORK_CONFIG.dns_disguise;
    const egress = ['v4', 'v6', 'prefer_v4', 'prefer_v6'].includes(raw?.egress)
        ? raw.egress
        : DEFAULT_NETWORK_CONFIG.egress;
    const customCaRaw = String(raw?.dns_custom_ca_file || '').replace(/[\r\n;]/g, '').trim();
    return {
        engine,
        udp_mode,
        dns_disguise,
        dns_custom_servers: String(raw?.dns_custom_servers || '').replace(/[\r\n;]/g, '').trim(),
        dns_custom_ca_file: customCaRaw && path.isAbsolute(customCaRaw) ? customCaRaw : '',
        dns_split_rules: String(raw?.dns_split_rules || '').replace(/[\r\n;]/g, '').trim(),
        egress,
        tcp2udp_enable: raw?.tcp2udp_enable !== false
    };
}

export function detectNetdAvailability({ platform = process.platform } = {}) {
    const hasBin = fs.existsSync(NETD_BIN);
    const hasDoh = fs.existsSync(NEXUS_DOH_BIN);
    const plugins = CORE_PLUGIN_NAMES.map((name) => ({
        name,
        present: fs.existsSync(path.join(NETD_PLUGINS_DIR, name))
    }));
    const available = platform === 'darwin' && hasBin && plugins.every((p) => p.present);
    const manifest = readLinkManifest();
    return {
        available,
        dohAvailable: hasDoh,
        binPath: NETD_BIN,
        dohBinPath: hasDoh ? NEXUS_DOH_BIN : null,
        pluginsDir: NETD_PLUGINS_DIR,
        plugins,
        linkedCommit: manifest?.commit || null,
        linkedSourceRepo: manifest?.sourceRepo || null,
        linkedAt: manifest?.linkedAt || null
    };
}

const recentlyReservedPorts = new Set();

function reserveLoopbackPort(attempt = 0) {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const addr = srv.address();
            const port = typeof addr === 'object' && addr ? addr.port : 0;
            srv.close(() => {
                if (recentlyReservedPorts.has(port) && attempt < 16) {
                    resolve(reserveLoopbackPort(attempt + 1));
                    return;
                }
                recentlyReservedPorts.add(port);
                const t = setTimeout(() => recentlyReservedPorts.delete(port), 15000);
                t.unref?.();
                resolve(port);
            });
        });
    });
}

function getRuntimeRootDir() {
    const runtimeBase = process.platform === 'darwin'
        ? resolveDarwinTrustedBaseDir()
        : ensureStateDirectory();
    const runtimeRoot = path.join(runtimeBase, 'netd-runtime');
    ensurePrivateDirectory(runtimeBase, { requireOwner: true });
    ensurePrivateDirectory(runtimeRoot, { requireOwner: true });
    if (process.platform === 'darwin') {
        stripDarwinQuarantineAndAcl(runtimeRoot);
    }
    return runtimeRoot;
}

let cachedPrivateDnsIdentity = null;
const PRIVATE_DNS_IDENTITY_MEM_TTL_MS = 10 * 60 * 1000;
const PRIVATE_DNS_LOCK_WAIT_MS = 8000;
const PRIVATE_DNS_LOCK_STALE_MS = 30000;
const privateDnsWaitArray = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms) {
    try {
        Atomics.wait(privateDnsWaitArray, 0, 0, Math.max(1, ms));
    } catch {
        const end = Date.now() + Math.max(1, ms);
        while (Date.now() < end) { /* fallback spin */ }
    }
}

function isValidPrivateDnsIdentityPair(identityPath, caPath) {
    if (!fs.existsSync(identityPath) || !fs.existsSync(caPath)) return false;
    try {
        const st = fs.statSync(identityPath);
        const ageDays = (Date.now() - st.mtimeMs) / (24 * 3600 * 1000);
        const rawIdentity = fs.readFileSync(identityPath, 'utf8');
        const rawCa = fs.readFileSync(caPath, 'utf8');
        if (
            ageDays >= 300
            || !rawIdentity.includes('-----BEGIN CERTIFICATE-----')
            || !rawIdentity.includes('-----BEGIN PRIVATE KEY-----')
        ) {
            return false;
        }
        const x509 = new crypto.X509Certificate(rawCa);
        const validToMs = Date.parse(x509.validTo);
        const pkDer = crypto.createPrivateKey(rawIdentity).export({ type: 'pkcs8', format: 'der' });
        // Standard RFC 5480 namedCurve P-256 PKCS#8 DER is ~138B; LibreSSL explicit EC domain
        // parameters (~381B) fail Go crypto/x509 ParsePKCS8PrivateKey in nexus-doh.
        return Boolean(
            Number.isFinite(validToMs)
            && validToMs > Date.now() + 7 * 24 * 3600 * 1000
            && pkDer.length > 0
            && pkDer.length <= 180
            && rawIdentity.includes(rawCa.trim())
        );
    } catch {
        return false;
    }
}

function withPrivateDnsIdentityLock(dnsDir, fn) {
    const lockDir = path.join(dnsDir, '.dns-identity.lock');
    const deadline = Date.now() + PRIVATE_DNS_LOCK_WAIT_MS;
    let acquired = false;
    while (!acquired) {
        try {
            fs.mkdirSync(lockDir, { mode: 0o700 });
            acquired = true;
            break;
        } catch (err) {
            if (err?.code !== 'EEXIST') throw err;
            try {
                const st = fs.statSync(lockDir);
                if (Date.now() - st.mtimeMs > PRIVATE_DNS_LOCK_STALE_MS) {
                    try { fs.rmSync(lockDir, { recursive: true, force: true }); } catch { /* ignore */ }
                    continue;
                }
            } catch {
                // Lock disappeared between mkdir and stat; retry immediately.
                continue;
            }
            if (Date.now() >= deadline) {
                throw new Error('Timed out waiting for private DNS identity lock');
            }
            sleepSyncMs(25);
        }
    }
    try {
        return fn();
    } finally {
        try { fs.rmSync(lockDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
}

/**
 * Generates (and caches) a private self-signed TLS identity (EC P-256, 365 days, SAN=localhost/127.0.0.1,
 * CA:TRUE + serverAuth) trusted by Apple Security.framework, OpenSSL, and Go crypto/tls.
 */
export function ensurePrivateDnsIdentity(runtimeRoot = getRuntimeRootDir()) {
    const dnsDir = path.join(runtimeRoot, 'private-dns');
    ensurePrivateDirectory(dnsDir, { requireOwner: true });
    const identityPath = path.join(dnsDir, 'dns-identity.pem');
    const caPath = path.join(dnsDir, 'dns-ca.pem');

    const now = Date.now();
    if (
        cachedPrivateDnsIdentity &&
        cachedPrivateDnsIdentity.identityPath === identityPath &&
        cachedPrivateDnsIdentity.caPath === caPath &&
        now < cachedPrivateDnsIdentity.expiresAt
    ) {
        try {
            const idStat = fs.statSync(identityPath);
            const caStat = fs.statSync(caPath);
            if (
                idStat.mtimeMs === cachedPrivateDnsIdentity.idMtimeMs &&
                caStat.mtimeMs === cachedPrivateDnsIdentity.caMtimeMs
            ) {
                return { identityPath, caPath };
            }
        } catch {
            cachedPrivateDnsIdentity = null;
        }
    }

    if (!isValidPrivateDnsIdentityPair(identityPath, caPath)) {
        withPrivateDnsIdentityLock(dnsDir, () => {
            // Double-check after acquiring lock in case a concurrent launcher already generated the pair.
            if (isValidPrivateDnsIdentityPair(identityPath, caPath)) {
                return;
            }
            const tmpDir = fs.mkdtempSync(path.join(dnsDir, 'gen-'));
            try {
                const cnfPath = path.join(tmpDir, 'openssl.cnf');
                const certPath = path.join(tmpDir, 'cert.pem');
                const keyPath = path.join(tmpDir, 'key.pem');
                const cnf = [
                    '[req]',
                    'prompt=no',
                    'distinguished_name=dn',
                    'x509_extensions=ext',
                    '[dn]',
                    'CN=localhost',
                    '[ext]',
                    'subjectAltName=DNS:localhost,IP:127.0.0.1',
                    'basicConstraints=critical,CA:TRUE',
                    'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign',
                    'extendedKeyUsage=serverAuth'
                ].join('\n') + '\n';
                fs.writeFileSync(cnfPath, cnf, { mode: 0o600 });
                execFileSync(
                    'openssl',
                    [
                        'req', '-new', '-x509',
                        '-newkey', 'ec',
                        '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                        '-pkeyopt', 'ec_param_enc:named_curve',
                        '-nodes', '-days', '365',
                        '-config', cnfPath,
                        '-keyout', keyPath,
                        '-out', certPath
                    ],
                    { stdio: 'pipe' }
                );
                const certPem = fs.readFileSync(certPath, 'utf8').trim() + '\n';
                const keyPem = fs.readFileSync(keyPath, 'utf8').trim() + '\n';
                const pkDer = crypto.createPrivateKey(keyPem).export({ type: 'pkcs8', format: 'der' });
                if (pkDer.length <= 0 || pkDer.length > 180) {
                    throw new Error(`Generated EC private key uses unsupported encoding (${pkDer.length}B DER)`);
                }
                // Write atomically via temp file + rename under exclusive lock so concurrent readers
                // never observe mismatched dns-ca.pem / dns-identity.pem pairs or racing temp overwrites.
                writePrivateFile(caPath, certPem);
                writePrivateFile(identityPath, certPem + keyPem);
            } finally {
                try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }
            }
        });
    }

    try {
        const idStat = fs.statSync(identityPath);
        const caStat = fs.statSync(caPath);
        cachedPrivateDnsIdentity = {
            identityPath,
            caPath,
            idMtimeMs: idStat.mtimeMs,
            caMtimeMs: caStat.mtimeMs,
            expiresAt: Date.now() + PRIVATE_DNS_IDENTITY_MEM_TTL_MS
        };
    } catch {
        cachedPrivateDnsIdentity = null;
    }

    return { identityPath, caPath };
}

function parseDnsEndpointToken(rawToken) {
    const token = String(rawToken || '').trim();
    if (!token) return null;

    if (/^https:\/\//i.test(token)) {
        try {
            const u = new URL(token);
            if (!u.hostname) return null;
            const port = u.port ? Number(u.port) : 443;
            const pathPart = u.pathname && u.pathname !== '/' ? u.pathname : '/dns-query';
            const normalized = `https://${u.hostname}${u.port ? `:${u.port}` : ''}${pathPart}${u.search || ''}`;
            return {
                kind: 'doh',
                url: normalized,
                host: u.hostname,
                port,
                sni: u.hostname
            };
        } catch {
            return null;
        }
    }

    // Parse DoT formats: tls://ip:853#sni | ip:853#sni | ip:853@sni | ip@853#sni | [ipv6]:853#sni
    let cleaned = token.replace(/^tls:\/\//i, '').replace(/\/+$/, '');
    let sni = '';
    const hashIdx = cleaned.indexOf('#');
    if (hashIdx !== -1) {
        sni = cleaned.slice(hashIdx + 1).trim();
        cleaned = cleaned.slice(0, hashIdx).trim();
    } else {
        const atIdx = cleaned.indexOf('@');
        if (atIdx !== -1) {
            const afterAt = cleaned.slice(atIdx + 1).trim();
            if (!/^\d+$/.test(afterAt)) {
                sni = afterAt;
                cleaned = cleaned.slice(0, atIdx).trim();
            } else {
                cleaned = `${cleaned.slice(0, atIdx).trim()}:${afterAt}`;
            }
        }
    }
    // Handle `1.1.1.1@853` (already stripped `#sni` above)
    cleaned = cleaned.replace(/@(\d+)$/, ':$1');

    let host = cleaned;
    let port = 853;
    if (cleaned.startsWith('[')) {
        const closeBracket = cleaned.indexOf(']');
        if (closeBracket === -1) return null;
        host = cleaned.slice(1, closeBracket);
        const rest = cleaned.slice(closeBracket + 1);
        if (rest.startsWith(':')) {
            const parsedPort = Number(rest.slice(1));
            if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) return null;
            port = parsedPort;
        }
    } else {
        const lastColon = cleaned.lastIndexOf(':');
        if (lastColon !== -1 && cleaned.indexOf(':') === lastColon) {
            host = cleaned.slice(0, lastColon);
            const parsedPort = Number(cleaned.slice(lastColon + 1));
            if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) return null;
            port = parsedPort;
        }
    }
    if (!host) return null;
    if (!sni) sni = host;
    return {
        kind: 'dot',
        host,
        port,
        sni,
        netdSpec: `${host.includes(':') ? `[${host}]` : host}:${port}#${sni}`,
        dohEngineSpec: `${host.includes(':') ? `[${host}]` : host}:${port}@${sni}`
    };
}

function parseDnsEndpointList(rawSpec) {
    const out = [];
    for (const part of String(rawSpec || '').split(',')) {
        const parsed = parseDnsEndpointToken(part);
        if (parsed) out.push(parsed);
        if (out.length >= 4) break;
    }
    return out;
}

function waitForTcpReady(host, port, timeoutMs = 4500, isAliveFn = null) {
    const deadline = Date.now() + timeoutMs;
    return new Promise((resolve, reject) => {
        let retryDelayMs = 8;
        const tryConnect = () => {
            if (isAliveFn && !isAliveFn()) {
                reject(new Error('Process exited before listening'));
                return;
            }
            const sock = net.createConnection({ host, port, noDelay: true });
            let settled = false;
            const onOk = () => {
                if (settled) return;
                settled = true;
                sock.destroy();
                resolve();
            };
            const onErr = () => {
                if (settled) return;
                settled = true;
                sock.destroy();
                if (Date.now() >= deadline) {
                    reject(new Error(`Timeout waiting for ${host}:${port}`));
                    return;
                }
                const delay = retryDelayMs;
                retryDelayMs = Math.min(60, Math.trunc(retryDelayMs * 1.8));
                setTimeout(tryConnect, delay);
            };
            sock.setTimeout(350, onErr);
            sock.once('connect', onOk);
            sock.once('error', onErr);
        };
        tryConnect();
    });
}

function readExact(socket, length, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
        if (length <= 0) {
            resolve(Buffer.alloc(0));
            return;
        }
        if (!socket.__rxBuf) socket.__rxBuf = Buffer.alloc(0);
        if (socket.__rxBuf.length >= length) {
            const head = socket.__rxBuf.subarray(0, length);
            socket.__rxBuf = socket.__rxBuf.subarray(length);
            resolve(head);
            return;
        }
        let done = false;
        const cleanup = () => {
            clearTimeout(timer);
            socket.off('data', onData);
            socket.off('error', onErr);
            socket.off('close', onClose);
        };
        const finish = (err, buf) => {
            if (done) return;
            done = true;
            cleanup();
            if (err) reject(err);
            else resolve(buf);
        };
        const timer = setTimeout(() => finish(new Error('Stream read timeout')), timeoutMs);
        const onData = (chunk) => {
            socket.__rxBuf = Buffer.concat([socket.__rxBuf, chunk]);
            if (socket.__rxBuf.length >= length) {
                const head = socket.__rxBuf.subarray(0, length);
                socket.__rxBuf = socket.__rxBuf.subarray(length);
                finish(null, head);
            }
        };
        const onErr = (err) => finish(err);
        const onClose = () => finish(new Error('Socket closed prematurely'));
        socket.on('data', onData);
        socket.on('error', onErr);
        socket.on('close', onClose);
    });
}

export function encodeSocks5Address(host) {
    const rawHost = String(host || '').trim();
    const unwrapped = rawHost.startsWith('[') && rawHost.endsWith(']')
        ? rawHost.slice(1, -1)
        : rawHost;
    // Strip IPv6 zone identifier (e.g. fe80::1%en0) BEFORE net.isIP() because Node's net.isIP returns 0 for scoped literals.
    const pctIdx = unwrapped.indexOf('%');
    const zoneStripped = pctIdx !== -1 ? unwrapped.slice(0, pctIdx) : unwrapped;
    const ipVer = net.isIP(zoneStripped);
    if (ipVer === 4) {
        return Buffer.from([0x01, ...zoneStripped.split('.').map(Number)]);
    }
    if (ipVer === 6) {
        let ipv6 = zoneStripped;
        // Handle IPv4-mapped IPv6 literals such as ::ffff:192.0.2.1
        const lastColon = ipv6.lastIndexOf(':');
        if (lastColon !== -1 && ipv6.slice(lastColon + 1).includes('.')) {
            const v4Parts = ipv6.slice(lastColon + 1).split('.').map(Number);
            if (v4Parts.length === 4 && v4Parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
                const hi = ((v4Parts[0] << 8) | v4Parts[1]).toString(16);
                const lo = ((v4Parts[2] << 8) | v4Parts[3]).toString(16);
                ipv6 = `${ipv6.slice(0, lastColon)}:${hi}:${lo}`;
            }
        }
        const halves = ipv6.split('::');
        const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
        const right = halves.length > 1 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
        const fill = halves.length > 1 ? Math.max(0, 8 - left.length - right.length) : 0;
        const full = halves.length > 1 ? [...left, ...Array(fill).fill('0'), ...right] : left;
        const raw = Buffer.alloc(16);
        for (let i = 0; i < 8; i += 1) {
            raw.writeUInt16BE(parseInt(full[i] || '0', 16) || 0, i * 2);
        }
        return Buffer.concat([Buffer.from([0x04]), raw]);
    }
    const hostBuf = Buffer.from(unwrapped, 'utf8');
    if (hostBuf.length > 255) {
        throw new Error(`SOCKS5 domain target too long (${hostBuf.length}B)`);
    }
    return Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf]);
}

function collectValidLoopbackPorts(...sources) {
    const out = [];
    const seen = new Set();
    const pushPort = (value) => {
        const num = Number(value);
        if (Number.isInteger(num) && num > 0 && num <= 65535 && !seen.has(num)) {
            seen.add(num);
            out.push(num);
        }
    };
    for (const src of sources) {
        if (Array.isArray(src)) {
            for (const item of src) pushPort(item);
        } else if (src !== null && src !== undefined) {
            pushPort(src);
        }
    }
    return out;
}

const CHILD_EXIT_SIGKILL_GRACE_MS = 650;
const CHILD_EXIT_HARD_WAIT_MS = 250;
let netdIniInstanceSeq = 0;
const activeManagedNetdChildren = new Set();
let netdProcessExitHookInstalled = false;

function registerManagedNetdChild(child) {
    if (!child || typeof child.once !== 'function') return;
    activeManagedNetdChildren.add(child);
    child.once('exit', () => {
        activeManagedNetdChildren.delete(child);
    });
    if (!netdProcessExitHookInstalled) {
        netdProcessExitHookInstalled = true;
        process.once('exit', () => {
            for (const c of activeManagedNetdChildren) {
                try {
                    if (c.exitCode === null && c.signalCode === null) {
                        c.kill('SIGTERM');
                    }
                } catch {
                    // ignore shutdown race
                }
            }
            activeManagedNetdChildren.clear();
        });
    }
}

function terminateChildProcess(child, { graceMs = CHILD_EXIT_SIGKILL_GRACE_MS } = {}) {
    if (!child) return Promise.resolve();
    if (child.exitCode !== null || child.signalCode !== null) {
        return Promise.resolve();
    }
    return new Promise((resolve) => {
        let settled = false;
        let killTimer = null;
        let hardTimer = null;
        const finish = () => {
            if (settled) return;
            settled = true;
            if (killTimer) clearTimeout(killTimer);
            if (hardTimer) clearTimeout(hardTimer);
            child.off('exit', finish);
            child.off('close', finish);
            child.off('error', finish);
            resolve();
        };
        child.once('exit', finish);
        child.once('close', finish);
        child.once('error', finish);

        try {
            child.kill('SIGTERM');
        } catch {
            finish();
            return;
        }

        if (child.exitCode !== null || child.signalCode !== null) {
            finish();
            return;
        }

        killTimer = setTimeout(() => {
            if (settled) return;
            if (child.exitCode !== null || child.signalCode !== null) {
                finish();
                return;
            }
            try {
                child.kill('SIGKILL');
            } catch {
                finish();
                return;
            }
            hardTimer = setTimeout(finish, CHILD_EXIT_HARD_WAIT_MS);
            hardTimer.unref?.();
        }, graceMs);
        killTimer.unref?.();
    });
}

function normalizeProxyKindForNetd(rawKind) {
    const k = String(rawKind || 'socks5').trim().toLowerCase();
    return k === 'socks5h' ? 'socks5' : k;
}

export function classifyProxyError(err, proxy = null) {
    const raw = String(err?.message || err || '').trim();
    const code = String(err?.code || '').trim();
    const kind = normalizeProxyKindForNetd(proxy?.kind || 'socks5');
    const endpoint = proxy?.host && proxy?.port ? `${kind}://${proxy.host}:${proxy.port}` : '当前代理';
    const lower = raw.toLowerCase();

    if (
        lower.includes('auth failed') ||
        lower.includes('auth method rejected') ||
        lower.includes('407') ||
        code === 'proxy_auth_failed'
    ) {
        return {
            reason: 'auth_failed',
            code: 'proxy_auth_failed',
            shortLabel: '代理账密认证失败',
            humanMessage: `代理账密认证失败（${endpoint}）：上游服务器拒绝了当前账号密码。请到「代理池」核对账密是否填错、套餐是否过期或是否需要 IP 白名单，修复后再重试。`,
            rawError: raw || 'Upstream proxy auth failed'
        };
    }
    if (lower.includes('auth required') || code === 'proxy_auth_required') {
        return {
            reason: 'auth_required',
            code: 'proxy_auth_required',
            shortLabel: '代理缺少账密',
            humanMessage: `代理要求账密认证（${endpoint}），但当前未配置用户名/密码。请到「代理池」补全账密后再打开。`,
            rawError: raw || 'Upstream proxy requires authentication'
        };
    }
    if (
        lower.includes('connect failed') ||
        lower.includes('http 403') ||
        lower.includes('403 forbidden') ||
        lower.includes('502') ||
        lower.includes('503')
    ) {
        return {
            reason: 'upstream_rejected',
            code: 'proxy_upstream_rejected',
            shortLabel: '代理拒绝转发',
            humanMessage: `上游代理拒绝建立连接（${endpoint}：${raw}），可能是节点离线、超并发或触发 IP 白名单限制。`,
            rawError: raw
        };
    }
    if (lower.includes('timeout') || lower.includes('timed out') || code === 'ETIMEDOUT') {
        return {
            reason: 'timeout',
            code: 'proxy_timeout',
            shortLabel: '代理连接超时',
            humanMessage: `连接代理超时（${endpoint}：${raw || 'timeout'}），继续打开会导致网页无法加载。请检查本机网络/VPN 或更换可用代理。`,
            rawError: raw || 'timeout'
        };
    }
    return {
        reason: 'unreachable',
        code: code || 'proxy_unreachable',
        shortLabel: '代理无法连接',
        humanMessage: `无法连接到代理（${endpoint}：${raw || code || '连接失败'}），继续打开会导致浏览器无法上网。请检查代理 IP/端口是否在线、本机网络/VPN 或更换代理。`,
        rawError: raw || code || 'unreachable'
    };
}

/**
 * Fast upstream proxy handshake & auth preflight (TCP + SOCKS5 RFC1928/1929 auth or HTTP CONNECT status).
 * Runs in ~50-300ms on healthy proxies and catches wrong/expired proxy credentials before opening a dead browser.
 */
export async function preflightProxyHandshake(proxy, timeoutMs = 4000) {
    const startedAt = Date.now();
    if (!proxy || !proxy.host || !proxy.port) {
        return { ok: true, skipped: true, ms: 0 };
    }
    const kind = normalizeProxyKindForNetd(proxy.kind);
    if (kind === 'wireguard') {
        return { ok: true, skipped: true, ms: 0 };
    }
    const host = String(proxy.host).trim();
    const port = Number(proxy.port);
    const ms = () => Date.now() - startedAt;

    if (kind === 'socks5') {
        let sock = null;
        try {
            sock = net.createConnection({ host, port, noDelay: true });
            await new Promise((resolve, reject) => {
                const t = setTimeout(() => {
                    sock.destroy();
                    reject(Object.assign(new Error('SOCKS5 upstream dial timeout'), { code: 'ETIMEDOUT' }));
                }, timeoutMs);
                sock.once('connect', () => { clearTimeout(t); resolve(); });
                sock.once('error', (err) => { clearTimeout(t); reject(err); });
            });
            const hasAuth = Boolean(proxy.username || proxy.password);
            sock.write(hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
            const greet = await readExact(sock, 2, timeoutMs);
            if (greet[0] !== 0x05) {
                throw new Error(`Invalid SOCKS5 greeting version (${greet[0]})`);
            }
            if (greet[1] === 0xff) {
                throw new Error(hasAuth ? 'Upstream SOCKS5 auth method rejected' : 'Upstream SOCKS5 auth required');
            }
            if (greet[1] === 0x02) {
                if (!hasAuth) {
                    throw new Error('Upstream SOCKS5 auth required');
                }
                const uBuf = Buffer.from(String(proxy.username || ''), 'utf8');
                const pBuf = Buffer.from(String(proxy.password || ''), 'utf8');
                if (uBuf.length > 255 || pBuf.length > 255) {
                    throw new Error('SOCKS5 credentials too long');
                }
                sock.write(Buffer.concat([
                    Buffer.from([0x01, uBuf.length]),
                    uBuf,
                    Buffer.from([pBuf.length]),
                    pBuf
                ]));
                const authRep = await readExact(sock, 2, timeoutMs);
                if (authRep[1] !== 0x00) {
                    throw new Error(`Upstream SOCKS5 auth failed (status=0x${authRep[1].toString(16)})`);
                }
            }
            return { ok: true, kind: 'socks5', ms: ms() };
        } catch (err) {
            return { ok: false, ms: ms(), ...classifyProxyError(err, proxy) };
        } finally {
            try { sock?.destroy(); } catch {}
        }
    }

    if (kind === 'http' || kind === 'https') {
        let sock = null;
        try {
            const isTlsProxy = kind === 'https';
            sock = isTlsProxy
                ? tls.connect({ host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: true })
                : net.createConnection({ host, port, noDelay: true });
            await new Promise((resolve, reject) => {
                const t = setTimeout(() => {
                    sock.destroy();
                    reject(Object.assign(new Error('HTTP CONNECT upstream dial timeout'), { code: 'ETIMEDOUT' }));
                }, timeoutMs);
                sock.once(isTlsProxy ? 'secureConnect' : 'connect', () => { clearTimeout(t); resolve(); });
                sock.once('error', (err) => { clearTimeout(t); reject(err); });
            });
            const lines = [
                'CONNECT 1.1.1.1:443 HTTP/1.1',
                'Host: 1.1.1.1:443',
                'Proxy-Connection: close'
            ];
            if (proxy.username || proxy.password) {
                const b64 = Buffer.from(`${proxy.username || ''}:${proxy.password || ''}`, 'utf8').toString('base64');
                lines.push(`Proxy-Authorization: Basic ${b64}`);
            }
            sock.write(`${lines.join('\r\n')}\r\n\r\n`);
            const headerRaw = await new Promise((resolve, reject) => {
                let buf = '';
                const t = setTimeout(() => {
                    cleanup();
                    reject(Object.assign(new Error('HTTP CONNECT handshake timeout'), { code: 'ETIMEDOUT' }));
                }, timeoutMs);
                const onData = (chunk) => {
                    buf += chunk.toString('latin1');
                    const idx = buf.indexOf('\r\n\r\n');
                    if (idx !== -1) {
                        cleanup();
                        resolve(buf.slice(0, idx));
                    } else if (buf.length > 8192) {
                        cleanup();
                        reject(new Error('HTTP proxy header too large'));
                    }
                };
                const onEnd = () => {
                    cleanup();
                    if (buf) resolve(buf);
                    else reject(new Error('HTTP proxy closed connection during handshake'));
                };
                const onErr = (err) => { cleanup(); reject(err); };
                const cleanup = () => {
                    clearTimeout(t);
                    sock.off('data', onData);
                    sock.off('end', onEnd);
                    sock.off('error', onErr);
                };
                sock.on('data', onData);
                sock.once('end', onEnd);
                sock.once('error', onErr);
            });
            const firstLine = String(headerRaw || '').split('\r\n')[0] || '';
            const statusMatch = firstLine.match(/^HTTP\/\d\.\d\s+(\d{3})/i);
            const statusCode = statusMatch ? Number(statusMatch[1]) : 0;
            if (statusCode === 407) {
                throw new Error('Upstream HTTP proxy auth failed (HTTP 407)');
            }
            if (statusCode === 403 || statusCode === 502 || statusCode === 503) {
                throw new Error(`Upstream HTTP proxy rejected CONNECT (HTTP ${statusCode})`);
            }
            if (statusCode >= 200 && statusCode < 300) {
                return { ok: true, kind, statusCode, ms: ms() };
            }
            if (statusCode > 0) {
                throw new Error(`Upstream HTTP proxy CONNECT failed (HTTP ${statusCode})`);
            }
            throw new Error(`Invalid HTTP proxy response: ${firstLine.slice(0, 80)}`);
        } catch (err) {
            return { ok: false, ms: ms(), ...classifyProxyError(err, proxy) };
        } finally {
            try { sock?.destroy(); } catch {}
        }
    }

    return { ok: true, skipped: true, ms: ms() };
}

/**
 * Dial a remote host:port through an upstream SOCKS5 or HTTP/HTTPS proxy (used to tunnel
 * nexus-doh encrypted DNS queries through the profile's own proxy exit with zero ISP DNS leak).
 */
export async function dialTargetThroughProxy(proxy, resolvedProxyHost, targetHost, targetPort, timeoutMs = 8000) {
    const kind = normalizeProxyKindForNetd(proxy.kind);
    const host = resolvedProxyHost || proxy.host;
    const port = Number(proxy.port);
    const totalTimeoutMs = Math.max(200, Number(timeoutMs) || 8000);
    const deadline = Date.now() + totalTimeoutMs;
    const remainingMs = (stageMsg) => {
        const rem = deadline - Date.now();
        if (rem <= 0) throw new Error(stageMsg);
        return rem;
    };

    if (kind === 'socks5') {
        const sock = net.createConnection({ host, port, noDelay: true });
        await new Promise((resolve, reject) => {
            const t = setTimeout(() => {
                sock.destroy();
                reject(new Error('SOCKS5 upstream dial timeout'));
            }, remainingMs('SOCKS5 upstream dial timeout'));
            sock.once('connect', () => { clearTimeout(t); resolve(); });
            sock.once('error', (err) => { clearTimeout(t); reject(err); });
        });
        try {
            const hasAuth = Boolean(proxy.username || proxy.password);
            sock.write(hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
            const greet = await readExact(sock, 2, remainingMs('SOCKS5 upstream greeting timeout'));
            if (greet[0] !== 0x05 || greet[1] === 0xff) {
                throw new Error('Upstream SOCKS5 auth method rejected');
            }
            if (greet[1] === 0x02) {
                const uBuf = Buffer.from(String(proxy.username || ''), 'utf8');
                const pBuf = Buffer.from(String(proxy.password || ''), 'utf8');
                if (uBuf.length > 255 || pBuf.length > 255) throw new Error('SOCKS5 credentials too long');
                sock.write(Buffer.concat([
                    Buffer.from([0x01, uBuf.length]),
                    uBuf,
                    Buffer.from([pBuf.length]),
                    pBuf
                ]));
                const authRep = await readExact(sock, 2, remainingMs('SOCKS5 upstream auth timeout'));
                if (authRep[1] !== 0x00) throw new Error('Upstream SOCKS5 auth failed');
            }

            const addrBuf = encodeSocks5Address(targetHost);
            const portBuf = Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff]);
            sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrBuf, portBuf]));

            const repHead = await readExact(sock, 4, remainingMs('SOCKS5 upstream CONNECT timeout'));
            if (repHead[0] !== 0x05 || repHead[1] !== 0x00) {
                throw new Error(`Upstream SOCKS5 CONNECT failed (${repHead[1]})`);
            }
            if (repHead[3] === 0x01) {
                await readExact(sock, 6, remainingMs('SOCKS5 upstream CONNECT timeout'));
            } else if (repHead[3] === 0x04) {
                await readExact(sock, 18, remainingMs('SOCKS5 upstream CONNECT timeout'));
            } else if (repHead[3] === 0x03) {
                const ln = (await readExact(sock, 1, remainingMs('SOCKS5 upstream CONNECT timeout')))[0];
                await readExact(sock, ln + 2, remainingMs('SOCKS5 upstream CONNECT timeout'));
            }
            return sock;
        } catch (err) {
            try { sock.destroy(); } catch { /* ignore */ }
            throw err;
        }
    }

    // HTTP / HTTPS CONNECT upstream
    const isTlsProxy = kind === 'https';
    const sock = isTlsProxy
        ? tls.connect({ host, port, servername: net.isIP(proxy.host) ? undefined : proxy.host, rejectUnauthorized: true })
        : net.createConnection({ host, port, noDelay: true });

    await new Promise((resolve, reject) => {
        const t = setTimeout(() => {
            sock.destroy();
            reject(new Error('HTTP CONNECT upstream dial timeout'));
        }, remainingMs('HTTP CONNECT upstream dial timeout'));
        sock.once(isTlsProxy ? 'secureConnect' : 'connect', () => { clearTimeout(t); resolve(); });
        sock.once('error', (err) => { clearTimeout(t); reject(err); });
    });

    try {
        const authority = targetHost.includes(':') ? `[${targetHost}]:${targetPort}` : `${targetHost}:${targetPort}`;
        const lines = [
            `CONNECT ${authority} HTTP/1.1`,
            `Host: ${authority}`,
            'Proxy-Connection: keep-alive'
        ];
        if (proxy.username || proxy.password) {
            const auth = Buffer.from(`${proxy.username || ''}:${proxy.password || ''}`, 'utf8').toString('base64');
            lines.push(`Proxy-Authorization: Basic ${auth}`);
        }
        lines.push('', '');
        sock.write(lines.join('\r\n'));

        const headerBuf = await new Promise((resolve, reject) => {
            let acc = Buffer.alloc(0);
            const t = setTimeout(() => {
                sock.off('data', onData);
                reject(new Error('HTTP CONNECT response timeout'));
            }, remainingMs('HTTP CONNECT response timeout'));
            const onErr = (err) => { clearTimeout(t); reject(err); };
            const onData = (chunk) => {
                acc = Buffer.concat([acc, chunk]);
                const endIdx = acc.indexOf('\r\n\r\n');
                if (endIdx !== -1) {
                    clearTimeout(t);
                    sock.off('data', onData);
                    sock.off('error', onErr);
                    const leftover = acc.subarray(endIdx + 4);
                    if (leftover.length > 0) sock.__rxBuf = leftover;
                    resolve(acc.subarray(0, endIdx).toString('latin1'));
                } else if (acc.length > 16384) {
                    clearTimeout(t);
                    sock.off('data', onData);
                    reject(new Error('HTTP CONNECT header too large'));
                }
            };
            sock.on('data', onData);
            sock.once('error', onErr);
        });

        const statusLine = headerBuf.split('\r\n')[0] || '';
        if (!/^HTTP\/1\.[01]\s+200\b/i.test(statusLine)) {
            throw new Error(`Upstream HTTP CONNECT rejected: ${statusLine}`);
        }
        return sock;
    } catch (err) {
        try { sock.destroy(); } catch { /* ignore */ }
        throw err;
    }
}

/**
 * Starts a loopback TCP forwarder (127.0.0.1:<port>) that tunnels each incoming connection
 * through the profile's upstream proxy to `targetHost:targetPort`.
 * Pairs with xfrpc-ios `nexus-doh` `#127.0.0.1:<port>` uplink tunneling.
 */
async function startProxyUplinkTunnel(proxy, resolvedProxyHost, targetHost, targetPort) {
    const activeSockets = new Set();
    const server = net.createServer((client) => {
        activeSockets.add(client);
        client.setNoDelay(true);
        let upstream = null;
        const cleanup = () => {
            activeSockets.delete(client);
            if (upstream) activeSockets.delete(upstream);
            try { client.destroy(); } catch { /* ignore */ }
            try { upstream?.destroy(); } catch { /* ignore */ }
        };
        client.on('error', cleanup);
        client.on('close', cleanup);

        dialTargetThroughProxy(proxy, resolvedProxyHost, targetHost, targetPort)
            .then((up) => {
                upstream = up;
                activeSockets.add(upstream);
                upstream.setNoDelay?.(true);
                upstream.on('error', cleanup);
                upstream.on('close', cleanup);
                if (upstream.__rxBuf?.length) {
                    client.write(upstream.__rxBuf);
                    upstream.__rxBuf = Buffer.alloc(0);
                }
                client.pipe(upstream);
                upstream.pipe(client);
            })
            .catch(() => {
                cleanup();
            });
    });

    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
            server.off('error', reject);
            server.on('error', () => {});
            resolve();
        });
    });

    return {
        host: '127.0.0.1',
        port: server.address().port,
        close: () => {
            for (const s of activeSockets) {
                try { s.destroy(); } catch { /* ignore */ }
            }
            activeSockets.clear();
            try { server.close(); } catch { /* ignore */ }
        }
    };
}

/**
 * Starts our own xfrpc-ios `nexus-doh --desktop` private encrypted RFC 8484 DoH server.
 * Listens over HTTPS on `127.0.0.1:<port>/dns-query` with our private TLS certificate.
 */
async function startNexusDohEngine({ dohBin, identityPath, caPath, upstreams, customCaFile = '' }) {
    if (!dohBin || !fs.existsSync(dohBin)) {
        throw new Error('xfrpc-ios nexus-doh binary not available');
    }
    if (!Array.isArray(upstreams) || upstreams.length === 0) {
        throw new Error('nexus-doh requires at least one encrypted upstream');
    }

    const env = { ...process.env };
    if (customCaFile && fs.existsSync(customCaFile)) {
        env.SSL_CERT_FILE = customCaFile;
    }

    const child = spawn(dohBin, ['--desktop'], {
        stdio: ['pipe', 'pipe', 'pipe'],
        env
    });

    let stderrTail = '';
    child.stderr.on('data', (d) => {
        stderrTail = (stderrTail + d.toString('utf8')).slice(-2048);
    });

    const payload = JSON.stringify({
        identity: identityPath,
        port: 0,
        upstreams
    }) + '\n';

    const boundPort = await new Promise((resolve, reject) => {
        let out = '';
        let settled = false;
        const enrichDohErr = (err, { exitCode = null, signal = null } = {}) => {
            if (!err || typeof err !== 'object') return err;
            const diagParts = [
                stderrTail.trim(),
                process.platform === 'darwin' ? collectDarwinBinaryDiagnostics(dohBin, null, [identityPath]) : ''
            ].filter(Boolean);
            return Object.assign(err, {
                exitCode: exitCode ?? child.exitCode ?? null,
                signal: signal ?? child.signalCode ?? null,
                netdStderr: diagParts.join('\n').slice(-4096) || null,
                netdBin: dohBin
            });
        };
        const finish = (err, val) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            child.stdout.off('data', onData);
            child.off('exit', onExit);
            child.off('error', onErr);
            if (err) reject(err);
            else resolve(val);
        };
        const timer = setTimeout(() => {
            finish(enrichDohErr(new Error(`nexus-doh startup timeout${stderrTail ? `: ${stderrTail.trim()}` : ''}`)));
        }, 6000);
        const onData = (chunk) => {
            out += chunk.toString('utf8');
            const nl = out.indexOf('\n');
            if (nl !== -1) {
                const line = out.slice(0, nl).trim();
                try {
                    const parsed = JSON.parse(line);
                    if (Number.isInteger(parsed?.port) && parsed.port > 0) {
                        finish(null, parsed.port);
                    } else {
                        finish(enrichDohErr(new Error(`nexus-doh returned invalid port payload: ${line}`)));
                    }
                } catch (err) {
                    finish(enrichDohErr(new Error(`nexus-doh returned unreadable handshake: ${line}`)));
                }
            }
        };
        const onExit = (code, sig) => {
            const exitLabel = code !== null && code !== undefined ? String(code) : (sig || 'unknown');
            finish(enrichDohErr(
                new Error(`nexus-doh exited (${exitLabel})${stderrTail ? `: ${stderrTail.trim()}` : ''}`),
                { exitCode: code ?? null, signal: sig ?? null }
            ));
        };
        const onErr = (err) => finish(enrichDohErr(err));
        child.stdout.on('data', onData);
        child.once('exit', onExit);
        child.once('error', onErr);
        try {
            child.stdin.write(payload);
        } catch (err) {
            finish(err);
        }
    }).catch((err) => {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
        throw err;
    });

    let closePromise = null;
    const close = () => {
        if (closePromise) return closePromise;
        try { child.stdin.end(); } catch { /* ignore */ }
        closePromise = terminateChildProcess(child);
        return closePromise;
    };

    return {
        host: '127.0.0.1',
        port: boundPort,
        url: `https://127.0.0.1:${boundPort}/dns-query`,
        caPath,
        pid: child.pid || null,
        upstreams,
        close
    };
}

/**
 * Local encrypted RFC 7858 DNS-over-TLS -> RFC 8484 DNS-over-HTTPS bridge.
 * Lets xfrpc-ios `netd` (`libnetd_dot`, fail-closed TLS verified against `dns-ca.pem`)
 * forward every DNS query over TLS directly into our own `nexus-doh` HTTPS engine.
 */
async function startDotToDohBridge({ identityPath, caPath, dohPort }) {
    const identityPem = fs.readFileSync(identityPath, 'utf8');
    const caPem = fs.readFileSync(caPath, 'utf8');
    const agent = new https.Agent({
        ca: caPem,
        servername: 'localhost',
        keepAlive: true,
        maxSockets: 16
    });

    const queryDoh = (wire) => new Promise((resolve, reject) => {
        const req = https.request({
            host: '127.0.0.1',
            port: dohPort,
            path: '/dns-query',
            method: 'POST',
            servername: 'localhost',
            ca: caPem,
            agent,
            timeout: 6500,
            headers: {
                'Content-Type': 'application/dns-message',
                'Accept': 'application/dns-message',
                'Content-Length': wire.length
            }
        }, (res) => {
            const chunks = [];
            let total = 0;
            res.on('data', (c) => {
                total += c.length;
                if (total <= 65535) chunks.push(c);
            });
            res.on('end', () => {
                if (res.statusCode !== 200) {
                    reject(new Error(`DoH HTTP ${res.statusCode}`));
                    return;
                }
                resolve(Buffer.concat(chunks));
            });
        });
        req.on('timeout', () => req.destroy(new Error('DoH query timeout')));
        req.on('error', reject);
        req.end(wire);
    });

    const activeSockets = new Set();
    const server = tls.createServer({
        key: identityPem,
        cert: identityPem,
        minVersion: 'TLSv1.2'
    }, (sock) => {
        activeSockets.add(sock);
        sock.setNoDelay(true);
        let buf = Buffer.alloc(0);
        let closed = false;
        const cleanup = () => {
            if (closed) return;
            closed = true;
            activeSockets.delete(sock);
            try { sock.destroy(); } catch { /* ignore */ }
        };
        sock.on('error', cleanup);
        sock.on('close', cleanup);
        sock.on('data', (chunk) => {
            if (buf.length + chunk.length > 131072) {
                cleanup();
                return;
            }
            buf = Buffer.concat([buf, chunk]);
            while (buf.length >= 2) {
                const msgLen = buf.readUInt16BE(0);
                if (msgLen < 12 || msgLen > 65535) {
                    cleanup();
                    return;
                }
                if (buf.length < 2 + msgLen) break;
                const wire = Buffer.from(buf.subarray(2, 2 + msgLen));
                buf = buf.subarray(2 + msgLen);
                queryDoh(wire)
                    .then((reply) => {
                        if (closed || sock.destroyed) return;
                        const hdr = Buffer.allocUnsafe(2);
                        hdr.writeUInt16BE(reply.length, 0);
                        sock.write(Buffer.concat([hdr, reply]));
                    })
                    .catch(() => {
                        if (closed || sock.destroyed) return;
                        // Return RFC 1035 SERVFAIL matching original TXID/question
                        const sf = Buffer.from(wire);
                        if (sf.length >= 12) {
                            sf[2] = (sf[2] | 0x80) & ~0x02;
                            sf[3] = (sf[3] & 0xf0) | 0x02;
                            sf.writeUInt16BE(0, 6);
                            sf.writeUInt16BE(0, 8);
                            sf.writeUInt16BE(0, 10);
                            const hdr = Buffer.allocUnsafe(2);
                            hdr.writeUInt16BE(sf.length, 0);
                            sock.write(Buffer.concat([hdr, sf]));
                        }
                    });
            }
        });
    });

    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
            server.off('error', reject);
            server.on('error', () => {});
            resolve();
        });
    });

    return {
        host: '127.0.0.1',
        port: server.address().port,
        close: () => {
            for (const s of activeSockets) {
                try { s.destroy(); } catch { /* ignore */ }
            }
            activeSockets.clear();
            try { agent.destroy(); } catch { /* ignore */ }
            try { server.close(); } catch { /* ignore */ }
        }
    };
}

function canPassProxyDirectlyToNetdRouter(proxy, blockUdp, { enforceTargetFirewall = true, udpMode = 'socks5-udp' } = {}) {
    if (!proxy || blockUdp || udpMode === 'udp-over-tcp') return false;
    // Always route netd's upstream through innerRelay (proxy-relay.mjs) when the transport-layer
    // loopback/RFC1918 destination firewall is enabled so even unauthenticated upstream proxies
    // cannot be used to reach localhost, RFC1918, link-local, ULA, or protected loopback ports.
    if (enforceTargetFirewall) return false;
    const kind = normalizeProxyKindForNetd(proxy.kind);
    if (kind !== 'socks5' && kind !== 'http') return false;
    // Never write upstream proxy credentials into netd.ini on disk; chain through in-memory loopback relay instead
    if (proxy.username || proxy.password) return false;
    return true;
}

async function resolveProxyBootstrapIp(host) {
    const raw = String(host || '').trim();
    if (!raw || net.isIP(raw) !== 0) return raw;
    try {
        const res = await dns.lookup(raw, { family: 4 });
        if (res?.address) return res.address;
    } catch {
        // try any family
    }
    try {
        const res = await dns.lookup(raw);
        if (res?.address) return res.address;
    } catch {
        // fallback to hostname
    }
    return raw;
}

/**
 * Pure Node.js TCP<->UDP Bridge implementing xfrpc-ios `0xF1` (UDP_CONN) & `0xF2` (UDP_MUX)
 * length-prefixed framing over TCP -> upstream SOCKS5 UDP ASSOCIATE.
 */
function encodeSocks5UdpPacket(host, port, payload) {
    const addrPart = encodeSocks5Address(host);
    const head = Buffer.concat([
        Buffer.from([0x00, 0x00, 0x00]),
        addrPart,
        Buffer.from([(port >> 8) & 0xff, port & 0xff])
    ]);
    return Buffer.concat([head, payload]);
}

function decodeSocks5UdpPacket(buf) {
    if (!buf || buf.length < 10 || buf[2] !== 0x00) return null;
    const atyp = buf[3];
    let host = '';
    let off = 4;
    if (atyp === 0x01) {
        if (buf.length < off + 6) return null;
        host = `${buf[off]}.${buf[off + 1]}.${buf[off + 2]}.${buf[off + 3]}`;
        off += 4;
    } else if (atyp === 0x03) {
        const len = buf[off];
        off += 1;
        if (buf.length < off + len + 2) return null;
        host = buf.subarray(off, off + len).toString('utf8');
        off += len;
    } else if (atyp === 0x04) {
        if (buf.length < off + 18) return null;
        const parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
        host = parts.join(':');
        off += 16;
    } else {
        return null;
    }
    const port = buf.readUInt16BE(off);
    off += 2;
    return { host, port, payload: buf.subarray(off) };
}

async function readSocksAddr(socket) {
    const atypBuf = await readExact(socket, 1);
    const atyp = atypBuf[0];
    let host = '';
    if (atyp === 0x01) {
        const ip = await readExact(socket, 4);
        host = `${ip[0]}.${ip[1]}.${ip[2]}.${ip[3]}`;
    } else if (atyp === 0x03) {
        const l = (await readExact(socket, 1))[0];
        host = (await readExact(socket, l)).toString('utf8');
    } else if (atyp === 0x04) {
        const ip6 = await readExact(socket, 16);
        const parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(ip6.readUInt16BE(i).toString(16));
        host = parts.join(':');
    } else {
        throw new Error(`Unsupported SOCKS5 ATYP: ${atyp}`);
    }
    const pBuf = await readExact(socket, 2);
    return { atyp, host, port: pBuf.readUInt16BE(0) };
}

function buildSocks5Reply(rep, port = 0) {
    return Buffer.from([
        0x05, rep, 0x00,
        0x01, 127, 0, 0, 1,
        (port >> 8) & 0xff, port & 0xff
    ]);
}

async function openUpstreamUdpAssociate(socksHost, socksPort) {
    const ctrl = net.createConnection({ host: socksHost, port: socksPort, noDelay: true });
    let udp = null;
    try {
        await new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                ctrl.destroy();
                reject(new Error('Upstream local SOCKS5 connect timeout'));
            }, 5000);
            ctrl.once('connect', () => { clearTimeout(timer); resolve(); });
            ctrl.once('error', (err) => { clearTimeout(timer); reject(err); });
        });
        ctrl.write(Buffer.from([0x05, 0x01, 0x00]));
        const greet = await readExact(ctrl, 2);
        if (greet[0] !== 0x05 || greet[1] !== 0x00) {
            throw new Error('Upstream local SOCKS5 rejected no-auth');
        }
        // Bind local UDP first and declare its port in UDP ASSOCIATE (required by xfrpc-ios netd)
        udp = dgram.createSocket('udp4');
        await new Promise((resolve, reject) => {
            udp.once('error', reject);
            udp.bind(0, '127.0.0.1', () => {
                udp.off('error', reject);
                resolve();
            });
        });
        const localPort = udp.address().port;
        const req = Buffer.from([
            0x05, 0x03, 0x00,
            0x01, 127, 0, 0, 1,
            (localPort >> 8) & 0xff, localPort & 0xff
        ]);
        ctrl.write(req);
        const repHead = await readExact(ctrl, 3);
        const bound = await readSocksAddr(ctrl);
        if (repHead[1] !== 0x00 || !bound.port) {
            throw new Error(`UDP ASSOCIATE rejected (${repHead[1]})`);
        }
        const relayHost = (!bound.host || bound.host === '0.0.0.0') ? socksHost : bound.host;
        return { ctrl, udp, relayHost, relayPort: bound.port };
    } catch (err) {
        try { udp?.close(); } catch { /* ignore */ }
        try { ctrl.destroy(); } catch { /* ignore */ }
        throw err;
    }
}

export async function startTcp2UdpBridge(socksHost, socksPort) {
    const activeSockets = new Set();
    const server = net.createServer((client) => {
        activeSockets.add(client);
        let closed = false;
        let upSock = null;
        let upAssoc = null;
        const cleanup = () => {
            if (closed) return;
            closed = true;
            activeSockets.delete(client);
            if (upSock) activeSockets.delete(upSock);
            try { upSock?.destroy(); } catch { /* ignore */ }
            try { upAssoc?.udp?.close(); } catch { /* ignore */ }
            try { upAssoc?.ctrl?.destroy(); } catch { /* ignore */ }
            try { client.destroy(); } catch { /* ignore */ }
        };
        client.on('error', cleanup);
        client.on('close', cleanup);

        (async () => {
            try {
                const head = await readExact(client, 2);
                if (head[0] !== 0x05) {
                    cleanup();
                    return;
                }
                const nMethods = head[1];
                await readExact(client, nMethods);
                client.write(Buffer.from([0x05, 0x00]));

                const reqHead = await readExact(client, 3);
                if (reqHead[0] !== 0x05) {
                    cleanup();
                    return;
                }
                const cmd = reqHead[1];
                const dst = await readSocksAddr(client);

                if (cmd === 0x01) {
                    const up = net.createConnection({ host: socksHost, port: socksPort, noDelay: true });
                    upSock = up;
                    activeSockets.add(up);
                    up.once('close', () => activeSockets.delete(up));
                    up.once('connect', () => {
                        up.write(Buffer.from([0x05, 0x01, 0x00]));
                    });
                    await readExact(up, 2);
                    const hostPart = encodeSocks5Address(dst.host);
                    up.write(Buffer.concat([
                        Buffer.from([0x05, 0x01, 0x00]),
                        hostPart,
                        Buffer.from([(dst.port >> 8) & 0xff, dst.port & 0xff])
                    ]));
                    const r = await readExact(up, 3);
                    await readSocksAddr(up);
                    if (r[1] !== 0x00) {
                        client.write(buildSocks5Reply(r[1]));
                        up.destroy();
                        cleanup();
                        return;
                    }
                    client.write(buildSocks5Reply(0x00));
                    if (client.__rxBuf?.length) {
                        up.write(client.__rxBuf);
                        client.__rxBuf = Buffer.alloc(0);
                    }
                    if (up.__rxBuf?.length) {
                        client.write(up.__rxBuf);
                        up.__rxBuf = Buffer.alloc(0);
                    }
                    client.pipe(up);
                    up.pipe(client);
                    up.on('error', cleanup);
                    up.on('close', cleanup);
                    return;
                }

                if (cmd !== 0xf1 && cmd !== 0xf2) {
                    client.write(buildSocks5Reply(0x07));
                    cleanup();
                    return;
                }

                upAssoc = await openUpstreamUdpAssociate(socksHost, socksPort);
                if (closed || client.destroyed) {
                    cleanup();
                    return;
                }
                client.write(buildSocks5Reply(0x00));
                upAssoc.ctrl.on('close', cleanup);
                upAssoc.ctrl.on('error', cleanup);
                upAssoc.udp.on('error', cleanup);

                upAssoc.udp.on('message', (msg) => {
                    if (closed || client.destroyed) return;
                    const decoded = decodeSocks5UdpPacket(msg);
                    if (!decoded) return;
                    try {
                        if (cmd === 0xf1) {
                            const frame = Buffer.allocUnsafe(2 + decoded.payload.length);
                            frame.writeUInt16BE(decoded.payload.length, 0);
                            decoded.payload.copy(frame, 2);
                            client.write(frame);
                        } else {
                            // xfrpc-ios 0xF2 (S5_UDP_MUX) inner body is ATYP + ADDR + PORT + PAYLOAD (no 3-byte RSV/FRAG prefix)
                            const s5 = encodeSocks5UdpPacket(decoded.host, decoded.port, decoded.payload);
                            const muxBody = s5.subarray(3);
                            const frame = Buffer.allocUnsafe(2 + muxBody.length);
                            frame.writeUInt16BE(muxBody.length, 0);
                            muxBody.copy(frame, 2);
                            client.write(frame);
                        }
                    } catch {
                        cleanup();
                    }
                });

                let rxBuf = client.__rxBuf || Buffer.alloc(0);
                client.__rxBuf = Buffer.alloc(0);
                const flushFrames = () => {
                    while (rxBuf.length >= 2) {
                        const len = rxBuf.readUInt16BE(0);
                        if (len === 0 || len > 65507) {
                            cleanup();
                            return;
                        }
                        if (rxBuf.length < 2 + len) break;
                        const body = rxBuf.subarray(2, 2 + len);
                        rxBuf = rxBuf.subarray(2 + len);
                        if (closed) return;
                        try {
                            if (cmd === 0xf1) {
                                if (!dst.port) continue;
                                const pkt = encodeSocks5UdpPacket(dst.host, dst.port, body);
                                upAssoc.udp.send(pkt, upAssoc.relayPort, upAssoc.relayHost);
                            } else {
                                const hasRfc1928Prefix = body.length >= 10
                                    && body[0] === 0x00
                                    && body[1] === 0x00
                                    && body[2] === 0x00
                                    && (body[3] === 0x01 || body[3] === 0x03 || body[3] === 0x04);
                                const pkt = hasRfc1928Prefix
                                    ? body
                                    : Buffer.concat([Buffer.from([0x00, 0x00, 0x00]), body]);
                                const parsed = decodeSocks5UdpPacket(pkt);
                                if (!parsed || !parsed.port) continue;
                                upAssoc.udp.send(pkt, upAssoc.relayPort, upAssoc.relayHost);
                            }
                        } catch {
                            // ignore transient send errors on closing UDP socket
                        }
                    }
                };
                flushFrames();
                client.on('data', (chunk) => {
                    if (closed) return;
                    if (rxBuf.length + chunk.length > 1048576) {
                        cleanup();
                        return;
                    }
                    rxBuf = rxBuf.length > 0 ? Buffer.concat([rxBuf, chunk]) : chunk;
                    flushFrames();
                });
            } catch {
                try {
                    if (!closed && !client.destroyed) {
                        client.write(buildSocks5Reply(0x01));
                        client.end();
                    }
                } catch { /* ignore */ }
                cleanup();
            }
        })();
    });

    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
            server.off('error', reject);
            server.on('error', () => {});
            resolve();
        });
    });

    const port = server.address().port;
    return {
        host: '127.0.0.1',
        port,
        close: () => {
            for (const s of activeSockets) {
                try { s.destroy(); } catch { /* ignore */ }
            }
            activeSockets.clear();
            try { server.close(); } catch { /* ignore */ }
        }
    };
}

const PERSISTENT_DOH_QUERY_TIMEOUT_MS = 12000;
const PERSISTENT_DOH_HANDSHAKE_TIMEOUT_MS = 10000;
const PERSISTENT_DOH_HEDGE_DELAY_MS = 1200;
const PERSISTENT_DOH_PING_INTERVAL_MS = 25000;
const PERSISTENT_DOH_MIN_POSITIVE_TTL_SEC = 30;
const PERSISTENT_DOH_MAX_POSITIVE_TTL_SEC = 600;
const PERSISTENT_DOH_STALE_GRACE_SEC = 300;
const PERSISTENT_DOH_STALE_ON_ERROR_SEC = 3600;
const PERSISTENT_DOH_MIN_NEGATIVE_TTL_SEC = 15;
const PERSISTENT_DOH_MAX_NEGATIVE_TTL_SEC = 60;
const PERSISTENT_DOH_MAX_CACHE_ENTRIES = 512;
const PERSISTENT_DOH_DISK_FLUSH_DEBOUNCE_MS = 1200;

function buildScopedDnsCacheFilePath(runtimeRoot, { profileId = '', proxy = null, endpoints = [] } = {}) {
    if (!runtimeRoot || !proxy?.host || !proxy?.port) return null;
    try {
        const cacheDir = path.join(runtimeRoot, 'dns-cache');
        ensurePrivateDirectory(cacheDir, { requireOwner: true });
        if (process.platform === 'darwin') stripDarwinQuarantineAndAcl(cacheDir);
        const epSig = (endpoints || [])
            .map((e) => (e?.kind === 'doh' ? e.url : e?.netdSpec || `${e?.host}:${e?.port}`))
            .join(',');
        // Scope strictly by profile + exit proxy identity (hashed, never storing credentials)
        // so different exits/countries never share GeoDNS answers.
        const scopeKey = [
            String(profileId || 'default'),
            normalizeProxyKindForNetd(proxy.kind),
            String(proxy.host || '').trim().toLowerCase(),
            String(proxy.port || ''),
            String(proxy.username || ''),
            epSig
        ].join('|');
        const hash = crypto.createHash('sha256').update(scopeKey).digest('hex').slice(0, 24);
        return path.join(cacheDir, `dns-${hash}.json`);
    } catch {
        return null;
    }
}

export function parseDnsQuestionKey(wire) {
    if (!Buffer.isBuffer(wire) || wire.length < 17) return null;
    const txid = wire.readUInt16BE(0);
    const qdcount = wire.readUInt16BE(4);
    if (qdcount !== 1) return null;
    let off = 12;
    const labels = [];
    while (off < wire.length) {
        const len = wire[off];
        if (len === 0) {
            off += 1;
            break;
        }
        if ((len & 0xc0) !== 0 || off + 1 + len > wire.length) return null;
        labels.push(wire.subarray(off + 1, off + 1 + len).toString('ascii').toLowerCase());
        off += 1 + len;
        if (labels.length > 128) return null;
    }
    if (off + 4 > wire.length) return null;
    const qtype = wire.readUInt16BE(off);
    const qclass = wire.readUInt16BE(off + 2);
    const qname = labels.join('.');
    return {
        txid,
        qname,
        qtype,
        qclass,
        key: `${qname}\0${qtype}\0${qclass}`
    };
}

function skipDnsName(buf, startOff) {
    let off = startOff;
    let steps = 0;
    while (off < buf.length && steps < 128) {
        steps += 1;
        const len = buf[off];
        if (len === 0) return off + 1;
        if ((len & 0xc0) === 0xc0) {
            return off + 2 <= buf.length ? off + 2 : -1;
        }
        if ((len & 0xc0) !== 0) return -1;
        off += 1 + len;
    }
    return -1;
}

export function parseDnsReplyMeta(reply) {
    if (!Buffer.isBuffer(reply) || reply.length < 12) return null;
    const flags = reply.readUInt16BE(2);
    const qr = (flags & 0x8000) !== 0;
    if (!qr) return null;
    const tc = (flags & 0x0200) !== 0;
    const rcode = flags & 0x0f;
    const qdcount = reply.readUInt16BE(4);
    const ancount = reply.readUInt16BE(6);
    const nscount = reply.readUInt16BE(8);

    let off = 12;
    for (let i = 0; i < qdcount; i += 1) {
        off = skipDnsName(reply, off);
        if (off < 0 || off + 4 > reply.length) return { qr, tc, rcode, ancount, nscount, minTtlSec: null };
        off += 4;
    }

    let minAnswerTtl = null;
    for (let i = 0; i < ancount; i += 1) {
        off = skipDnsName(reply, off);
        if (off < 0 || off + 10 > reply.length) break;
        const ttl = reply.readUInt32BE(off + 4);
        const rdlen = reply.readUInt16BE(off + 8);
        off += 10 + rdlen;
        if (off > reply.length) break;
        if (minAnswerTtl === null || ttl < minAnswerTtl) minAnswerTtl = ttl;
    }

    let minAuthTtl = null;
    if (ancount === 0) {
        for (let i = 0; i < nscount; i += 1) {
            off = skipDnsName(reply, off);
            if (off < 0 || off + 10 > reply.length) break;
            const ttl = reply.readUInt32BE(off + 4);
            const rdlen = reply.readUInt16BE(off + 8);
            off += 10 + rdlen;
            if (off > reply.length) break;
            if (minAuthTtl === null || ttl < minAuthTtl) minAuthTtl = ttl;
        }
    }

    return {
        qr,
        tc,
        rcode,
        ancount,
        nscount,
        minTtlSec: ancount > 0 ? minAnswerTtl : minAuthTtl
    };
}

export function normalizeIpLookupKey(rawIp) {
    const clean = String(rawIp || '').trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
    const ipVer = net.isIP(clean);
    if (ipVer === 4) return clean;
    if (ipVer !== 6) return '';
    const sides = clean.split('::');
    if (sides.length > 2) return clean;
    const parseSide = (part) => {
        if (!part) return [];
        const tokens = part.split(':');
        const words = [];
        for (let i = 0; i < tokens.length; i += 1) {
            const tok = tokens[i];
            if (tok.includes('.')) {
                if (i !== tokens.length - 1 || net.isIP(tok) !== 4) return null;
                const octs = tok.split('.').map((n) => Number.parseInt(n, 10));
                words.push((octs[0] << 8) | octs[1], (octs[2] << 8) | octs[3]);
            } else {
                if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
                words.push(Number.parseInt(tok, 16));
            }
        }
        return words;
    };
    const left = parseSide(sides[0]);
    if (!left) return clean;
    let groups;
    if (sides.length === 1) {
        if (left.length !== 8) return clean;
        groups = left;
    } else {
        const right = parseSide(sides[1]);
        if (!right) return clean;
        const missing = 8 - (left.length + right.length);
        if (missing < 1) return clean;
        groups = [...left, ...new Array(missing).fill(0), ...right];
    }
    return groups.map((g) => g.toString(16)).join(':');
}

export function extractDnsAnswerIps(reply) {
    if (!Buffer.isBuffer(reply) || reply.length < 12) return null;
    const flags = reply.readUInt16BE(2);
    const qr = (flags & 0x8000) !== 0;
    const tc = (flags & 0x0200) !== 0;
    const rcode = flags & 0x0f;
    if (!qr || tc || rcode !== 0) return null;
    const parsedQ = parseDnsQuestionKey(reply);
    const qname = parsedQ?.qname ? parsedQ.qname.replace(/\.+$/, '') : '';
    const qdcount = reply.readUInt16BE(4);
    const ancount = reply.readUInt16BE(6);
    if (!qname || ancount <= 0) return null;

    let off = 12;
    for (let i = 0; i < qdcount; i += 1) {
        off = skipDnsName(reply, off);
        if (off < 0 || off + 4 > reply.length) return null;
        off += 4;
    }

    const ips = [];
    const seen = new Set();
    for (let i = 0; i < ancount; i += 1) {
        off = skipDnsName(reply, off);
        if (off < 0 || off + 10 > reply.length) break;
        const rrType = reply.readUInt16BE(off);
        const rrClass = reply.readUInt16BE(off + 2);
        const rdlen = reply.readUInt16BE(off + 8);
        const rdataStart = off + 10;
        const rdataEnd = rdataStart + rdlen;
        if (rdataEnd > reply.length) break;
        if (rrClass === 1 && rrType === 1 && rdlen === 4) {
            const ip = `${reply[rdataStart]}.${reply[rdataStart + 1]}.${reply[rdataStart + 2]}.${reply[rdataStart + 3]}`;
            if (!seen.has(ip)) {
                seen.add(ip);
                ips.push(ip);
            }
        } else if (rrClass === 1 && rrType === 28 && rdlen === 16) {
            const parts = [];
            for (let k = 0; k < 16; k += 2) {
                parts.push(reply.readUInt16BE(rdataStart + k).toString(16));
            }
            const ip = parts.join(':');
            if (!seen.has(ip)) {
                seen.add(ip);
                ips.push(ip);
            }
        }
        off = rdataEnd;
    }
    return ips.length > 0 ? { qname, ips } : null;
}

function rewriteDnsTxid(reply, txid) {
    const out = Buffer.from(reply);
    if (out.length >= 2) out.writeUInt16BE(txid & 0xffff, 0);
    return out;
}

function buildDnsServfail(wire) {
    const sf = Buffer.from(wire);
    if (sf.length >= 12) {
        sf[2] = (sf[2] | 0x80) & ~0x02;
        sf[3] = (sf[3] & 0xf0) | 0x02;
        sf.writeUInt16BE(0, 6);
        sf.writeUInt16BE(0, 8);
        sf.writeUInt16BE(0, 10);
    }
    return sf;
}

/**
 * Synthesizes an RFC 6761 compliant local DNS response for `localhost` / `*.localhost`
 * so `libnetd_dot` resolves `localhost` to 127.0.0.1 / ::1 locally without hitting public DoH
 * (which returns NXDOMAIN and turns OAuth loopback callbacks into "Server Not Found").
 */
export function buildSyntheticLocalhostDnsReply(wire, parsed) {
    if (!Buffer.isBuffer(wire) || wire.length < 12 || !parsed) return null;
    const qname = String(parsed.qname || '').toLowerCase().replace(/\.+$/, '');
    if (qname !== 'localhost' && !qname.endsWith('.localhost')) return null;
    if (parsed.qclass !== 1) return null; // IN

    // Locate end of Question section so we can echo the exact wire question bytes
    const qNameEnd = skipDnsName(wire, 12);
    if (qNameEnd < 0 || qNameEnd + 4 > wire.length) return null;
    const questionBuf = wire.subarray(12, qNameEnd + 4);

    let rdata = null;
    let answerType = parsed.qtype;
    if (parsed.qtype === 1) { // A
        rdata = Buffer.from([127, 0, 0, 1]);
    } else if (parsed.qtype === 28) { // AAAA
        rdata = Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    } else {
        // NODATA (NOERROR, 0 answers) for HTTPS/SVCB/etc. on localhost
        const hdr = Buffer.alloc(12);
        hdr.writeUInt16BE(parsed.txid & 0xffff, 0);
        hdr.writeUInt16BE(0x8180, 2); // QR=1, RD=1, RA=1, RCODE=0
        hdr.writeUInt16BE(1, 4); // QDCOUNT=1
        hdr.writeUInt16BE(0, 6); // ANCOUNT=0
        hdr.writeUInt16BE(0, 8);
        hdr.writeUInt16BE(0, 10);
        return Buffer.concat([hdr, questionBuf]);
    }

    const hdr = Buffer.alloc(12);
    hdr.writeUInt16BE(parsed.txid & 0xffff, 0);
    hdr.writeUInt16BE(0x8180, 2); // QR=1, RD=1, RA=1, RCODE=0
    hdr.writeUInt16BE(1, 4); // QDCOUNT=1
    hdr.writeUInt16BE(1, 6); // ANCOUNT=1
    hdr.writeUInt16BE(0, 8);
    hdr.writeUInt16BE(0, 10);

    const ans = Buffer.alloc(12 + rdata.length);
    ans.writeUInt16BE(0xc00c, 0); // Name pointer to offset 12 (question name)
    ans.writeUInt16BE(answerType, 2);
    ans.writeUInt16BE(1, 4); // CLASS IN
    ans.writeUInt32BE(60, 6); // TTL 60s
    ans.writeUInt16BE(rdata.length, 10);
    rdata.copy(ans, 12);

    return Buffer.concat([hdr, questionBuf, ans]);
}

/**
 * Synthesizes an RFC 4074 NODATA (NOERROR, ANCOUNT=0) response for non-localhost AAAA queries
 * when the profile runs on an IPv4-only proxy exit (`ipv4Only=true`), preventing `libnetd_dot`
 * from resolving IPv6-only probe domains (e.g. `brunhild.challenges.cloudflare.com`) to IPv6
 * literals that IPv4-only upstream SOCKS5 proxies forcibly reset.
 */
export function buildSyntheticIpv4OnlyAaaaNoDataReply(wire, parsed) {
    if (!Buffer.isBuffer(wire) || wire.length < 12 || !parsed) return null;
    if (parsed.qclass !== 1 || parsed.qtype !== 28) return null; // Only IN AAAA
    const qname = String(parsed.qname || '').toLowerCase().replace(/\.+$/, '');
    if (!qname || qname === 'localhost' || qname.endsWith('.localhost')) return null;

    const qNameEnd = skipDnsName(wire, 12);
    if (qNameEnd < 0 || qNameEnd + 4 > wire.length) return null;
    const questionBuf = wire.subarray(12, qNameEnd + 4);

    const hdr = Buffer.alloc(12);
    hdr.writeUInt16BE(parsed.txid & 0xffff, 0);
    hdr.writeUInt16BE(0x8180, 2); // QR=1, RD=1, RA=1, RCODE=0 (NOERROR)
    hdr.writeUInt16BE(1, 4);      // QDCOUNT=1
    hdr.writeUInt16BE(0, 6);      // ANCOUNT=0 (NODATA)
    hdr.writeUInt16BE(0, 8);
    hdr.writeUInt16BE(0, 10);
    return Buffer.concat([hdr, questionBuf]);
}

function createProxyTunnelledUpstreamClient(ep, { proxy, resolvedProxyHost, customCaPem, onAuxiliaryPort = null }) {
    let closed = false;
    let h2Session = null;
    let h2ConnectPromise = null;
    let forceHttp1 = false;
    let h1Tunnel = null;
    let h1TunnelPromise = null;
    let h1Agent = null;
    let dotSock = null;
    let dotConnectPromise = null;
    let dotRxBuf = Buffer.alloc(0);
    let dotNextTxid = 1;
    const dotPending = new Map();
    let consecutiveFailures = 0;
    let unhealthyUntil = 0;
    let lastUsedMs = 0;
    const isIpSni = net.isIP(ep.sni) !== 0;

    const parsedDohUrl = ep.kind === 'doh' ? new URL(ep.url) : null;
    const dohPath = parsedDohUrl ? `${parsedDohUrl.pathname}${parsedDohUrl.search || ''}` : '/dns-query';

    const dropH2 = (target) => {
        if (target && h2Session !== target) return;
        const s = h2Session;
        h2Session = null;
        if (s) {
            try { s.destroy(); } catch { /* ignore */ }
        }
    };

    const failAllDotPending = (err) => {
        for (const [id, entry] of dotPending.entries()) {
            dotPending.delete(id);
            clearTimeout(entry.timer);
            entry.reject(err);
        }
    };

    const dropDot = (target, err = new Error('DoT upstream socket closed')) => {
        if (target && dotSock !== target) return;
        const s = dotSock;
        dotSock = null;
        dotRxBuf = Buffer.alloc(0);
        if (s) {
            try { s.destroy(); } catch { /* ignore */ }
        }
        failAllDotPending(err);
    };

    const pingTimer = ep.kind === 'doh'
        ? setInterval(() => {
            if (closed || !h2Session || h2Session.closed || h2Session.destroyed) return;
            const sess = h2Session;
            let pingDone = false;
            const t = setTimeout(() => {
                if (!pingDone) {
                    pingDone = true;
                    dropH2(sess);
                }
            }, 5000);
            t.unref?.();
            try {
                sess.ping((err) => {
                    if (pingDone) return;
                    pingDone = true;
                    clearTimeout(t);
                    if (err) dropH2(sess);
                });
            } catch {
                if (!pingDone) {
                    pingDone = true;
                    clearTimeout(t);
                }
                dropH2(sess);
            }
        }, PERSISTENT_DOH_PING_INTERVAL_MS)
        : null;
    pingTimer?.unref?.();

    const dialVerifiedTlsThroughProxy = async (alpnProtocols, timeoutMs = PERSISTENT_DOH_HANDSHAKE_TIMEOUT_MS) => {
        const proxySock = await dialTargetThroughProxy(proxy, resolvedProxyHost, ep.host, ep.port, timeoutMs);
        proxySock.on('error', () => {});
        proxySock.setNoDelay?.(true);
        proxySock.setKeepAlive?.(true, 15000);
        if (proxySock.__rxBuf?.length) {
            proxySock.unshift(proxySock.__rxBuf);
            proxySock.__rxBuf = Buffer.alloc(0);
        }
        const tlsSock = tls.connect({
            socket: proxySock,
            servername: isIpSni ? undefined : ep.sni,
            checkServerIdentity: (_host, cert) => tls.checkServerIdentity(ep.sni, cert),
            ALPNProtocols: alpnProtocols,
            ...(customCaPem ? { ca: customCaPem } : {}),
            rejectUnauthorized: true
        });
        tlsSock.on('error', () => {});
        tlsSock.setNoDelay?.(true);
        await new Promise((resolve, reject) => {
            let settled = false;
            const finish = (err) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                tlsSock.off('secureConnect', onConnect);
                tlsSock.off('error', onErr);
                tlsSock.off('close', onClose);
                if (err) {
                    try { tlsSock.destroy(); } catch { /* ignore */ }
                    try { proxySock.destroy(); } catch { /* ignore */ }
                    reject(err);
                } else {
                    resolve();
                }
            };
            const timer = setTimeout(() => finish(new Error(`TLS handshake timeout for ${ep.sni}`)), timeoutMs);
            const onConnect = () => finish(null);
            const onErr = (err) => finish(err);
            const onClose = () => finish(new Error(`TLS socket closed during handshake for ${ep.sni}`));
            tlsSock.once('secureConnect', onConnect);
            tlsSock.once('error', onErr);
            tlsSock.once('close', onClose);
        });
        if (closed) {
            try { tlsSock.destroy(); } catch { /* ignore */ }
            throw new Error('DNS client closed');
        }
        return tlsSock;
    };

    const ensureH1Pool = async () => {
        if (h1Tunnel && h1Agent) return { tunnel: h1Tunnel, agent: h1Agent };
        if (h1TunnelPromise) return h1TunnelPromise;
        h1TunnelPromise = (async () => {
            const tunnel = await startProxyUplinkTunnel(proxy, resolvedProxyHost, ep.host, ep.port);
            if (closed) {
                try { tunnel.close(); } catch { /* ignore */ }
                throw new Error('DNS client closed');
            }
            const agent = new https.Agent({
                keepAlive: true,
                keepAliveMsecs: 20000,
                maxSockets: 6,
                scheduling: 'lifo',
                servername: isIpSni ? undefined : ep.sni,
                checkServerIdentity: (_host, cert) => tls.checkServerIdentity(ep.sni, cert),
                ...(customCaPem ? { ca: customCaPem } : {}),
                rejectUnauthorized: true
            });
            h1Tunnel = tunnel;
            h1Agent = agent;
            if (typeof onAuxiliaryPort === 'function' && Number.isInteger(tunnel?.port) && tunnel.port > 0) {
                try { onAuxiliaryPort(tunnel.port); } catch { /* ignore */ }
            }
            return { tunnel, agent };
        })().finally(() => {
            h1TunnelPromise = null;
        });
        return h1TunnelPromise;
    };

    const queryViaH1 = async (wire, timeoutMs) => {
        const { tunnel, agent } = await ensureH1Pool();
        return await new Promise((resolve, reject) => {
            let settled = false;
            const finish = (err, val) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                if (err) reject(err);
                else resolve(val);
            };
            const req = https.request({
                host: '127.0.0.1',
                port: tunnel.port,
                path: dohPath,
                method: 'POST',
                servername: isIpSni ? undefined : ep.sni,
                checkServerIdentity: (_host, cert) => tls.checkServerIdentity(ep.sni, cert),
                ...(customCaPem ? { ca: customCaPem } : {}),
                rejectUnauthorized: true,
                agent,
                headers: {
                    'Host': parsedDohUrl.host,
                    'Content-Type': 'application/dns-message',
                    'Accept': 'application/dns-message',
                    'Content-Length': wire.length
                }
            }, (res) => {
                const chunks = [];
                let total = 0;
                res.on('data', (c) => {
                    total += c.length;
                    if (total <= 65535) chunks.push(c);
                });
                res.on('end', () => {
                    if (res.statusCode !== 200) {
                        finish(new Error(`DoH H1 HTTP ${res.statusCode}`));
                        return;
                    }
                    const body = Buffer.concat(chunks);
                    if (body.length < 12) {
                        finish(new Error('DoH H1 short DNS reply'));
                        return;
                    }
                    lastUsedMs = Date.now();
                    finish(null, body);
                });
                res.on('error', (err) => finish(err));
            });
            const timer = setTimeout(() => {
                try { req.destroy(new Error('DoH H1 query timeout')); } catch { /* ignore */ }
                finish(new Error('DoH H1 query timeout'));
            }, timeoutMs);
            req.on('error', (err) => finish(err));
            req.end(wire);
        });
    };

    const ensureH2Session = async (timeoutMs = PERSISTENT_DOH_HANDSHAKE_TIMEOUT_MS) => {
        if (forceHttp1) return { session: null, reused: false, useH1: true };
        if (h2Session && !h2Session.closed && !h2Session.destroyed) {
            return { session: h2Session, reused: true, useH1: false };
        }
        if (h2ConnectPromise) {
            const sess = await h2ConnectPromise;
            if (forceHttp1 || !sess) return { session: null, reused: false, useH1: true };
            return { session: sess, reused: false, useH1: false };
        }
        h2ConnectPromise = (async () => {
            const tlsSock = await dialVerifiedTlsThroughProxy(['h2', 'http/1.1'], timeoutMs);
            if (tlsSock.alpnProtocol !== 'h2') {
                forceHttp1 = true;
                try { tlsSock.destroy(); } catch { /* ignore */ }
                await ensureH1Pool();
                return null;
            }
            const sess = http2.connect(parsedDohUrl.origin, {
                createConnection: () => tlsSock
            });
            sess.on('error', () => dropH2(sess));
            sess.on('close', () => dropH2(sess));
            sess.on('goaway', () => dropH2(sess));
            if (closed) {
                try { sess.destroy(); } catch { /* ignore */ }
                throw new Error('DNS client closed');
            }
            h2Session = sess;
            lastUsedMs = Date.now();
            return sess;
        })().finally(() => {
            h2ConnectPromise = null;
        });
        const sess = await h2ConnectPromise;
        if (forceHttp1 || !sess) return { session: null, reused: false, useH1: true };
        return { session: sess, reused: false, useH1: false };
    };

    const runH2Request = (sess, wire, timeoutMs) => new Promise((resolve, reject) => {
        if (!sess || sess.closed || sess.destroyed) {
            reject(new Error('DoH H2 session closed'));
            return;
        }
        let settled = false;
        let req = null;
        const finish = (err, val) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            if (err) reject(err);
            else resolve(val);
        };
        const timer = setTimeout(() => {
            try { req?.close(http2.constants.NGHTTP2_CANCEL); } catch { /* ignore */ }
            finish(new Error('DoH H2 query timeout'));
        }, timeoutMs);
        try {
            req = sess.request({
                ':method': 'POST',
                ':path': dohPath,
                'content-type': 'application/dns-message',
                'accept': 'application/dns-message',
                'content-length': String(wire.length)
            });
        } catch (err) {
            finish(err);
            return;
        }
        let status = 0;
        const chunks = [];
        let total = 0;
        req.on('response', (headers) => {
            status = Number(headers[':status'] || 0);
        });
        req.on('data', (c) => {
            total += c.length;
            if (total <= 65535) chunks.push(c);
        });
        req.on('end', () => {
            if (status !== 200) {
                finish(new Error(`DoH H2 HTTP ${status || 'unknown'}`));
                return;
            }
            const body = Buffer.concat(chunks);
            if (body.length < 12) {
                finish(new Error('DoH H2 short DNS reply'));
                return;
            }
            lastUsedMs = Date.now();
            finish(null, body);
        });
        req.on('error', (err) => finish(err));
        req.on('close', () => {
            if (!settled) finish(new Error('DoH H2 stream closed before response'));
        });
        req.end(wire);
    });

    const ensureDotSocket = async (timeoutMs = PERSISTENT_DOH_HANDSHAKE_TIMEOUT_MS) => {
        if (dotSock && !dotSock.destroyed && dotSock.writable) {
            return { sock: dotSock, reused: true };
        }
        if (dotConnectPromise) {
            const s = await dotConnectPromise;
            return { sock: s, reused: false };
        }
        dotConnectPromise = (async () => {
            const tlsSock = await dialVerifiedTlsThroughProxy(['dot'], timeoutMs);
            dotSock = tlsSock;
            dotRxBuf = Buffer.alloc(0);
            lastUsedMs = Date.now();
            tlsSock.on('data', (chunk) => {
                if (dotSock !== tlsSock) return;
                if (dotRxBuf.length + chunk.length > 262144) {
                    dropDot(tlsSock, new Error('DoT receive buffer overflow'));
                    return;
                }
                dotRxBuf = Buffer.concat([dotRxBuf, chunk]);
                while (dotRxBuf.length >= 2) {
                    const msgLen = dotRxBuf.readUInt16BE(0);
                    if (msgLen < 12 || msgLen > 65535) {
                        dropDot(tlsSock, new Error('DoT invalid frame length'));
                        return;
                    }
                    if (dotRxBuf.length < 2 + msgLen) break;
                    const msg = Buffer.from(dotRxBuf.subarray(2, 2 + msgLen));
                    dotRxBuf = dotRxBuf.subarray(2 + msgLen);
                    const replyTxid = msg.readUInt16BE(0);
                    const entry = dotPending.get(replyTxid);
                    if (entry) {
                        dotPending.delete(replyTxid);
                        clearTimeout(entry.timer);
                        lastUsedMs = Date.now();
                        entry.resolve(rewriteDnsTxid(msg, entry.origTxid));
                    }
                }
            });
            tlsSock.on('error', (err) => dropDot(tlsSock, err));
            tlsSock.on('close', () => dropDot(tlsSock, new Error('DoT socket closed')));
            return tlsSock;
        })().finally(() => {
            dotConnectPromise = null;
        });
        const s = await dotConnectPromise;
        return { sock: s, reused: false };
    };

    const runDotRequest = (sock, wire, timeoutMs) => new Promise((resolve, reject) => {
        if (!sock || sock.destroyed || !sock.writable) {
            reject(new Error('DoT socket not writable'));
            return;
        }
        const origTxid = wire.readUInt16BE(0);
        let upTxid = 0;
        for (let tries = 0; tries < 256; tries += 1) {
            dotNextTxid = (dotNextTxid % 65535) + 1;
            if (!dotPending.has(dotNextTxid)) {
                upTxid = dotNextTxid;
                break;
            }
        }
        if (!upTxid) {
            reject(new Error('DoT TXID pool exhausted'));
            return;
        }
        const framed = Buffer.allocUnsafe(2 + wire.length);
        framed.writeUInt16BE(wire.length, 0);
        wire.copy(framed, 2);
        framed.writeUInt16BE(upTxid, 2);

        const timer = setTimeout(() => {
            dotPending.delete(upTxid);
            reject(new Error('DoT query timeout'));
        }, timeoutMs);
        dotPending.set(upTxid, { origTxid, resolve, reject, timer });
        try {
            sock.write(framed);
        } catch (err) {
            dotPending.delete(upTxid);
            clearTimeout(timer);
            reject(err);
        }
    });

    const query = async (wire, timeoutMs = PERSISTENT_DOH_QUERY_TIMEOUT_MS) => {
        if (closed) throw new Error('DNS client closed');
        const startedAt = Date.now();
        try {
            let reply;
            if (ep.kind === 'doh') {
                const { session, reused, useH1 } = await ensureH2Session(timeoutMs);
                if (useH1) {
                    const rem = Math.max(1500, timeoutMs - (Date.now() - startedAt));
                    reply = await queryViaH1(wire, rem);
                } else {
                    const rem = Math.max(1500, timeoutMs - (Date.now() - startedAt));
                    try {
                        reply = await runH2Request(session, wire, rem);
                    } catch (err) {
                        dropH2(session);
                        const retryRem = timeoutMs - (Date.now() - startedAt);
                        if (!reused || retryRem < 1800) throw err;
                        const fresh = await ensureH2Session(retryRem);
                        const rem2 = Math.max(1500, timeoutMs - (Date.now() - startedAt));
                        reply = fresh.useH1
                            ? await queryViaH1(wire, rem2)
                            : await runH2Request(fresh.session, wire, rem2);
                    }
                }
            } else {
                const { sock, reused } = await ensureDotSocket(timeoutMs);
                const rem = Math.max(1500, timeoutMs - (Date.now() - startedAt));
                try {
                    reply = await runDotRequest(sock, wire, rem);
                } catch (err) {
                    dropDot(sock, err);
                    const retryRem = timeoutMs - (Date.now() - startedAt);
                    if (!reused || retryRem < 1800) throw err;
                    const fresh = await ensureDotSocket(retryRem);
                    const rem2 = Math.max(1500, timeoutMs - (Date.now() - startedAt));
                    reply = await runDotRequest(fresh.sock, wire, rem2);
                }
            }
            const meta = parseDnsReplyMeta(reply);
            if (!meta || (meta.rcode !== 0 && meta.rcode !== 3)) {
                throw new Error(`DNS upstream returned RCODE ${meta ? meta.rcode : 'invalid'}`);
            }
            consecutiveFailures = 0;
            unhealthyUntil = 0;
            return reply;
        } catch (err) {
            consecutiveFailures += 1;
            if (consecutiveFailures >= 2) {
                unhealthyUntil = Date.now() + Math.min(30000, 4000 * consecutiveFailures);
            }
            throw err;
        }
    };

    const warm = async () => {
        if (closed) return;
        try {
            if (ep.kind === 'doh') {
                await ensureH2Session(PERSISTENT_DOH_HANDSHAKE_TIMEOUT_MS);
            } else {
                await ensureDotSocket(PERSISTENT_DOH_HANDSHAKE_TIMEOUT_MS);
            }
        } catch {
            // Non-blocking warmup; failures are handled cleanly on live queries
        }
    };

    const close = () => {
        if (closed) return;
        closed = true;
        if (pingTimer) clearInterval(pingTimer);
        dropH2();
        dropDot(null, new Error('DNS client closed'));
        try { h1Agent?.destroy(); } catch { /* ignore */ }
        try { h1Tunnel?.close(); } catch { /* ignore */ }
        h1Agent = null;
        h1Tunnel = null;
    };

    return {
        ep,
        query,
        warm,
        close,
        getAuxiliaryPorts: () => collectValidLoopbackPorts(h1Tunnel?.port),
        isHealthy: () => Date.now() >= unhealthyUntil,
        getStats: () => ({ consecutiveFailures, unhealthyUntil, lastUsedMs, forceHttp1 })
    };
}

/**
 * High-performance persistent proxy-tunnelled encrypted DNS stack (HTTP/2 multiplexed DoH
 * with HTTP/1.1 Keep-Alive fallback + persistent DoT, non-blocking warmup, in-flight
 * deduplication, hedged failover, and stale-while-revalidate caching).
 *
 * Strictly fail-closed: every upstream DNS query travels over `dialTargetThroughProxy`
 * through the profile's own proxy exit with full TLS certificate verification.
 * Exposes both a verified local RFC 7858 DoT listener (`dotBridgePort`) for `libnetd_dot`
 * and a verified local RFC 8484 HTTPS DoH listener (`dohPort` / `dohUrl`).
 */
export async function startPersistentProxyEncryptedDnsStack({
    identityPath,
    caPath,
    customCaFile = '',
    endpoints,
    proxy,
    resolvedProxyHost,
    ipv4Only = false,
    requireUpfrontProbe = false,
    queryTimeoutMs = PERSISTENT_DOH_QUERY_TIMEOUT_MS,
    hedgeDelayMs = PERSISTENT_DOH_HEDGE_DELAY_MS,
    minPositiveTtlSec = PERSISTENT_DOH_MIN_POSITIVE_TTL_SEC,
    maxPositiveTtlSec = PERSISTENT_DOH_MAX_POSITIVE_TTL_SEC,
    staleGraceSec = PERSISTENT_DOH_STALE_GRACE_SEC,
    staleOnErrorSec = PERSISTENT_DOH_STALE_ON_ERROR_SEC,
    cacheFilePath = null,
    onUpstreamFailure = null,
    onUpstreamRecovered = null
}) {
    if (!proxy) {
        throw new Error('Fail-closed: persistent proxy encrypted DNS stack requires an active upstream proxy');
    }
    if (!Array.isArray(endpoints) || endpoints.length === 0) {
        throw new Error('No valid encrypted DNS endpoints configured');
    }

    if (requireUpfrontProbe) {
        let reachable = false;
        let lastDialErr = null;
        for (const ep of endpoints) {
            try {
                const probeSock = await dialTargetThroughProxy(proxy, resolvedProxyHost, ep.host, ep.port, 4500);
                try { probeSock.destroy(); } catch { /* ignore */ }
                reachable = true;
                break;
            } catch (err) {
                lastDialErr = err;
            }
        }
        if (!reachable) {
            throw new Error(`Proxy tunnel dial to encrypted DNS upstream failed (${lastDialErr?.message || 'unreachable'})`);
        }
    }

    const identityPem = fs.readFileSync(identityPath, 'utf8');
    const customCaPem = customCaFile && fs.existsSync(customCaFile)
        ? fs.readFileSync(customCaFile, 'utf8')
        : undefined;

    const dynamicAuxiliaryPorts = [];
    const stackProtectedPorts = [];
    const registerAuxiliaryPort = (port) => {
        const num = Number(port);
        if (Number.isInteger(num) && num > 0 && num <= 65535) {
            if (!dynamicAuxiliaryPorts.includes(num)) dynamicAuxiliaryPorts.push(num);
            if (!stackProtectedPorts.includes(num)) stackProtectedPorts.push(num);
        }
    };
    const clients = endpoints.map((ep) => createProxyTunnelledUpstreamClient(ep, {
        proxy,
        resolvedProxyHost,
        customCaPem,
        onAuxiliaryPort: registerAuxiliaryPort
    }));

    const cache = new Map();
    const inFlight = new Map();
    const ipResolutionMap = new Map();
    const unhealthyIpUntil = new Map();
    const UNHEALTHY_IP_COOLDOWN_MS = 60_000;
    const MAX_IP_RESOLUTION_ENTRIES = 512;
    const MAX_UNHEALTHY_IP_ENTRIES = 256;
    let closed = false;

    const recordDnsResolutionForFailover = (reply, expiresAt) => {
        const extracted = extractDnsAnswerIps(reply);
        if (!extracted || !extracted.qname || !Array.isArray(extracted.ips) || extracted.ips.length === 0) return;
        const qname = extracted.qname;
        if (qname === 'localhost' || qname.endsWith('.localhost')) return;
        const exp = Number.isFinite(expiresAt) ? expiresAt : (Date.now() + 600_000);
        for (const ip of extracted.ips) {
            const ipKey = normalizeIpLookupKey(ip);
            if (!ipKey) continue;
            if (ipResolutionMap.has(ipKey)) ipResolutionMap.delete(ipKey);
            ipResolutionMap.set(ipKey, {
                hostname: qname,
                ips: extracted.ips.slice(),
                expiresAt: exp
            });
            while (ipResolutionMap.size > MAX_IP_RESOLUTION_ENTRIES) {
                const oldest = ipResolutionMap.keys().next().value;
                if (oldest === undefined) break;
                ipResolutionMap.delete(oldest);
            }
        }
    };

    const markTargetConnectResult = ({ host, ok } = {}) => {
        const ipKey = normalizeIpLookupKey(host);
        if (!ipKey) return;
        if (ok) {
            unhealthyIpUntil.delete(ipKey);
            return;
        }
        const until = Date.now() + UNHEALTHY_IP_COOLDOWN_MS;
        if (unhealthyIpUntil.has(ipKey)) unhealthyIpUntil.delete(ipKey);
        unhealthyIpUntil.set(ipKey, until);
        while (unhealthyIpUntil.size > MAX_UNHEALTHY_IP_ENTRIES) {
            const oldest = unhealthyIpUntil.keys().next().value;
            if (oldest === undefined) break;
            unhealthyIpUntil.delete(oldest);
        }
    };

    const resolveFailoverTargets = (rawIp, port, { allowHostnameFailover = true } = {}) => {
        const ipKey = normalizeIpLookupKey(rawIp);
        if (!ipKey) return null;
        const rec = ipResolutionMap.get(ipKey);
        const now = Date.now();
        if (!rec || now >= rec.expiresAt) {
            if (rec) ipResolutionMap.delete(ipKey);
            return null;
        }
        const unhealthyExp = unhealthyIpUntil.get(ipKey) || 0;
        if (unhealthyExp && unhealthyExp <= now) {
            unhealthyIpUntil.delete(ipKey);
        }
        const unhealthy = unhealthyExp > now;
        const healthySiblings = [];
        const cooledSiblings = [];
        for (const sib of rec.ips) {
            const sibKey = normalizeIpLookupKey(sib);
            if (!sibKey || sibKey === ipKey) continue;
            const sibBadUntil = unhealthyIpUntil.get(sibKey) || 0;
            const entry = { host: sib, port, kind: 'sibling-ip' };
            if (sibBadUntil > now) cooledSiblings.push(entry);
            else healthySiblings.push(entry);
        }
        const candidates = [...healthySiblings, ...cooledSiblings];
        if (allowHostnameFailover && rec.hostname && net.isIP(rec.hostname) === 0) {
            candidates.push({ host: rec.hostname, port, kind: 'hostname' });
        }
        if (candidates.length === 0) return null;
        return {
            unhealthy,
            hostname: rec.hostname,
            candidates
        };
    };
    let cacheDirty = false;
    let cacheFlushTimer = null;
    const cacheStats = {
        loadedFromDisk: 0,
        hits: 0,
        staleHits: 0,
        staleErrorFallbacks: 0,
        misses: 0
    };

    const effectiveMinPosTtl = Number.isFinite(Number(minPositiveTtlSec)) && Number(minPositiveTtlSec) >= 0
        ? Number(minPositiveTtlSec)
        : PERSISTENT_DOH_MIN_POSITIVE_TTL_SEC;
    const effectiveMaxPosTtl = Number.isFinite(Number(maxPositiveTtlSec)) && Number(maxPositiveTtlSec) >= effectiveMinPosTtl
        ? Number(maxPositiveTtlSec)
        : Math.max(effectiveMinPosTtl, PERSISTENT_DOH_MAX_POSITIVE_TTL_SEC);
    const effectiveStaleGraceSec = Number.isFinite(Number(staleGraceSec)) && Number(staleGraceSec) >= 0
        ? Number(staleGraceSec)
        : PERSISTENT_DOH_STALE_GRACE_SEC;
    const effectiveStaleOnErrorSec = Number.isFinite(Number(staleOnErrorSec)) && Number(staleOnErrorSec) >= effectiveStaleGraceSec
        ? Number(staleOnErrorSec)
        : Math.max(effectiveStaleGraceSec, PERSISTENT_DOH_STALE_ON_ERROR_SEC);

    const flushCacheToDisk = () => {
        if (!cacheFilePath || !cacheDirty) return;
        cacheDirty = false;
        if (cacheFlushTimer) {
            clearTimeout(cacheFlushTimer);
            cacheFlushTimer = null;
        }
        try {
            const now = Date.now();
            const entries = [];
            for (const [key, entry] of cache.entries()) {
                if (!entry?.isPositive || !Buffer.isBuffer(entry.reply) || entry.reply.length < 12) continue;
                if (now >= entry.staleOnErrorUntil) continue;
                entries.push({
                    key,
                    replyB64: entry.reply.toString('base64'),
                    freshUntil: entry.freshUntil,
                    staleUntil: entry.staleUntil,
                    staleOnErrorUntil: entry.staleOnErrorUntil
                });
            }
            const payload = JSON.stringify({ version: 1, savedAt: now, entries }) + '\n';
            const tmpPath = `${cacheFilePath}.${process.pid}.${Date.now()}.tmp`;
            fs.writeFileSync(tmpPath, payload, { mode: 0o600 });
            fs.renameSync(tmpPath, cacheFilePath);
            if (process.platform === 'darwin') stripDarwinQuarantineAndAcl(cacheFilePath);
        } catch {
            // Disk cache persistence is strictly best-effort
        }
    };

    const scheduleCacheFlush = () => {
        if (!cacheFilePath || closed) return;
        cacheDirty = true;
        if (cacheFlushTimer) return;
        cacheFlushTimer = setTimeout(() => {
            cacheFlushTimer = null;
            flushCacheToDisk();
        }, PERSISTENT_DOH_DISK_FLUSH_DEBOUNCE_MS);
        cacheFlushTimer.unref?.();
    };

    if (cacheFilePath && fs.existsSync(cacheFilePath)) {
        try {
            const raw = JSON.parse(fs.readFileSync(cacheFilePath, 'utf8'));
            const now = Date.now();
            if (raw && raw.version === 1 && Array.isArray(raw.entries)) {
                for (const item of raw.entries) {
                    if (!item || typeof item.key !== 'string' || typeof item.replyB64 !== 'string') continue;
                    const staleOnErrorUntil = Number(item.staleOnErrorUntil);
                    const staleUntil = Number(item.staleUntil);
                    const freshUntil = Number(item.freshUntil);
                    if (!Number.isFinite(staleOnErrorUntil) || now >= staleOnErrorUntil) continue;
                    const replyBuf = Buffer.from(item.replyB64, 'base64');
                    const meta = parseDnsReplyMeta(replyBuf);
                    if (!meta || meta.tc || meta.rcode !== 0 || meta.ancount <= 0) continue;
                    cache.set(item.key, {
                        reply: replyBuf,
                        isPositive: true,
                        freshUntil: Number.isFinite(freshUntil) ? freshUntil : now,
                        staleUntil: Number.isFinite(staleUntil) ? staleUntil : now,
                        staleOnErrorUntil
                    });
                    recordDnsResolutionForFailover(replyBuf, staleOnErrorUntil);
                    cacheStats.loadedFromDisk += 1;
                    if (cache.size >= PERSISTENT_DOH_MAX_CACHE_ENTRIES) break;
                }
            }
        } catch {
            // Ignore corrupt or unreadable disk cache file
        }
    }

    const cachePut = (key, reply) => {
        const meta = parseDnsReplyMeta(reply);
        if (!meta || meta.tc || (meta.rcode !== 0 && meta.rcode !== 3)) return;
        const now = Date.now();
        const isPositive = meta.rcode === 0 && meta.ancount > 0;
        const rawTtl = Number.isFinite(meta.minTtlSec) ? meta.minTtlSec : (isPositive ? 60 : 30);
        const ttlSec = isPositive
            ? Math.max(effectiveMinPosTtl, Math.min(effectiveMaxPosTtl, rawTtl))
            : Math.max(PERSISTENT_DOH_MIN_NEGATIVE_TTL_SEC, Math.min(PERSISTENT_DOH_MAX_NEGATIVE_TTL_SEC, rawTtl));
        const freshUntil = now + ttlSec * 1000;
        const staleUntil = isPositive ? freshUntil + effectiveStaleGraceSec * 1000 : freshUntil;
        const staleOnErrorUntil = isPositive ? freshUntil + effectiveStaleOnErrorSec * 1000 : freshUntil;

        if (cache.has(key)) cache.delete(key);
        cache.set(key, { reply: Buffer.from(reply), isPositive, freshUntil, staleUntil, staleOnErrorUntil });
        while (cache.size > PERSISTENT_DOH_MAX_CACHE_ENTRIES) {
            const oldestKey = cache.keys().next().value;
            if (oldestKey === undefined) break;
            cache.delete(oldestKey);
        }
        if (isPositive) {
            recordDnsResolutionForFailover(reply, staleOnErrorUntil);
            scheduleCacheFlush();
        }
    };

    const queryUpstreamsHedged = async (wire) => {
        const ordered = [
            ...clients.filter((c) => c.isHealthy()),
            ...clients.filter((c) => !c.isHealthy())
        ];
        if (ordered.length === 1) {
            return await ordered[0].query(wire, queryTimeoutMs);
        }

        const primary = ordered[0];
        const secondary = ordered[1];
        let hedgeTimer = null;
        let primaryErr = null;
        let secondaryErr = null;
        let settled = false;

        try {
            return await new Promise((resolve, reject) => {
                let pendingCount = 1;
                let secondaryStarted = false;

                const maybeRejectAll = () => {
                    if (settled) return;
                    if (pendingCount === 0 && secondaryStarted) {
                        settled = true;
                        clearTimeout(hedgeTimer);
                        reject(secondaryErr || primaryErr || new Error('All hedged DNS upstreams failed'));
                    }
                };

                const startSecondary = () => {
                    if (settled || secondaryStarted) return;
                    secondaryStarted = true;
                    pendingCount += 1;
                    secondary.query(wire, queryTimeoutMs)
                        .then((reply) => {
                            if (settled) return;
                            settled = true;
                            clearTimeout(hedgeTimer);
                            resolve(reply);
                        })
                        .catch((err) => {
                            secondaryErr = err;
                            pendingCount -= 1;
                            maybeRejectAll();
                        });
                };

                hedgeTimer = setTimeout(startSecondary, hedgeDelayMs);
                hedgeTimer.unref?.();

                primary.query(wire, queryTimeoutMs)
                    .then((reply) => {
                        if (settled) return;
                        settled = true;
                        clearTimeout(hedgeTimer);
                        resolve(reply);
                    })
                    .catch((err) => {
                        primaryErr = err;
                        pendingCount -= 1;
                        clearTimeout(hedgeTimer);
                        if (!secondaryStarted) {
                            startSecondary();
                        } else {
                            maybeRejectAll();
                        }
                    });
            });
        } catch (err) {
            let lastErr = err;
            for (let i = 2; i < ordered.length; i += 1) {
                try {
                    return await ordered[i].query(wire, queryTimeoutMs);
                } catch (e) {
                    lastErr = e;
                }
            }
            throw lastErr;
        }
    };

    const resolveUncached = (key, wire) => {
        if (key && inFlight.has(key)) {
            return inFlight.get(key);
        }
        const promise = queryUpstreamsHedged(wire)
            .then((reply) => {
                if (key && !closed) cachePut(key, reply);
                return reply;
            })
            .finally(() => {
                if (key) inFlight.delete(key);
            });
        if (key) inFlight.set(key, promise);
        return promise;
    };

    const resolveWire = async (wire) => {
        if (closed) throw new Error('Persistent proxy DNS stack closed');
        const parsed = parseDnsQuestionKey(wire);
        if (!parsed) {
            return await queryUpstreamsHedged(wire);
        }
        const localhostReply = buildSyntheticLocalhostDnsReply(wire, parsed);
        if (localhostReply) {
            return localhostReply;
        }
        if (ipv4Only) {
            const aaaaNoDataReply = buildSyntheticIpv4OnlyAaaaNoDataReply(wire, parsed);
            if (aaaaNoDataReply) {
                return aaaaNoDataReply;
            }
        }
        const now = Date.now();
        const cached = cache.get(parsed.key);
        let staleFallbackEntry = null;
        if (cached) {
            if (now < cached.freshUntil) {
                cacheStats.hits += 1;
                return rewriteDnsTxid(cached.reply, parsed.txid);
            }
            if (now < cached.staleUntil) {
                // Stale-while-revalidate: serve instantly and refresh in background
                cacheStats.staleHits += 1;
                void resolveUncached(parsed.key, Buffer.from(wire)).catch(() => {});
                return rewriteDnsTxid(cached.reply, parsed.txid);
            }
            if (cached.isPositive && now < cached.staleOnErrorUntil) {
                // Keep positive entry as stale-on-error fallback while attempting a fresh lookup
                staleFallbackEntry = cached;
            } else {
                cache.delete(parsed.key);
            }
        }
        cacheStats.misses += 1;
        try {
            const reply = await resolveUncached(parsed.key, wire);
            return rewriteDnsTxid(reply, parsed.txid);
        } catch (err) {
            if (staleFallbackEntry && !closed) {
                cacheStats.staleErrorFallbacks += 1;
                logDnsUpstreamFailure('DoH-StaleFallback', err);
                return rewriteDnsTxid(staleFallbackEntry.reply, parsed.txid);
            }
            throw err;
        }
    };

    let lastDnsWarnAt = 0;
    let suppressedDnsWarnCount = 0;
    let hadDnsUpstreamFailure = false;
    const notifyDnsUpstreamRecovered = () => {
        if (!hadDnsUpstreamFailure) return;
        hadDnsUpstreamFailure = false;
        try { onUpstreamRecovered?.(); } catch {}
    };
    const logDnsUpstreamFailure = (protocolLabel, err) => {
        hadDnsUpstreamFailure = true;
        const now = Date.now();
        if (now - lastDnsWarnAt < 10_000) {
            suppressedDnsWarnCount += 1;
            return;
        }
        const extra = suppressedDnsWarnCount > 0 ? ` (+${suppressedDnsWarnCount} suppressed)` : '';
        suppressedDnsWarnCount = 0;
        lastDnsWarnAt = now;
        const proxyLabel = proxy?.host && proxy?.port ? `${proxy.kind || 'socks5'}://${proxy.host}:${proxy.port}` : 'unknown-proxy';
        console.warn(`[netd-bridge] ${protocolLabel} DNS resolution over ${proxyLabel} failed${extra}: ${err?.message || err}`);
        try {
            onUpstreamFailure?.({
                protocol: protocolLabel,
                proxyEndpoint: proxyLabel,
                at: new Date(now).toISOString(),
                ...classifyProxyError(err, proxy)
            });
        } catch {}
    };

    // 1. Local RFC 7858 DoT listener for `libnetd_dot` (strictly 127.0.0.1, verified private CA)
    const activeDotSockets = new Set();
    const dotServer = tls.createServer({
        key: identityPem,
        cert: identityPem,
        minVersion: 'TLSv1.2'
    }, (sock) => {
        activeDotSockets.add(sock);
        sock.setNoDelay(true);
        let buf = Buffer.alloc(0);
        let sockClosed = false;
        const cleanup = () => {
            if (sockClosed) return;
            sockClosed = true;
            activeDotSockets.delete(sock);
            try { sock.destroy(); } catch { /* ignore */ }
        };
        sock.on('error', cleanup);
        sock.on('close', cleanup);
        sock.on('data', (chunk) => {
            if (buf.length + chunk.length > 131072) {
                cleanup();
                return;
            }
            buf = Buffer.concat([buf, chunk]);
            while (buf.length >= 2) {
                const msgLen = buf.readUInt16BE(0);
                if (msgLen < 12 || msgLen > 65535) {
                    cleanup();
                    return;
                }
                if (buf.length < 2 + msgLen) break;
                const wire = Buffer.from(buf.subarray(2, 2 + msgLen));
                buf = buf.subarray(2 + msgLen);
                resolveWire(wire)
                    .then((reply) => {
                        notifyDnsUpstreamRecovered();
                        if (sockClosed || sock.destroyed) return;
                        const hdr = Buffer.allocUnsafe(2);
                        hdr.writeUInt16BE(reply.length, 0);
                        sock.write(Buffer.concat([hdr, reply]));
                    })
                    .catch((err) => {
                        logDnsUpstreamFailure('DoT', err);
                        if (sockClosed || sock.destroyed) return;
                        const sf = buildDnsServfail(wire);
                        const hdr = Buffer.allocUnsafe(2);
                        hdr.writeUInt16BE(sf.length, 0);
                        sock.write(Buffer.concat([hdr, sf]));
                    });
            }
        });
    });

    // 2. Local RFC 8484 HTTPS DoH listener (strictly 127.0.0.1, verified private CA)
    const activeDohSockets = new Set();
    const dohServer = https.createServer({
        key: identityPem,
        cert: identityPem,
        minVersion: 'TLSv1.2'
    }, (req, res) => {
        let reqUrl;
        try {
            reqUrl = new URL(req.url || '/', 'https://127.0.0.1');
        } catch {
            res.writeHead(400);
            res.end();
            return;
        }
        if (reqUrl.pathname !== '/dns-query') {
            res.writeHead(404);
            res.end();
            return;
        }

        const handleWire = (wire) => {
            if (!wire || wire.length < 12 || wire.length > 65535) {
                res.writeHead(400);
                res.end();
                return;
            }
            resolveWire(wire)
                .then((reply) => {
                    notifyDnsUpstreamRecovered();
                    if (res.writableEnded) return;
                    res.writeHead(200, {
                        'Content-Type': 'application/dns-message',
                        'Content-Length': reply.length,
                        'Cache-Control': 'no-store'
                    });
                    res.end(reply);
                })
                .catch((err) => {
                    logDnsUpstreamFailure('DoH', err);
                    if (res.writableEnded) return;
                    res.writeHead(502);
                    res.end();
                });
        };

        if (req.method === 'GET') {
            const b64 = reqUrl.searchParams.get('dns') || '';
            if (!b64) {
                res.writeHead(400);
                res.end();
                return;
            }
            try {
                handleWire(Buffer.from(b64, 'base64url'));
            } catch {
                res.writeHead(400);
                res.end();
            }
            return;
        }

        if (req.method !== 'POST') {
            res.writeHead(405);
            res.end();
            return;
        }

        const chunks = [];
        let total = 0;
        let overflowed = false;
        req.on('data', (c) => {
            total += c.length;
            if (total > 65535) {
                overflowed = true;
                res.writeHead(413);
                res.end();
                req.destroy();
                return;
            }
            chunks.push(c);
        });
        req.on('end', () => {
            if (overflowed) return;
            handleWire(Buffer.concat(chunks));
        });
    });
    dohServer.on('connection', (s) => {
        activeDohSockets.add(s);
        s.on('close', () => activeDohSockets.delete(s));
    });

    try {
        await new Promise((resolve, reject) => {
            dotServer.once('error', reject);
            dotServer.listen(0, '127.0.0.1', () => {
                dotServer.off('error', reject);
                dotServer.on('error', () => {});
                resolve();
            });
        });
        await new Promise((resolve, reject) => {
            dohServer.once('error', reject);
            dohServer.listen(0, '127.0.0.1', () => {
                dohServer.off('error', reject);
                dohServer.on('error', () => {});
                resolve();
            });
        });
    } catch (err) {
        try { dotServer.close(); } catch { /* ignore */ }
        try { dohServer.close(); } catch { /* ignore */ }
        for (const c of clients) {
            try { c.close(); } catch { /* ignore */ }
        }
        throw err;
    }

    // Non-blocking warm preconnect of primary & backup encrypted DNS tunnels through the proxy
    for (const c of clients.slice(0, 2)) {
        void c.warm();
    }

    const dotBridgePort = dotServer.address().port;
    const dohPort = dohServer.address().port;
    for (const p of collectValidLoopbackPorts(dohPort, dotBridgePort, dynamicAuxiliaryPorts)) {
        if (!stackProtectedPorts.includes(p)) stackProtectedPorts.push(p);
    }

    return {
        dohPort,
        dohUrl: `https://127.0.0.1:${dohPort}/dns-query`,
        dohPid: null,
        dotBridgePort,
        uplinkTunnelPorts: dynamicAuxiliaryPorts,
        protectedPorts: stackProtectedPorts,
        getProtectedPorts: () => collectValidLoopbackPorts(
            dohPort,
            dotBridgePort,
            dynamicAuxiliaryPorts,
            ...clients.map((c) => c.getAuxiliaryPorts?.() || [])
        ),
        caPath,
        identityPath,
        cacheFilePath: cacheFilePath || null,
        getCacheStats: () => ({ ...cacheStats, size: cache.size, cacheFilePath: cacheFilePath || null }),
        resolveFailoverTargets,
        markTargetConnectResult,
        serversSummary: endpoints.map((e) => (e.kind === 'doh' ? e.url : e.netdSpec)).join(','),
        tunnelledViaProxy: true,
        bridgeKind: 'persistent-proxy-doh-h2',
        close: () => {
            if (closed) return;
            closed = true;
            if (cacheFlushTimer) {
                clearTimeout(cacheFlushTimer);
                cacheFlushTimer = null;
            }
            flushCacheToDisk();
            cache.clear();
            inFlight.clear();
            ipResolutionMap.clear();
            unhealthyIpUntil.clear();
            for (const s of activeDotSockets) {
                try { s.destroy(); } catch { /* ignore */ }
            }
            activeDotSockets.clear();
            for (const s of activeDohSockets) {
                try { s.destroy(); } catch { /* ignore */ }
            }
            activeDohSockets.clear();
            try { dotServer.close(); } catch { /* ignore */ }
            try { dohServer.close(); } catch { /* ignore */ }
            for (const c of clients) {
                try { c.close(); } catch { /* ignore */ }
            }
        }
    };
}

async function startProxyTunnelledNodeDnsFallback({
    identityPath,
    caPath,
    customCaFile,
    endpoints,
    proxy,
    resolvedProxyHost,
    ipv4Only = false,
    cacheFilePath = null
}) {
    const stack = await startPersistentProxyEncryptedDnsStack({
        identityPath,
        caPath,
        customCaFile,
        endpoints,
        proxy,
        resolvedProxyHost,
        ipv4Only,
        cacheFilePath,
        requireUpfrontProbe: true
    });
    return {
        ...stack,
        fallbackBridge: 'node-persistent-doh-tunnel'
    };
}

function assertLoopbackOnlyDotServers(dotServers) {
    const tokens = String(dotServers || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (tokens.length === 0) {
        throw new Error('Fail-closed: empty DoT server specification under proxied profile');
    }
    for (const token of tokens) {
        const addrPart = token.split('#')[0].trim();
        if (!addrPart.startsWith('127.0.0.1:') && !addrPart.startsWith('[::1]:')) {
            throw new Error(`Fail-closed: refusing non-loopback DoT server "${token}" on proxied profile`);
        }
    }
}

/**
 * Builds and starts the per-profile private encrypted DNS stack, tunneling encrypted DoH/DoT
 * queries strictly through the profile's own proxy exit.
 *
 * On proxied profiles, defaults to `startPersistentProxyEncryptedDnsStack` (persistent HTTP/2
 * multiplexed DoH with HTTP/1.1 Keep-Alive fallback + persistent DoT, non-blocking warmup,
 * hedged failover across upstreams, in-flight dedup, and stale-while-revalidate cache) to avoid
 * per-query SOCKS5+TLS handshake stalls and 5s/15s timeouts. Preserves the `nexus-doh` path when
 * explicitly requested (`useNexusDoh`) or when Node DNS fallback is disabled (`disableNodeDnsFallback`).
 */
async function startPrivateEncryptedDnsStack({
    profileId = '',
    dohBin,
    runtimeRoot,
    proxy,
    resolvedProxyHost,
    cfg,
    ipv4Only = false,
    disableNodeDnsFallback = false,
    disableDiskDnsCache = false,
    useNexusDoh = false,
    onUpstreamFailure = null,
    onUpstreamRecovered = null
}) {
    const preset = DNS_DISGUISE_PRESETS[cfg.dns_disguise] || DNS_DISGUISE_PRESETS['xfrpc-private-dns'];
    const customSpec = cfg.dns_custom_servers;
    const rawSpec = cfg.dns_disguise === 'dot-private'
        ? customSpec
        : (customSpec || preset.servers || DNS_DISGUISE_PRESETS['xfrpc-private-dns'].servers);
    const endpoints = parseDnsEndpointList(rawSpec);
    if (endpoints.length === 0) {
        throw new Error(
            cfg.dns_disguise === 'dot-private'
                ? 'No custom encrypted DNS endpoints configured for dot-private mode'
                : 'No valid encrypted DNS endpoints configured'
        );
    }

    const { identityPath, caPath } = ensurePrivateDnsIdentity(runtimeRoot);
    const hasCustomCa = Boolean(cfg.dns_custom_ca_file && fs.existsSync(cfg.dns_custom_ca_file));
    const cacheFilePath = (!disableDiskDnsCache && proxy)
        ? buildScopedDnsCacheFilePath(runtimeRoot, { profileId, proxy, endpoints })
        : null;

    // macOS Go crypto/x509 ignores SSL_CERT_FILE; when a private custom CA is supplied,
    // verify directly against `customCaFile` via Node TLS over the proxy tunnel.
    if (hasCustomCa && customSpec) {
        return await startProxyTunnelledNodeDnsFallback({
            identityPath,
            caPath,
            customCaFile: cfg.dns_custom_ca_file,
            endpoints,
            proxy,
            resolvedProxyHost,
            ipv4Only,
            cacheFilePath
        });
    }

    const hasDohBin = Boolean(dohBin && fs.existsSync(dohBin));
    if (proxy && !disableNodeDnsFallback && !useNexusDoh) {
        return await startPersistentProxyEncryptedDnsStack({
            identityPath,
            caPath,
            customCaFile: hasCustomCa ? cfg.dns_custom_ca_file : '',
            endpoints,
            proxy,
            resolvedProxyHost,
            ipv4Only,
            cacheFilePath,
            requireUpfrontProbe: !hasDohBin,
            onUpstreamFailure,
            onUpstreamRecovered
        });
    }

    if (!hasDohBin) {
        if (proxy && !disableNodeDnsFallback) {
            return await startProxyTunnelledNodeDnsFallback({
                identityPath,
                caPath,
                customCaFile: cfg.dns_custom_ca_file,
                endpoints,
                proxy,
                resolvedProxyHost,
                ipv4Only,
                cacheFilePath
            });
        }
        throw new Error(`nexus-doh binary unavailable: ${dohBin || '<unset>'}`);
    }

    const tunnels = [];
    const dohUpstreams = [];

    try {
        for (const ep of endpoints) {
            if (proxy) {
                const tunnel = await startProxyUplinkTunnel(proxy, resolvedProxyHost, ep.host, ep.port);
                tunnels.push(tunnel);
                if (ep.kind === 'doh') {
                    dohUpstreams.push(`${ep.url}#127.0.0.1:${tunnel.port}`);
                } else {
                    dohUpstreams.push(`127.0.0.1:${tunnel.port}@${ep.sni}`);
                }
            } else {
                if (ep.kind === 'doh') {
                    // nexus-doh requires numeric IP or loopback uplink for HTTPS hostname
                    const ip = net.isIP(ep.host) ? ep.host : await resolveProxyBootstrapIp(ep.host);
                    if (net.isIP(ep.host)) {
                        dohUpstreams.push(ep.url);
                    } else if (net.isIP(ip)) {
                        const directTunnel = await startDirectTcpForwarder(ip, ep.port);
                        tunnels.push(directTunnel);
                        dohUpstreams.push(`${ep.url}#127.0.0.1:${directTunnel.port}`);
                    }
                } else {
                    dohUpstreams.push(ep.dohEngineSpec);
                }
            }
        }

        if (dohUpstreams.length === 0) {
            throw new Error('Failed to build nexus-doh upstream list');
        }

        const doh = await startNexusDohEngine({
            dohBin,
            identityPath,
            caPath,
            upstreams: dohUpstreams,
            customCaFile: cfg.dns_custom_ca_file
        });

        const dotBridge = await startDotToDohBridge({
            identityPath,
            caPath,
            dohPort: doh.port
        });

        const cleanup = async () => {
            try { dotBridge.close(); } catch { /* ignore */ }
            try { await doh.close(); } catch { /* ignore */ }
            for (const t of tunnels) {
                try { t.close(); } catch { /* ignore */ }
            }
        };

        const uplinkTunnelPorts = collectValidLoopbackPorts(tunnels.map((t) => t?.port));
        return {
            dohPort: doh.port,
            dohUrl: doh.url,
            dohPid: doh.pid,
            dotBridgePort: dotBridge.port,
            uplinkTunnelPorts,
            protectedPorts: collectValidLoopbackPorts(doh.port, dotBridge.port, uplinkTunnelPorts),
            caPath,
            identityPath,
            serversSummary: endpoints.map((e) => (e.kind === 'doh' ? e.url : e.netdSpec)).join(','),
            tunnelledViaProxy: Boolean(proxy),
            close: cleanup
        };
    } catch (err) {
        for (const t of tunnels) {
            try { t.close(); } catch { /* ignore */ }
        }
        if (proxy && !disableNodeDnsFallback) {
            console.warn(`[netd-bridge] nexus-doh init failed (${err?.message || err}); trying proxy-tunnelled Node DoH/DoT fallback.`);
            return await startProxyTunnelledNodeDnsFallback({
                identityPath,
                caPath,
                customCaFile: cfg.dns_custom_ca_file,
                endpoints,
                proxy,
                resolvedProxyHost
            });
        }
        throw err;
    }
}

async function startDirectTcpForwarder(targetIp, targetPort) {
    const activeSockets = new Set();
    const server = net.createServer((client) => {
        activeSockets.add(client);
        client.setNoDelay(true);
        const up = net.createConnection({ host: targetIp, port: targetPort, noDelay: true });
        activeSockets.add(up);
        const cleanup = () => {
            activeSockets.delete(client);
            activeSockets.delete(up);
            try { client.destroy(); } catch { /* ignore */ }
            try { up.destroy(); } catch { /* ignore */ }
        };
        client.on('error', cleanup);
        client.on('close', cleanup);
        up.on('error', cleanup);
        up.on('close', cleanup);
        client.pipe(up);
        up.pipe(client);
    });
    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
            server.off('error', reject);
            server.on('error', () => {});
            resolve();
        });
    });
    return {
        host: '127.0.0.1',
        port: server.address().port,
        close: () => {
            for (const s of activeSockets) {
                try { s.destroy(); } catch { /* ignore */ }
            }
            activeSockets.clear();
            try { server.close(); } catch { /* ignore */ }
        }
    };
}

const DEFAULT_RECENT_NETD_LINES = 40;
const MAX_NETD_LINE_BUFFER_CHARS = 4096;

/**
 * Line-buffered stderr tracker for xfrpc-netd:
 * - Maintains a bounded sanitized ring buffer of recent stderr lines (default 40).
 * - Parses warning/error lines (including `sk5_upstream_fail`) via `parseNetdLogLine`
 *   and forwards structured anomalies to `onNetAnomaly` safely inside try/catch.
 */
export function createNetdStderrTracker({
    profileId = null,
    profileName = null,
    proxyKind = null,
    onNetAnomaly = null,
    maxLines = DEFAULT_RECENT_NETD_LINES
} = {}) {
    const cap = Number.isInteger(maxLines) && maxLines > 0 ? Math.min(200, maxLines) : DEFAULT_RECENT_NETD_LINES;
    const recentLines = [];
    let remainder = '';

    const processLine = (rawLine) => {
        const trimmed = String(rawLine || '').trim();
        if (!trimmed) return;
        const sanitized = sanitizeTelemetryText(trimmed, 300);
        if (sanitized) {
            recentLines.push(sanitized);
            if (recentLines.length > cap) {
                recentLines.splice(0, recentLines.length - cap);
            }
        }
        if (typeof onNetAnomaly === 'function') {
            let parsed = null;
            try {
                parsed = parseNetdLogLine(trimmed);
            } catch {
                parsed = null;
            }
            if (parsed) {
                try {
                    onNetAnomaly({
                        source: 'netd',
                        profileId,
                        profileName,
                        ...(proxyKind ? { proxyKind } : {}),
                        ...parsed
                    });
                } catch {
                    // Never disrupt netd stderr handling on telemetry callback errors
                }
            }
        }
    };

    const pushChunk = (chunk) => {
        if (!chunk) return;
        const combined = remainder + String(chunk);
        const parts = combined.split(/\r?\n/);
        remainder = parts.pop() || '';
        if (remainder.length > MAX_NETD_LINE_BUFFER_CHARS) {
            remainder = remainder.slice(-MAX_NETD_LINE_BUFFER_CHARS);
        }
        for (const line of parts) {
            processLine(line);
        }
    };

    const flushRemainder = () => {
        if (!remainder) return;
        const tail = remainder;
        remainder = '';
        processLine(tail);
    };

    return {
        pushChunk,
        flushRemainder,
        getRecentNetdLines: () => recentLines.slice()
    };
}

/**
 * Start a per-profile network engine:
 * - Primary: xfrpc-ios native `netd` (tls + dot + router + fwd_local) + `nexus-doh` private encrypted DNS
 *   (tunnelled through the profile's own proxy exit so there is ZERO local ISP DNS leak and ZERO geo mismatch)
 *   + 0xF1/0xF2 TCP<->UDP bridge.
 * - Automatic fallback: pure Node.js `proxy-relay.mjs` + `nexus-doh` if `netd` is unavailable or fails to boot.
 */
export async function startProfileNetworkEngine(profileId, proxy, rawNetConfig = {}, _internalOpts = {}) {
    const effectivePlatform = typeof _internalOpts?.platform === 'string' && _internalOpts.platform
        ? _internalOpts.platform
        : process.platform;
    const netdInfo = detectNetdAvailability({ platform: effectivePlatform });
    const cfg = normalizeNetworkConfig(rawNetConfig, {
        platform: effectivePlatform,
        netdAvailable: netdInfo.available
    });

    const hasProxy = Boolean(proxy && proxy.host && proxy.port && proxy.kind !== 'wireguard');
    // Never wrap direct no-proxy sessions in a loopback SOCKS5 proxy (which triggers proxy-only ICE suppression)
    if (!hasProxy) return null;

    const blockUdp = cfg.udp_mode === 'block-udp';
    const blockPrivateTargets = rawNetConfig?.block_private_targets !== false && _internalOpts?.blockPrivateTargets !== false;
    const initialProtectedPorts = collectValidLoopbackPorts(
        rawNetConfig?.protected_ports,
        rawNetConfig?.extraProtectedPorts,
        _internalOpts?.protectedPorts,
        _internalOpts?.extraProtectedPorts
    );
    const allowedLoopbackPorts = collectValidLoopbackPorts(
        rawNetConfig?.allowed_loopback_ports,
        _internalOpts?.allowedLoopbackPorts
    );
    const allowLoopbackCallbacks = Boolean(
        rawNetConfig?.allow_loopback_callbacks || _internalOpts?.allowLoopbackCallbacks
    );
    const resolvedProxyHost = await resolveProxyBootstrapIp(proxy.host);
    const runtimeRoot = getRuntimeRootDir();
    const { bin: netdExec, dohBin: dohExec, pluginsDir: execPluginsDir, mirrorError: netdMirrorError } = resolveExecutableNetdPaths();
    const hasExplicitNetdBinOverride = Boolean(
        _internalOpts && Object.prototype.hasOwnProperty.call(_internalOpts, 'netdBin') && _internalOpts.netdBin
    );
    const effectiveNetdExec = _internalOpts && Object.prototype.hasOwnProperty.call(_internalOpts, 'netdBin')
        ? _internalOpts.netdBin
        : netdExec;
    const effectivePluginsDir = (_internalOpts && Object.prototype.hasOwnProperty.call(_internalOpts, 'pluginsDir') && _internalOpts.pluginsDir)
        ? _internalOpts.pluginsDir
        : execPluginsDir;
    const effectiveDohExec = _internalOpts && Object.prototype.hasOwnProperty.call(_internalOpts, 'dohBin')
        ? _internalOpts.dohBin
        : dohExec;

    const normalizedProxyKind = normalizeProxyKindForNetd(proxy.kind);
    const profileName = typeof _internalOpts?.profileName === 'string' && _internalOpts.profileName.trim()
        ? _internalOpts.profileName.trim()
        : (typeof rawNetConfig?.profileName === 'string' && rawNetConfig.profileName.trim()
            ? rawNetConfig.profileName.trim()
            : null);
    const onNetAnomaly = typeof _internalOpts?.onNetAnomaly === 'function'
        ? _internalOpts.onNetAnomaly
        : null;
    const emitNetAnomaly = onNetAnomaly
        ? (payload) => {
            if (!payload) return;
            try {
                onNetAnomaly({
                    profileId,
                    profileName,
                    proxyKind: normalizedProxyKind,
                    ...payload
                });
            } catch {
                // Telemetry callbacks must never disrupt network engine operation
            }
        }
        : null;
    const netdStderrTracker = createNetdStderrTracker({
        profileId,
        profileName,
        proxyKind: normalizedProxyKind,
        onNetAnomaly: emitNetAnomaly,
        maxLines: DEFAULT_RECENT_NETD_LINES
    });
    const willAttemptNetd = cfg.engine === 'xfrpc-netd' && netdInfo.available;
    const explicitEncryptedDnsDisguise = (
        rawNetConfig?.dns_disguise === 'dot-private'
        || rawNetConfig?.dns_disguise === 'xfrpc-private-dns'
    );
    // On non-darwin hosts (e.g. Linux servers where macOS Mach-O xfrpc-netd does not exist),
    // allow default `xfrpc-private-dns` configs to run cleanly over `node-relay` (upstream SOCKS5
    // resolves DNS remotely via socks_remote_dns=true with zero host DNS leak).
    // Still fail-closed when the user explicitly requests `dot-private` custom DoT, or an explicit
    // native `netdBin` override was supplied, or on darwin where native xfrpc-netd is expected.
    const failClosedEncryptedDns = Boolean(
        normalizedProxyKind === 'socks5'
        && (
            (effectivePlatform === 'darwin' && explicitEncryptedDnsDisguise && cfg.engine === 'xfrpc-netd')
            || (effectivePlatform !== 'darwin' && (
                rawNetConfig?.dns_disguise === 'dot-private'
                || (explicitEncryptedDnsDisguise && hasExplicitNetdBinOverride)
            ))
        )
    );
    // Only SOCKS5 upstreams running through native xfrpc-netd consume the local DoT/DoH
    // encrypted DNS stack (via `socks5_local_dns=1` -> `libnetd_dot`). HTTP/HTTPS proxies
    // resolve hostnames remotely at the CONNECT proxy, and `node-relay` does not run `libnetd_dot`,
    // so starting `privateDns` in those modes would allocate unused loopback listeners/tunnels (P2 #33).
    const needsPrivateDnsForNetd = Boolean(
        willAttemptNetd
        && cfg.dns_disguise !== 'remote-proxy'
        && normalizedProxyKind === 'socks5'
    );

    // Firefox profiles enforce network.dns.disableIPv6=true; avoid wasted serial AAAA lookups
    // in libnetd_dot and IPv6 CONNECT resets on IPv4-only upstreams when egress resolves to 'v4'.
    const effectiveNetdEgress = (
        cfg.egress === 'prefer_v4'
        && net.isIP(resolvedProxyHost) === 4
        && !rawNetConfig?.forceDualStackDns
    ) ? 'v4' : cfg.egress;
    const enforceIpv4Only = effectiveNetdEgress === 'v4';

    // 1. Start our own xfrpc-ios `nexus-doh` private encrypted DNS engine (tunnelled via profile proxy).
    // Fail-closed: when dns_disguise !== 'remote-proxy' on a SOCKS5 native-netd profile, we allow fallback ONLY
    // to a proxy-tunnelled (127.0.0.1:<tunnelPort>) Node DoH/DoT bridge, NEVER to direct WAN DoT or
    // silent unencrypted remote DNS.
    let privateDns = null;
    if (needsPrivateDnsForNetd) {
        try {
            privateDns = await startPrivateEncryptedDnsStack({
                profileId,
                dohBin: effectiveDohExec,
                runtimeRoot,
                proxy,
                resolvedProxyHost,
                cfg,
                ipv4Only: enforceIpv4Only,
                disableNodeDnsFallback: Boolean(_internalOpts?.disableNodeDnsFallback),
                disableDiskDnsCache: Boolean(_internalOpts?.disableDiskDnsCache),
                useNexusDoh: Boolean(_internalOpts?.useNexusDoh),
                onUpstreamFailure: (typeof _internalOpts?.onProxyRuntimeError === 'function' || emitNetAnomaly)
                    ? (info) => {
                        if (typeof _internalOpts?.onProxyRuntimeError === 'function') {
                            try { _internalOpts.onProxyRuntimeError(info); } catch {}
                        }
                        if (emitNetAnomaly) {
                            emitNetAnomaly({
                                source: 'private-dns',
                                stage: 'dns',
                                reason: info?.reason || 'dns_resolve_failed',
                                targetHost: null,
                                targetPort: null,
                                repCode: null,
                                message: info?.rawError || info?.shortLabel || 'Encrypted DNS upstream failed'
                            });
                        }
                    }
                    : null,
                onUpstreamRecovered: typeof _internalOpts?.onProxyRuntimeRecovered === 'function' ? _internalOpts.onProxyRuntimeRecovered : null
            });
        } catch (err) {
            const wrapped = new Error(
                `[netd-bridge] Fail-closed: encrypted DNS tunnel over proxy failed (${err?.message || err}); refusing to fall back to direct public DoT or unencrypted DNS.`
            );
            Object.assign(wrapped, {
                exitCode: err?.exitCode ?? null,
                signal: err?.signal ?? null,
                netdStderr: err?.netdStderr ?? null,
                netdBin: err?.netdBin ?? effectiveDohExec ?? null,
                pluginsDir: err?.pluginsDir ?? execPluginsDir ?? null,
                ...(err instanceof Error ? { cause: err } : {})
            });
            throw wrapped;
        }
        if (!privateDns || !privateDns.tunnelledViaProxy) {
            try { privateDns?.close(); } catch { /* ignore */ }
            throw new Error('[netd-bridge] Fail-closed: encrypted DNS stack did not establish a proxy-tunnelled upstream.');
        }
    }

    // 2. Launch native xfrpc-ios `netd` engine when enabled & available
    let nativeFallbackReason = null;
    if (willAttemptNetd) {
        let innerRelay = null;
        let netdChild = null;
        let tcp2udp = null;
        try {
            let proxyPort = await reserveLoopbackPort();
            let dnsPort = privateDns ? await reserveLoopbackPort() : null;

            const safeId = String(profileId || 'default').replace(/[^a-zA-Z0-9._-]/g, '_');
            const profRunDir = path.join(runtimeRoot, safeId);
            ensurePrivateDirectory(profRunDir, { requireOwner: true });
            if (process.platform === 'darwin') stripDarwinQuarantineAndAcl(profRunDir);

            // Determine upstream router target for libnetd_router
            let upstreamUri;
            let effectiveKind = normalizedProxyKind;
            if (canPassProxyDirectlyToNetdRouter(proxy, blockUdp, { enforceTargetFirewall: blockPrivateTargets, udpMode: cfg.udp_mode })) {
                const authPrefix = (proxy.username || proxy.password)
                    ? `${proxy.username || ''}:${proxy.password || ''}@`
                    : '';
                const targetHost = resolvedProxyHost.includes(':') ? `[${resolvedProxyHost}]` : resolvedProxyHost;
                upstreamUri = `${effectiveKind}://${authPrefix}${targetHost}:${proxy.port}`;
            } else {
                innerRelay = await startLocalProxyRelay(proxy, {
                    blockUdp,
                    udpMode: cfg.udp_mode,
                    tcp2udpFallback: cfg.tcp2udp_enable,
                    ipv4Only: enforceIpv4Only,
                    blockPrivateTargets,
                    protectedPorts: initialProtectedPorts,
                    allowedLoopbackPorts,
                    allowLoopbackCallbacks,
                    resolveFailoverTargets: (privateDns && typeof privateDns.resolveFailoverTargets === 'function')
                        ? (ip, port) => privateDns.resolveFailoverTargets(ip, port, {
                            // Keep explicit custom 'dot-private' strictly on encrypted-DNS sibling IPs;
                            // default 'xfrpc-private-dns' may fail over to same-upstream hostname if all DoH IPs are blackholed.
                            allowHostnameFailover: cfg.dns_disguise !== 'dot-private'
                        })
                        : null,
                    reportTargetConnectResult: (privateDns && typeof privateDns.markTargetConnectResult === 'function')
                        ? (ev) => privateDns.markTargetConnectResult(ev)
                        : null,
                    onAnomaly: emitNetAnomaly
                        ? (ev) => emitNetAnomaly({ source: 'proxy-relay', ...ev })
                        : null
                });
                if (!innerRelay) {
                    throw new Error('Failed to start inner proxy relay for netd');
                }
                effectiveKind = normalizeProxyKindForNetd(innerRelay.kind);
                upstreamUri = `${effectiveKind}://${innerRelay.host}:${innerRelay.port}`;
            }

            // Configure libnetd_tls (+ libnetd_dot ONLY when proxy-tunnelled privateDns is active).
            // Never load libnetd_dot with public WAN IPs (1.1.1.1:853 / 8.8.8.8:853) on a proxied profile!
            // On macOS, force backend=apple (native Security.framework) so libnetd_tls never falls through
            // ossl_load() to dlopen("libcrypto.dylib"), which macOS kills with SIGABRT on clean Macs without Homebrew OpenSSL.
            const tlsCfgParts = [effectivePlatform === 'darwin' ? 'backend=apple' : 'backend=auto'];
            let dotServers = null;
            let dotTlsProfile = '';
            if (privateDns) {
                dotServers = privateDns.directDotServers || `127.0.0.1:${privateDns.dotBridgePort}#localhost`;
                assertLoopbackOnlyDotServers(dotServers);
                if (privateDns.caPath) {
                    if (process.platform === 'darwin') stripDarwinQuarantineAndAcl(privateDns.caPath);
                    tlsCfgParts.push(`private_dns.ca=${privateDns.caPath}`, 'private_dns.verify=1');
                    dotTlsProfile = ';tls_profile=private_dns';
                }
            }

            const splitPart = cfg.dns_split_rules ? `;split_dns=${cfg.dns_split_rules}` : '';
            // When using our own proxy-tunnelled private encrypted DNS over a SOCKS5 upstream,
            // enable socks5_local_dns=1 so netd resolves every domain via libnetd_dot -> nexus-doh/proxy-tunnel!
            // Keep socks5_local_dns=0 for 'remote-proxy' (where libnetd_dot is omitted completely).
            const useSocks5LocalDns = Boolean(
                privateDns
                && privateDns.tunnelledViaProxy
                && cfg.dns_disguise !== 'remote-proxy'
                && effectiveKind === 'socks5'
            );

            const instanceTag = `${process.pid}-${++netdIniInstanceSeq}`;
            const iniPath = path.join(profRunDir, `netd-${instanceTag}.ini`);
            const tlsStateDir = path.join(profRunDir, `tls-base-${instanceTag}`);
            const tlsKeyDir = path.join(profRunDir, `tls-key-${instanceTag}`);
            let tlsBaselineDirsReady = false;
            const ensureTlsBaselineDirs = () => {
                if (tlsBaselineDirsReady) return;
                ensurePrivateDirectory(tlsStateDir, { requireOwner: true });
                ensurePrivateDirectory(tlsKeyDir, { requireOwner: true });
                if (process.platform === 'darwin') {
                    stripDarwinQuarantineAndAcl(tlsStateDir);
                    stripDarwinQuarantineAndAcl(tlsKeyDir);
                }
                tlsBaselineDirsReady = true;
            };
            let darwinPluginCacheDir = null;
            const resolveDarwinPluginCacheDir = () => {
                if (process.platform !== 'darwin') return null;
                if (darwinPluginCacheDir) return darwinPluginCacheDir;
                try {
                    const candidate = path.join(resolveDarwinTrustedBaseDir(), 'plugin-cache');
                    ensurePrivateDirectory(candidate, { requireOwner: true });
                    stripDarwinQuarantineAndAcl(candidate);
                    darwinPluginCacheDir = candidate;
                    return candidate;
                } catch {
                    return null;
                }
            };
            const bootTimeoutMs = Number.isFinite(Number(_internalOpts?.netdBootTimeoutMs)) && Number(_internalOpts.netdBootTimeoutMs) > 0
                ? Number(_internalOpts.netdBootTimeoutMs)
                : 4500;

            const spawnAndWaitNetd = async (
                execBinPath,
                pluginsDirPath,
                attemptProxyPort,
                attemptDnsPort,
                { pinMode = 'cdhash', includeTlsBaseline = true } = {}
            ) => {
                const tlsPluginPath = path.join(pluginsDirPath, 'libnetd_tls.dylib');
                const dotPluginPath = path.join(pluginsDirPath, 'libnetd_dot.dylib');
                const routerPluginPath = path.join(pluginsDirPath, 'libnetd_router.dylib');
                const fwdPluginPath = path.join(pluginsDirPath, 'libnetd_fwd_local.dylib');
                const attemptTlsCfgParts = [...tlsCfgParts];
                if (includeTlsBaseline) {
                    ensureTlsBaselineDirs();
                    attemptTlsCfgParts.push(
                        `baseline_path=${path.join(tlsStateDir, 'tls.baseline')}`,
                        'baseline_bootstrap=1',
                        `baseline_key_path=${path.join(tlsKeyDir, 'tls.key')}`,
                        'baseline_key_generate=1',
                        `baseline_seal_path=${path.join(tlsStateDir, 'tls.seal')}`
                    );
                }
                const pinOpts = { mode: pinMode };
                const pluginLines = [
                    `plugin = tls|${tlsPluginPath}|${computeNetdLocalPluginPinHex(tlsPluginPath, pinOpts)}|${attemptTlsCfgParts.join(';')}`
                ];
                if (privateDns && attemptDnsPort) {
                    pluginLines.push(
                        `plugin = dot|${dotPluginPath}|${computeNetdLocalPluginPinHex(dotPluginPath, pinOpts)}|servers=${dotServers}${dotTlsProfile};listen=127.0.0.1:${attemptDnsPort};timeout_ms=15000;fallback_plain=0;min_ttl=30;max_ttl=600;refresh_before=60;pool_idle_ms=120000${splitPart}`
                    );
                }
                pluginLines.push(
                    `plugin = router|${routerPluginPath}|${computeNetdLocalPluginPinHex(routerPluginPath, pinOpts)}|default=proxy;upstream=${upstreamUri}`,
                    `plugin = fwd_local|${fwdPluginPath}|${computeNetdLocalPluginPinHex(fwdPluginPath, pinOpts)}|listen=127.0.0.1:${attemptProxyPort};mode=mixed;workers=4;socks5_local_dns=${useSocks5LocalDns ? 1 : 0}`
                );

                // Strict xfrpc-ios INI parser rejects unknown [common] keys such as log_level.
                const iniContent = [
                    '[common]',
                    'server_addr = none',
                    '',
                    '[plugins]',
                    'async_load = false',
                    ...pluginLines,
                    ''
                ].join('\n');
                writePrivateFile(iniPath, iniContent);
                if (process.platform === 'darwin') stripDarwinQuarantineAndAcl(iniPath);

                const netdEnv = {
                    ...process.env,
                    NETD_EGRESS: effectiveNetdEgress
                };
                if (!netdEnv.NETD_PLUGIN_DIR) {
                    const pluginCache = resolveDarwinPluginCacheDir();
                    if (pluginCache) netdEnv.NETD_PLUGIN_DIR = pluginCache;
                }
                if (!_internalOpts?.preserveNetdTrustEnv) {
                    delete netdEnv.NETD_PLUGIN_SIGNING_TEAM_ID;
                    delete netdEnv.NETD_PLUGIN_REQUIRE_APPLE_ANCHOR;
                    delete netdEnv.NETD_REQUIRE_MACOS_TRUST_ANCHOR;
                    delete netdEnv.NETD_PLUGIN_TRUST_PUBKEY;
                }
                if (privateDns && attemptDnsPort) {
                    netdEnv.NETD_DNS = `127.0.0.1:${attemptDnsPort}`;
                } else {
                    delete netdEnv.NETD_DNS;
                }

                const child = spawn(execBinPath, ['-f', '-c', iniPath], {
                    cwd: path.dirname(execBinPath || netdExec),
                    env: netdEnv,
                    detached: process.platform !== 'win32',
                    stdio: ['ignore', 'pipe', 'pipe']
                });
                registerManagedNetdChild(child);

                let netdStderr = '';
                let netdStdout = '';
                const netdLogPath = path.join(profRunDir, 'netd.log');
                let netdLogBytes = 0;
                const appendNetdLog = (streamLabel, chunk) => {
                    try {
                        if (netdLogBytes >= 256 * 1024) return;
                        const text = String(chunk || '').trimEnd();
                        if (!text) return;
                        const line = `[${new Date().toISOString()}] [${streamLabel}] ${text}\n`;
                        netdLogBytes += Buffer.byteLength(line, 'utf8');
                        fs.appendFileSync(netdLogPath, line, { mode: 0o600 });
                    } catch {}
                };
                child.stderr.on('data', (d) => {
                    const s = d.toString('utf8');
                    netdStderr = (netdStderr + s).slice(-4096);
                    appendNetdLog('stderr', s);
                    netdStderrTracker.pushChunk(s);
                });
                child.once('close', () => {
                    netdStderrTracker.flushRemainder();
                });
                child.stdout.on('data', (d) => {
                    const s = d.toString('utf8');
                    netdStdout = (netdStdout + s).slice(-2048);
                    appendNetdLog('stdout', s);
                });

                let exitedEarly = false;
                let exitCode = null;
                let exitSignal = null;
                let spawnErr = null;
                child.once('error', (err) => {
                    spawnErr = err;
                    exitedEarly = true;
                });
                child.once('exit', (code, sig) => {
                    exitCode = code;
                    exitSignal = sig;
                    exitedEarly = true;
                });

                const buildNetdDiagStderr = () => {
                    const parts = [
                        netdStderr.trim(),
                        netdStdout.trim() ? `[stdout] ${netdStdout.trim()}` : '',
                        netdMirrorError ? `[mirrorError] ${netdMirrorError}` : '',
                        process.platform === 'darwin'
                            ? collectDarwinBinaryDiagnostics(execBinPath, pluginsDirPath, [iniPath])
                            : ''
                    ].filter(Boolean);
                    return parts.join('\n').slice(-4096);
                };

                const attachNetdDiagnostics = (targetErr, finalExitCode, finalSignal) => {
                    if (!targetErr || typeof targetErr !== 'object') return targetErr;
                    const diagStderr = buildNetdDiagStderr();
                    return Object.assign(targetErr, {
                        exitCode: finalExitCode ?? null,
                        signal: finalSignal ?? null,
                        netdStderr: diagStderr || null,
                        netdBin: execBinPath,
                        pluginsDir: pluginsDirPath
                    });
                };

                try {
                    await waitForTcpReady('127.0.0.1', attemptProxyPort, bootTimeoutMs, () => !exitedEarly && child.exitCode === null);
                } catch (waitErr) {
                    if (exitedEarly || child.exitCode !== null || child.signalCode !== null) {
                        await new Promise((r) => setTimeout(r, 40));
                        const finalExitCode = exitCode !== null ? exitCode : child.exitCode;
                        const finalSignal = exitSignal || child.signalCode || null;
                        const codePart = finalExitCode !== null ? `code=${finalExitCode}` : (finalSignal ? `signal=${finalSignal}` : '');
                        const detail = [codePart, spawnErr?.message, netdStderr.trim()].filter(Boolean).join(' | ');
                        try { await terminateChildProcess(child, { graceMs: 200 }); } catch {}
                        const err = new Error(`netd exited before listening${detail ? ` (${detail})` : ''}`);
                        throw attachNetdDiagnostics(err, finalExitCode, finalSignal);
                    }
                    const finalExitCode = exitCode !== null ? exitCode : child.exitCode;
                    const finalSignal = exitSignal || child.signalCode || null;
                    try { await terminateChildProcess(child, { graceMs: 200 }); } catch {}
                    throw attachNetdDiagnostics(waitErr, finalExitCode, finalSignal);
                }
                if (exitedEarly || child.exitCode !== null || child.signalCode !== null) {
                    const finalExitCode = exitCode !== null ? exitCode : child.exitCode;
                    const finalSignal = exitSignal || child.signalCode || null;
                    const codePart = finalExitCode !== null ? `code=${finalExitCode}` : (finalSignal ? `signal=${finalSignal}` : '');
                    const detail = [codePart, spawnErr?.message, netdStderr.trim()].filter(Boolean).join(' | ');
                    try { await terminateChildProcess(child, { graceMs: 200 }); } catch {}
                    const err = new Error(`netd exited early${detail ? ` (${detail})` : ''}`);
                    throw attachNetdDiagnostics(err, finalExitCode, finalSignal);
                }
                return child;
            };

            let activeNetdExec = effectiveNetdExec;
            let activePluginsDir = effectivePluginsDir;
            let activePinMode = detectNetdLocalPluginPinMode(activeNetdExec, effectivePlatform);
            let activeIncludeTlsBaseline = detectNetdTlsBaselineSupport(path.join(activePluginsDir, 'libnetd_tls.dylib'));
            const triedContracts = new Set();
            let didDarwinAdhocRefresh = false;
            let firstAttemptErr = null;

            for (;;) {
                const contractKey = `${activePinMode}|${activeIncludeTlsBaseline ? '1' : '0'}|${didDarwinAdhocRefresh ? 'r' : '0'}`;
                triedContracts.add(contractKey);
                try {
                    netdChild = await spawnAndWaitNetd(activeNetdExec, activePluginsDir, proxyPort, dnsPort, {
                        pinMode: activePinMode,
                        includeTlsBaseline: activeIncludeTlsBaseline
                    });
                    break;
                } catch (attemptErr) {
                    if (!firstAttemptErr) firstAttemptErr = attemptErr;
                    const adapted = classifyNetdContractMismatch(attemptErr, {
                        pinMode: activePinMode,
                        includeTlsBaseline: activeIncludeTlsBaseline
                    });
                    if (adapted) {
                        const nextKey = `${adapted.nextPinMode}|${adapted.nextIncludeTlsBaseline ? '1' : '0'}|${didDarwinAdhocRefresh ? 'r' : '0'}`;
                        if (!triedContracts.has(nextKey)) {
                            console.warn(
                                `[netd-bridge] Adapting netd plugin contract (${adapted.reason}): pin=${activePinMode}->${adapted.nextPinMode}, tlsBaseline=${activeIncludeTlsBaseline}->${adapted.nextIncludeTlsBaseline}`
                            );
                            activePinMode = adapted.nextPinMode;
                            activeIncludeTlsBaseline = adapted.nextIncludeTlsBaseline;
                            proxyPort = await reserveLoopbackPort();
                            dnsPort = privateDns ? await reserveLoopbackPort() : null;
                            continue;
                        }
                    }
                    // On macOS without an explicit test netdBin override, self-heal once by force-refreshing
                    // mirrored binaries with quarantine strip + ad-hoc re-sign and fresh loopback ports.
                    if (process.platform === 'darwin' && !hasExplicitNetdBinOverride && !didDarwinAdhocRefresh) {
                        didDarwinAdhocRefresh = true;
                        const refreshed = resolveExecutableNetdPaths({ forceRefresh: true, resignAdhoc: true });
                        activeNetdExec = refreshed.bin;
                        activePluginsDir = refreshed.pluginsDir;
                        proxyPort = await reserveLoopbackPort();
                        dnsPort = privateDns ? await reserveLoopbackPort() : null;
                        continue;
                    }
                    if (attemptErr && typeof attemptErr === 'object' && firstAttemptErr && firstAttemptErr !== attemptErr && firstAttemptErr.message) {
                        attemptErr.firstAttemptError = firstAttemptErr.message;
                        if (firstAttemptErr.netdStderr && !attemptErr.netdStderr) {
                            attemptErr.netdStderr = firstAttemptErr.netdStderr;
                        }
                    }
                    throw attemptErr;
                }
            }

            if (cfg.tcp2udp_enable && !blockUdp && effectiveKind === 'socks5') {
                try {
                    tcp2udp = await startTcp2UdpBridge('127.0.0.1', proxyPort);
                } catch {
                    tcp2udp = null;
                }
            }

            let closeAllPromise = null;
            let closingIntentionally = false;
            let circuitBreakerServer = null;
            const circuitBreakerSockets = new Set();
            const armFailClosedLoopbackCircuitBreaker = () => {
                if (closingIntentionally || circuitBreakerServer || !Number.isInteger(proxyPort) || proxyPort <= 0) {
                    return;
                }
                try {
                    const srv = net.createServer((sock) => {
                        circuitBreakerSockets.add(sock);
                        sock.once('close', () => circuitBreakerSockets.delete(sock));
                        sock.on('error', () => {});
                        sock.setTimeout(1500, () => { try { sock.destroy(); } catch { /* ignore */ } });
                        sock.once('data', (chunk) => {
                            try {
                                if (chunk && chunk[0] === 0x05) {
                                    // SOCKS5 greeting -> no-auth -> immediate 0x01 general SOCKS failure on command
                                    sock.write(Buffer.from([0x05, 0x00]));
                                    sock.once('data', () => {
                                        try {
                                            sock.end(Buffer.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                                        } catch {
                                            try { sock.destroy(); } catch { /* ignore */ }
                                        }
                                    });
                                } else {
                                    sock.end('HTTP/1.1 503 Proxy Disconnected (Direct Egress Blocked)\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
                                }
                            } catch {
                                try { sock.destroy(); } catch { /* ignore */ }
                            }
                        });
                    });
                    srv.on('error', () => {
                        try { srv.close(); } catch { /* ignore */ }
                        if (circuitBreakerServer === srv) circuitBreakerServer = null;
                    });
                    srv.listen({ host: '127.0.0.1', port: proxyPort, exclusive: true });
                    srv.unref?.();
                    circuitBreakerServer = srv;
                } catch {
                    circuitBreakerServer = null;
                }
            };
            const closeCircuitBreaker = () => {
                for (const s of circuitBreakerSockets) {
                    try { s.destroy(); } catch { /* ignore */ }
                }
                circuitBreakerSockets.clear();
                if (circuitBreakerServer) {
                    const srv = circuitBreakerServer;
                    circuitBreakerServer = null;
                    return new Promise((resolve) => {
                        try {
                            srv.close(() => resolve());
                        } catch {
                            resolve();
                        }
                    });
                }
                return Promise.resolve();
            };
            const onNetdUnexpectedExit = typeof _internalOpts?.onNetdUnexpectedExit === 'function'
                ? _internalOpts.onNetdUnexpectedExit
                : null;
            const autoRestartNetd = Boolean(_internalOpts?.autoRestartNetd);
            const maxNetdRestarts = Number.isInteger(_internalOpts?.maxNetdRestarts) && _internalOpts.maxNetdRestarts >= 0
                ? _internalOpts.maxNetdRestarts
                : 3;
            const netdRestartWindowMs = Number.isFinite(Number(_internalOpts?.netdRestartWindowMs)) && Number(_internalOpts.netdRestartWindowMs) > 0
                ? Number(_internalOpts.netdRestartWindowMs)
                : 60_000;
            const netdRestartTimestamps = [];
            let respawnInFlight = null;

            const attachUnexpectedExitWatcher = (watchedChild) => {
                if (!watchedChild) return;
                const deadPid = watchedChild.pid || null;
                watchedChild.once('exit', (code, signal) => {
                    if (closingIntentionally || watchedChild !== netdChild) return;
                    // Always arm fail-closed circuit breaker immediately so zero packets leak during recovery
                    armFailClosedLoopbackCircuitBreaker();

                    const now = Date.now();
                    while (netdRestartTimestamps.length > 0 && now - netdRestartTimestamps[0] > netdRestartWindowMs) {
                        netdRestartTimestamps.shift();
                    }

                    if (!autoRestartNetd || netdRestartTimestamps.length >= maxNetdRestarts || respawnInFlight) {
                        if (onNetdUnexpectedExit) {
                            try {
                                onNetdUnexpectedExit({
                                    profileId,
                                    engine: 'xfrpc-netd',
                                    pid: deadPid,
                                    exitCode: code ?? null,
                                    signal: signal || null,
                                    recovered: false,
                                    restartAttempt: netdRestartTimestamps.length
                                });
                            } catch { /* ignore */ }
                        }
                        return;
                    }

                    netdRestartTimestamps.push(now);
                    const attemptNo = netdRestartTimestamps.length;
                    respawnInFlight = (async () => {
                        let recovered = false;
                        try {
                            await new Promise((r) => setTimeout(r, 35));
                            if (closingIntentionally) return;
                            await closeCircuitBreaker();
                            if (closingIntentionally) return;
                            const respawned = await spawnAndWaitNetd(activeNetdExec, activePluginsDir, proxyPort, dnsPort, {
                                pinMode: activePinMode,
                                includeTlsBaseline: activeIncludeTlsBaseline
                            });
                            if (closingIntentionally) {
                                try { await terminateChildProcess(respawned, { graceMs: 200 }); } catch {}
                                return;
                            }
                            netdChild = respawned;
                            recovered = true;
                            attachUnexpectedExitWatcher(respawned);
                        } catch {
                            recovered = false;
                            if (!closingIntentionally) {
                                armFailClosedLoopbackCircuitBreaker();
                            }
                        } finally {
                            respawnInFlight = null;
                        }
                        if (!closingIntentionally && onNetdUnexpectedExit) {
                            try {
                                onNetdUnexpectedExit({
                                    profileId,
                                    engine: 'xfrpc-netd',
                                    pid: deadPid,
                                    exitCode: code ?? null,
                                    signal: signal || null,
                                    recovered,
                                    restartAttempt: attemptNo
                                });
                            } catch { /* ignore */ }
                        }
                    })();
                });
            };
            attachUnexpectedExitWatcher(netdChild);

            const closeAll = () => {
                if (closeAllPromise) return closeAllPromise;
                closingIntentionally = true;
                closeAllPromise = (async () => {
                    if (respawnInFlight) {
                        try { await respawnInFlight; } catch { /* ignore */ }
                    }
                    await closeCircuitBreaker();
                    try { tcp2udp?.close(); } catch { /* ignore */ }
                    await Promise.allSettled([
                        terminateChildProcess(netdChild),
                        Promise.resolve().then(() => privateDns?.close?.())
                    ]);
                    try { innerRelay?.close(); } catch { /* ignore */ }
                    try { fs.rmSync(iniPath, { force: true }); } catch { /* ignore */ }
                    try { fs.rmSync(tlsStateDir, { recursive: true, force: true }); } catch { /* ignore */ }
                    try { fs.rmSync(tlsKeyDir, { recursive: true, force: true }); } catch { /* ignore */ }
                })();
                return closeAllPromise;
            };

            const getProtectedPorts = () => collectValidLoopbackPorts(
                initialProtectedPorts,
                proxyPort,
                dnsPort,
                privateDns?.dohPort,
                privateDns?.dotBridgePort,
                privateDns?.uplinkTunnelPorts,
                privateDns?.getProtectedPorts?.() || privateDns?.protectedPorts,
                innerRelay?.port,
                tcp2udp?.port
            );
            const protectedPorts = getProtectedPorts();
            innerRelay?.updateTargetPolicy?.({ protectedPorts });

            return {
                engine: 'xfrpc-netd',
                host: '127.0.0.1',
                port: proxyPort,
                kind: effectiveKind === 'http' ? 'http' : 'socks5',
                dnsStubPort: dnsPort,
                dohPort: privateDns?.dohPort || null,
                dohUrl: privateDns?.dohUrl || null,
                dotBridgePort: privateDns?.dotBridgePort || null,
                innerRelayPort: innerRelay?.port || null,
                dnsCaPath: privateDns?.caPath || null,
                dnsCacheFilePath: privateDns?.cacheFilePath || null,
                getDnsCacheStats: privateDns?.getCacheStats || null,
                dnsDisguise: cfg.dns_disguise,
                dnsServers: privateDns ? privateDns.serversSummary : null,
                dnsMode: privateDns
                    ? (useSocks5LocalDns ? 'xfrpc-private-doh+dot-local' : 'xfrpc-private-doh+dot')
                    : 'remote-proxy',
                udpMode: cfg.udp_mode,
                udpSupported: effectiveKind === 'socks5' && !blockUdp,
                tcp2udpPort: tcp2udp?.port || null,
                protectedPorts,
                getProtectedPorts,
                updateTargetPolicy: (next) => innerRelay?.updateTargetPolicy?.(next),
                upstreamMode: innerRelay ? `${proxy.kind || 'socks5'}-via-relay` : String(proxy.kind || 'socks5'),
                pid: netdChild.pid || null,
                dohPid: privateDns?.dohPid || null,
                fallbackFromNetd: false,
                fallbackReason: null,
                getRecentNetdLines: netdStderrTracker.getRecentNetdLines,
                close: closeAll
            };
        } catch (err) {
            try { tcp2udp?.close(); } catch { /* ignore */ }
            try { await terminateChildProcess(netdChild, { graceMs: 300 }); } catch { /* ignore */ }
            try { innerRelay?.close(); } catch { /* ignore */ }
            try { await privateDns?.close?.(); } catch { /* ignore */ }
            privateDns = null;

            if (String(err?.message || '').includes('Fail-closed:')) {
                throw err;
            }
            if (failClosedEncryptedDns) {
                const wrapped = new Error(
                    `[netd-bridge] Fail-closed: native netd boot failed (${err?.message || err}) under explicit encrypted DNS disguise "${cfg.dns_disguise}"; refusing to fall back to unencrypted node-relay.`
                );
                Object.assign(wrapped, {
                    exitCode: err?.exitCode ?? null,
                    signal: err?.signal ?? null,
                    netdStderr: err?.netdStderr ?? null,
                    netdBin: err?.netdBin ?? effectiveNetdExec ?? null,
                    pluginsDir: err?.pluginsDir ?? execPluginsDir ?? null,
                    ...(err?.firstAttemptError ? { firstAttemptError: err.firstAttemptError } : {}),
                    ...(err instanceof Error ? { cause: err } : {})
                });
                throw wrapped;
            }
            nativeFallbackReason = err?.message || String(err);
            console.warn(`[netd-bridge] Native netd boot failed (${nativeFallbackReason}); falling back to node-relay.`);
        }
    } else if (failClosedEncryptedDns) {
        throw new Error(
            `[netd-bridge] Fail-closed: native netd unavailable under explicit encrypted DNS disguise "${cfg.dns_disguise}"; refusing to fall back to unencrypted node-relay.`
        );
    }

    // 3. Fallback: pure Node.js SOCKS5/HTTP relay (DNS resolved remotely by upstream proxy)
    const fallback = await startLocalProxyRelay(proxy, {
        blockUdp,
        udpMode: cfg.udp_mode,
        tcp2udpFallback: cfg.tcp2udp_enable,
        ipv4Only: enforceIpv4Only,
        blockPrivateTargets,
        protectedPorts: initialProtectedPorts,
        allowedLoopbackPorts,
        allowLoopbackCallbacks,
        onAnomaly: emitNetAnomaly
            ? (ev) => emitNetAnomaly({ source: 'proxy-relay', ...ev })
            : null
    });
    if (!fallback) {
        return null;
    }

    let tcp2udp = null;
    if (cfg.tcp2udp_enable && !blockUdp && fallback.kind === 'socks5') {
        try {
            tcp2udp = await startTcp2UdpBridge(fallback.host, fallback.port);
        } catch {
            tcp2udp = null;
        }
    }

    const getFallbackProtectedPorts = () => collectValidLoopbackPorts(
        initialProtectedPorts,
        fallback.port,
        privateDns?.dohPort,
        privateDns?.dotBridgePort,
        privateDns?.uplinkTunnelPorts,
        privateDns?.getProtectedPorts?.() || privateDns?.protectedPorts,
        tcp2udp?.port
    );
    const fallbackProtectedPorts = getFallbackProtectedPorts();
    fallback.updateTargetPolicy?.({ protectedPorts: fallbackProtectedPorts });

    return {
        engine: 'node-relay',
        host: fallback.host,
        port: fallback.port,
        kind: fallback.kind,
        dnsStubPort: null,
        dohPort: privateDns?.dohPort || null,
        dohUrl: privateDns?.dohUrl || null,
        dotBridgePort: privateDns?.dotBridgePort || null,
        innerRelayPort: null,
        dnsCaPath: privateDns?.caPath || null,
        dnsDisguise: cfg.dns_disguise,
        dnsServers: privateDns?.serversSummary || null,
        dnsMode: privateDns ? 'xfrpc-private-doh' : 'remote-proxy',
        udpMode: cfg.udp_mode,
        udpSupported: Boolean(fallback.udpSupported) && cfg.udp_mode !== 'block-udp',
        tcp2udpPort: tcp2udp?.port || null,
        protectedPorts: fallbackProtectedPorts,
        getProtectedPorts: getFallbackProtectedPorts,
        updateTargetPolicy: (next) => fallback.updateTargetPolicy?.(next),
        upstreamMode: String(proxy.kind || 'socks5'),
        pid: null,
        dohPid: privateDns?.dohPid || null,
        fallbackFromNetd: Boolean(nativeFallbackReason),
        fallbackReason: nativeFallbackReason,
        getRecentNetdLines: netdStderrTracker.getRecentNetdLines,
        close: async () => {
            try { tcp2udp?.close(); } catch { /* ignore */ }
            try { fallback.close(); } catch { /* ignore */ }
            try { await privateDns?.close?.(); } catch { /* ignore */ }
        }
    };
}
