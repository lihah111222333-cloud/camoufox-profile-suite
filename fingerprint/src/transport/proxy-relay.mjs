// SPDX-License-Identifier: AGPL-3.0-or-later
// Zero-dependency local loopback proxy relay for Camoufox Studio.
// - Translates local unauthenticated SOCKS5 (TCP CONNECT + UDP ASSOCIATE, RFC 1928)
//   to an upstream SOCKS5 server with RFC 1929 username/password authentication.
// - Translates local unauthenticated HTTP/CONNECT proxy to an upstream HTTP/HTTPS proxy
//   with Proxy-Authorization injection.
// Strictly binds to 127.0.0.1 on an ephemeral port and never logs credentials.

import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import net from 'node:net';
import { pipeline } from 'node:stream';
import tls from 'node:tls';

const SOCKS_VER = 0x05;
const MAX_HANDSHAKE_BUFFER_BYTES = 65536;
const IDLE_SOCKET_TIMEOUT_MS = 180_000;
const DNS_CACHE_TTL_MS = 30_000;

function normalizePortSet(ports) {
    const out = new Set();
    if (!ports) return out;
    for (const raw of ports) {
        const num = Number(raw);
        if (Number.isInteger(num) && num > 0 && num <= 65535) {
            out.add(num);
        }
    }
    return out;
}

function safeRelayString(value) {
    if (value === null || value === undefined) return '';
    const t = typeof value;
    if (t === 'string') return value;
    if (t === 'number') return Number.isFinite(value) ? String(value) : '';
    if (t === 'boolean' || t === 'bigint') return String(value);
    if (t === 'symbol' || t === 'function') return '';
    if (t === 'object') {
        if (value instanceof Error) {
            try {
                return typeof value.message === 'string' && value.message
                    ? value.message
                    : (typeof value.code === 'string' ? value.code : 'Error');
            } catch {
                return 'Error';
            }
        }
        try {
            const s = String(value);
            return s === '[object Object]' ? '' : s;
        } catch {
            return '';
        }
    }
    return '';
}

function stripHostFormatting(rawHost) {
    let host = safeRelayString(rawHost)
        .trim()
        .replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, '')
        .replace(/[\t\r\n]/g, '')
        .toLowerCase();
    if (!host) return '';
    if (host.includes('://') || host.startsWith('//')) {
        host = host.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/^\/\//, '');
    }
    const pathCut = host.search(/[/?#\\\s]/);
    if (pathCut !== -1) host = host.slice(0, pathCut);
    const atIdx = host.lastIndexOf('@');
    if (atIdx !== -1) host = host.slice(atIdx + 1);
    if (host.startsWith('[') && host.includes(']')) {
        host = host.slice(1, host.indexOf(']'));
    } else if (host.indexOf(':') !== -1 && host.indexOf(':') === host.lastIndexOf(':')) {
        host = host.slice(0, host.indexOf(':'));
    }
    // Strip IPv6 zone identifier (e.g. fe80::1%en0 or ::1%25lo0)
    const pct = host.indexOf('%');
    if (pct !== -1) host = host.slice(0, pct);
    // Strip trailing DNS root dot
    while (host.endsWith('.')) host = host.slice(0, -1);
    return host;
}

/**
 * Parses standard dotted-quad as well as POSIX inet_aton / WHATWG non-standard
 * 1..4 segment decimal, octal (0177...), and hex (0x7f...) IPv4 literals.
 * Returns `[a, b, c, d]` for valid IPv4 literals, `'invalid'` for malformed
 * numeric-only IPv4 tokens (fail-closed), or `null` for non-IPv4 hostnames.
 */
function parseFlexibleIpv4Octets(ip) {
    if (!ip) return null;
    if (!/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/i.test(ip)) {
        return null;
    }
    const rawParts = ip.split('.');
    if (rawParts.length < 1 || rawParts.length > 4) return 'invalid';
    const nums = [];
    for (const part of rawParts) {
        let val;
        if (/^0x[0-9a-f]+$/i.test(part)) {
            val = Number.parseInt(part.slice(2), 16);
        } else if (part.length > 1 && part.startsWith('0')) {
            if (!/^0[0-7]+$/.test(part)) return 'invalid';
            val = Number.parseInt(part, 8);
        } else if (/^\d+$/.test(part)) {
            val = Number(part);
        } else {
            return 'invalid';
        }
        if (!Number.isInteger(val) || val < 0 || val > 0xffffffff) {
            return 'invalid';
        }
        nums.push(val);
    }
    if (nums.length === 1) {
        const [a] = nums;
        return [(a >>> 24) & 0xff, (a >>> 16) & 0xff, (a >>> 8) & 0xff, a & 0xff];
    }
    if (nums.length === 2) {
        const [a, b] = nums;
        if (a > 0xff || b > 0xffffff) return 'invalid';
        return [a, (b >>> 16) & 0xff, (b >>> 8) & 0xff, b & 0xff];
    }
    if (nums.length === 3) {
        const [a, b, c] = nums;
        if (a > 0xff || b > 0xff || c > 0xffff) return 'invalid';
        return [a, b, (c >>> 8) & 0xff, c & 0xff];
    }
    const [a, b, c, d] = nums;
    if (a > 0xff || b > 0xff || c > 0xff || d > 0xff) return 'invalid';
    return [a, b, c, d];
}

function expandIpv6Words(ip) {
    if (!ip || !ip.includes(':')) return null;
    let normalized = ip;
    const lastColon = normalized.lastIndexOf(':');
    if (lastColon !== -1 && normalized.slice(lastColon + 1).includes('.')) {
        const v4 = parseFlexibleIpv4Octets(normalized.slice(lastColon + 1));
        if (!Array.isArray(v4)) return null;
        const hi = ((v4[0] << 8) | v4[1]).toString(16);
        const lo = ((v4[2] << 8) | v4[3]).toString(16);
        normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
    }
    const halves = normalized.split('::');
    if (halves.length > 2) return null;
    if (halves.length === 2) {
        const leftRaw = halves[0] ? halves[0].split(':') : [];
        const rightRaw = halves[1] ? halves[1].split(':') : [];
        if (leftRaw.some((g) => !g) || rightRaw.some((g) => !g)) return null;
        const fill = 8 - leftRaw.length - rightRaw.length;
        if (fill < 1) return null;
        const full = [...leftRaw, ...Array(fill).fill('0'), ...rightRaw];
        if (full.length !== 8 || full.some((w) => !/^[0-9a-f]{1,4}$/i.test(w))) return null;
        return full.map((w) => Number.parseInt(w, 16));
    }
    const full = normalized.split(':');
    if (full.length !== 8 || full.some((w) => !/^[0-9a-f]{1,4}$/i.test(w))) return null;
    return full.map((w) => Number.parseInt(w, 16));
}

function classifyIpv4Address(octets) {
    const [a, b, c] = octets;
    if (a === 127) return 'loopback';
    if (a === 0) return 'loopback'; // 0.0.0.0/8 ("this host" / unspecified)
    if (a === 10) return 'rfc1918';
    if (a === 172 && b >= 16 && b <= 31) return 'rfc1918';
    if (a === 192 && b === 168) return 'rfc1918';
    if (a === 169 && b === 254) return 'link-local';
    if (a === 100 && b >= 64 && b <= 127) return 'cgnat';
    if (a === 198 && (b === 18 || b === 19)) return 'rfc1918'; // RFC 2544 benchmark
    if (a === 192 && b === 0 && c === 0) return 'rfc1918'; // RFC 6890 IETF protocol assignments
    if (a >= 224 && a <= 239) return 'multicast'; // 224.0.0.0/4 IPv4 multicast
    if (a >= 240) return 'reserved'; // 240.0.0.0/4 Class E reserved + 255.255.255.255 broadcast
    return null;
}

function classifyIpv6WordPairAsIpv4(hiWord, loWord) {
    return classifyIpv4Address([
        (hiWord >> 8) & 0xff,
        hiWord & 0xff,
        (loWord >> 8) & 0xff,
        loWord & 0xff
    ]);
}

function isTrueDirectLoopbackHost(rawHost) {
    const host = stripHostFormatting(rawHost);
    if (!host) return false;
    if (
        host === 'localhost'
        || host.endsWith('.localhost')
        || host === 'ip6-localhost'
        || host.endsWith('.ip6-localhost')
        || host === 'ip6-loopback'
        || host.endsWith('.ip6-loopback')
    ) {
        return true;
    }
    const v4 = parseFlexibleIpv4Octets(host);
    if (Array.isArray(v4)) {
        return v4[0] === 127 || v4[0] === 0;
    }
    if (v4 === 'invalid') return false;
    const v6 = expandIpv6Words(host);
    if (!v6) return false;
    const isZero = v6.every((w) => w === 0);
    if (isZero) return true;
    const isLoopback = v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0
        && v6[4] === 0 && v6[5] === 0 && v6[6] === 0 && v6[7] === 1;
    if (isLoopback) return true;
    const isV4Mapped = v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0
        && v6[4] === 0 && v6[5] === 0xffff;
    if (isV4Mapped) {
        const hi = (v6[6] >> 8) & 0xff;
        return hi === 127 || hi === 0;
    }
    return false;
}

/**
 * Classifies whether a target host is loopback, RFC1918 private, link-local, ULA, CGNAT, multicast, reserved, or invalid.
 * Returns null for public/non-private targets, or a reason string.
 */
export function classifyPrivateOrLoopbackHost(rawHost) {
    const host = stripHostFormatting(rawHost);
    if (!host) return 'invalid';
    if (
        host === 'localhost'
        || host.endsWith('.localhost')
        || host === 'ip6-localhost'
        || host.endsWith('.ip6-localhost')
        || host === 'ip6-loopback'
        || host.endsWith('.ip6-loopback')
    ) {
        return 'loopback';
    }
    const v4 = parseFlexibleIpv4Octets(host);
    if (v4 === 'invalid') {
        return 'invalid';
    }
    if (Array.isArray(v4)) {
        return classifyIpv4Address(v4);
    }
    const v6 = expandIpv6Words(host);
    if (v6) {
        const isZero = v6.every((w) => w === 0);
        if (isZero) return 'loopback'; // ::
        const isLoopback = v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0
            && v6[4] === 0 && v6[5] === 0 && v6[6] === 0 && v6[7] === 1;
        if (isLoopback) return 'loopback'; // ::1
        // IPv6 Multicast ff00::/8
        if ((v6[0] & 0xff00) === 0xff00) return 'multicast';
        // IPv4-mapped (::ffff:a.b.c.d)
        const isV4Mapped = v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0
            && v6[4] === 0 && v6[5] === 0xffff;
        if (isV4Mapped) {
            return classifyIpv6WordPairAsIpv4(v6[6], v6[7]);
        }
        // IPv4-compatible (::a.b.c.d / ::7f00:1, where low 32 bits != 0 and != 1)
        const isV4Compatible = v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0
            && v6[4] === 0 && v6[5] === 0 && (v6[6] !== 0 || v6[7] > 1);
        if (isV4Compatible) {
            return classifyIpv6WordPairAsIpv4(v6[6], v6[7]);
        }
        // SIIT IPv4-translated (::ffff:0:a.b.c.d, RFC 2765)
        const isSiit = v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0
            && v6[4] === 0xffff && v6[5] === 0;
        if (isSiit) {
            return classifyIpv6WordPairAsIpv4(v6[6], v6[7]);
        }
        // ISATAP (*:0000:5efe:a.b.c.d or *:0200:5efe:a.b.c.d, RFC 5214)
        if ((v6[4] === 0x0000 || v6[4] === 0x0200) && v6[5] === 0x5efe) {
            const isatapCat = classifyIpv6WordPairAsIpv4(v6[6], v6[7]);
            if (isatapCat) return isatapCat;
        }
        // Teredo tunneling (2001:0000::/32, RFC 4380 — client IPv4 is XORed with 0xffff:0xffff in v6[6..7], server IPv4 in v6[2..3])
        if (v6[0] === 0x2001 && v6[1] === 0x0000) {
            const teredoXorCat = classifyIpv6WordPairAsIpv4((~v6[6]) & 0xffff, (~v6[7]) & 0xffff);
            if (teredoXorCat) return teredoXorCat;
            const teredoRawCat = classifyIpv6WordPairAsIpv4(v6[6], v6[7]);
            if (teredoRawCat) return teredoRawCat;
            const teredoSrvCat = classifyIpv6WordPairAsIpv4(v6[2], v6[3]);
            if (teredoSrvCat) return teredoSrvCat;
        }
        // RFC 6052 Well-Known NAT64 (64:ff9b::/96)
        const isWellKnownNat64 = v6[0] === 0x0064 && v6[1] === 0xff9b
            && v6[2] === 0 && v6[3] === 0 && v6[4] === 0 && v6[5] === 0;
        if (isWellKnownNat64) {
            return classifyIpv6WordPairAsIpv4(v6[6], v6[7]);
        }
        // RFC 8215 Local-Use NAT64 (64:ff9b:1::/48 — always private/local translation space)
        const isLocalUseNat64 = v6[0] === 0x0064 && v6[1] === 0xff9b && v6[2] === 0x0001;
        if (isLocalUseNat64) {
            return classifyIpv6WordPairAsIpv4(v6[6], v6[7])
                || classifyIpv6WordPairAsIpv4(v6[3], ((v6[4] & 0xff00) | (v6[5] & 0x00ff)))
                || 'rfc1918';
        }
        // RFC 3056 6to4 (2002:WWXX:YYZZ::/16)
        if (v6[0] === 0x2002) {
            return classifyIpv6WordPairAsIpv4(v6[1], v6[2]);
        }
        // RFC 6666 Discard-Only Prefix (100::/64)
        if (v6[0] === 0x0100 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0) {
            return 'rfc1918';
        }
        // Link-local fe80::/10
        if ((v6[0] & 0xffc0) === 0xfe80) return 'link-local';
        // Unique Local Address (ULA) fc00::/7
        if ((v6[0] & 0xfe00) === 0xfc00) return 'ula';
    }
    return null;
}

/**
 * Evaluates whether a target host:port is blocked by the relay's fail-closed private/loopback firewall.
 * - Protected loopback ports are ALWAYS blocked.
 * - Loopback targets are blocked unless explicitly listed in `allowedLoopbackPorts` (and not protected)
 *   or `allowLoopbackCallbacks` is enabled for non-protected, non-critical local ports (>= 1024).
 * - RFC1918, link-local, ULA, and CGNAT targets are ALWAYS blocked when `blockPrivateTargets` is enabled.
 */
const RELAY_CRITICAL_LOCAL_ADMIN_PORTS = new Set([
    22, 23, 445, 1080, 2375, 2376, 2828, 3128, 3389, 4444, 4723, 5037,
    5900, 5901, 5902, 5903, 5904, 5905, 5906, 5907, 5908, 5909, 5910,
    5938, 6379, 7070, 7890, 7891, 8080, 8118, 8888, 9050, 9150, 9222, 9229, 9515,
    10808, 10809, 11434
]);

export function evaluateRelayTargetPolicy(rawHost, rawPort, {
    blockPrivateTargets = true,
    protectedPorts = null,
    allowedLoopbackPorts = null,
    allowLoopbackCallbacks = false
} = {}) {
    if (!blockPrivateTargets) return { blocked: false, reason: null, directLocalLoopback: false };
    const category = classifyPrivateOrLoopbackHost(rawHost);
    if (!category) return { blocked: false, reason: null, directLocalLoopback: false };

    const port = Number(rawPort);
    if (category === 'loopback' && isTrueDirectLoopbackHost(rawHost)) {
        if (protectedPorts && Number.isInteger(port) && protectedPorts.has(port)) {
            return { blocked: true, reason: 'protected-loopback-port', directLocalLoopback: false };
        }
        if (
            allowedLoopbackPorts &&
            Number.isInteger(port) &&
            allowedLoopbackPorts.has(port) &&
            !(protectedPorts && protectedPorts.has(port))
        ) {
            return { blocked: false, reason: null, directLocalLoopback: false };
        }
        if (
            allowLoopbackCallbacks &&
            Number.isInteger(port) &&
            port >= 1024 &&
            port <= 65535 &&
            !RELAY_CRITICAL_LOCAL_ADMIN_PORTS.has(port) &&
            !(protectedPorts && protectedPorts.has(port))
        ) {
            return { blocked: false, reason: null, directLocalLoopback: true };
        }
        return { blocked: true, reason: 'loopback', directLocalLoopback: false };
    }
    return { blocked: true, reason: category, directLocalLoopback: false };
}

/**
 * UDP targets (RFC 1928 0x03, xfrpc-ios 0xF1 S5_UDP_CONN, and 0xF2 S5_UDP_MUX)
 * must NEVER treat `allowLoopbackCallbacks` (`directLocalLoopback: true`, which is
 * exclusively for local HTTP/TCP OAuth loopback callbacks) as permitted to forward
 * to a remote upstream SOCKS5 proxy, and must always require a valid port (1..65535).
 */
function isUdpRelayTargetBlocked(rawHost, rawPort, targetPolicy = {}) {
    const port = Number(rawPort);
    if (!Number.isInteger(port) || port <= 0 || port > 65535) {
        return true;
    }
    const check = evaluateRelayTargetPolicy(rawHost, port, targetPolicy);
    return Boolean(check.blocked || check.directLocalLoopback);
}

function resolveDirectLoopbackConnectHost(rawHost) {
    const clean = stripHostFormatting(rawHost);
    if (!clean || clean === 'localhost' || clean.endsWith('.localhost') || clean === '0.0.0.0') {
        return '127.0.0.1';
    }
    const v4 = parseFlexibleIpv4Octets(clean);
    if (Array.isArray(v4)) {
        return v4[0] === 0 ? '127.0.0.1' : `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}`;
    }
    if (clean === '::1' || clean === '0:0:0:0:0:0:0:1' || clean === '::') {
        return '::1';
    }
    if (net.isIP(clean) !== 0) {
        return clean;
    }
    return '127.0.0.1';
}

function settleDroppedUpstream(upstreamPromise) {
    return Promise.race([
        upstreamPromise.catch(() => null),
        new Promise((r) => setTimeout(() => r(null), 50))
    ]).then((up) => {
        if (up) {
            try { up.end(); } catch { /* ignore */ }
        } else {
            upstreamPromise.then((lateUp) => {
                try { lateUp?.end(); } catch { /* ignore */ }
            }).catch(() => {});
        }
    });
}

function rewriteProxyRequestToOriginForm(requestLine) {
    const parts = String(requestLine || '').trim().split(/\s+/);
    if (parts.length < 3) return requestLine;
    const [method, target, version] = parts;
    if (/^https?:\/\//i.test(target)) {
        try {
            const u = new URL(target);
            const pathAndQuery = `${u.pathname || '/'}${u.search || ''}`;
            return `${method} ${pathAndQuery} ${version}`;
        } catch {
            return requestLine;
        }
    }
    return requestLine;
}

function parseSocks5UdpTarget(msg) {
    if (!Buffer.isBuffer(msg) || msg.length < 10) return null;
    // RFC 1928 §7: RSV must be 0x0000 and FRAG must be 0x00 (fragmented UDP frames unsupported)
    if (msg[0] !== 0x00 || msg[1] !== 0x00 || msg[2] !== 0x00) return null;
    const parsed = parseSocks5MuxFrameBody(msg.subarray(3));
    if (!parsed) return null;
    return {
        host: parsed.host,
        port: parsed.port,
        headerLen: 3 + parsed.headerLen
    };
}

/**
 * Parse an `xfrpc-ios` `0xF2` (`S5_UDP_MUX`) inner frame body:
 * `[ATYP(1), DST.ADDR(...), DST.PORT(2), PAYLOAD(...)]` (no 3-byte RSV/FRAG prefix).
 */
function parseSocks5MuxFrameBody(buf) {
    if (!Buffer.isBuffer(buf) || buf.length < 7) return null;
    const atyp = buf[0];
    let host = '';
    let off = 1;
    if (atyp === 0x01) {
        if (buf.length < off + 6) return null;
        host = `${buf[off]}.${buf[off + 1]}.${buf[off + 2]}.${buf[off + 3]}`;
        off += 4;
    } else if (atyp === 0x03) {
        const len = buf[off];
        off += 1;
        if (len === 0 || buf.length < off + len + 2) return null;
        host = buf.subarray(off, off + len).toString('utf8');
        off += len;
    } else if (atyp === 0x04) {
        if (buf.length < off + 18) return null;
        const parts = [];
        for (let i = 0; i < 16; i += 2) {
            parts.push(buf.readUInt16BE(off + i).toString(16));
        }
        host = parts.join(':');
        off += 16;
    } else {
        return null;
    }
    const port = buf.readUInt16BE(off);
    off += 2;
    return {
        atyp,
        host,
        port,
        headerLen: off,
        payload: buf.subarray(off)
    };
}

function canonicalizeAuthorityHostForCompare(rawHost) {
    const clean = stripHostFormatting(rawHost);
    if (!clean) return '';
    const v4 = parseFlexibleIpv4Octets(clean);
    if (Array.isArray(v4)) {
        return `v4:${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}`;
    }
    if (v4 === 'invalid') {
        return `invalid:${clean}`;
    }
    const v6 = expandIpv6Words(clean);
    if (v6) {
        return `v6:${v6.map((w) => w.toString(16).padStart(4, '0')).join(':')}`;
    }
    try {
        return `dns:${stripHostFormatting(new URL(`http://${clean}`).hostname)}`;
    } catch {
        return `dns:${clean}`;
    }
}

function extractHttpProxyTarget(requestLine, headerLines) {
    const rawReqLine = String(requestLine || '');
    if (!rawReqLine || /^\s/.test(rawReqLine)) {
        return { invalid: true };
    }
    const parts = rawReqLine.trim().split(/\s+/);
    if (parts.length !== 3) {
        return { invalid: true };
    }
    const method = (parts[0] || '').toUpperCase();
    const target = parts[1] || '';
    const version = parts[2] || '';
    if (!/^[A-Z!#$%&'*+.^_`|~0-9-]+$/.test(method) || !target || !/^HTTP\/\d+\.\d+$/i.test(version)) {
        return { invalid: true };
    }

    const parseHostPort = (authority, defaultPort, { requireExplicitPort = false } = {}) => {
        const trimmed = String(authority || '').trim();
        if (!trimmed || /[\s/?#@\\]/.test(trimmed)) return null;
        if (trimmed.startsWith('[')) {
            const close = trimmed.indexOf(']');
            if (close <= 1) return null;
            const host = trimmed.slice(1, close);
            const rest = trimmed.slice(close + 1);
            if (!rest) {
                return requireExplicitPort ? null : { host, port: defaultPort };
            }
            if (!rest.startsWith(':')) return null;
            const portStr = rest.slice(1);
            if (!portStr) {
                return requireExplicitPort ? null : { host, port: defaultPort };
            }
            if (!/^\d{1,5}$/.test(portStr)) return null;
            const port = Number(portStr);
            if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
            return { host, port };
        }
        if (trimmed.includes(']')) return null;
        const firstColon = trimmed.indexOf(':');
        const lastColon = trimmed.lastIndexOf(':');
        if (firstColon !== -1 && firstColon !== lastColon) {
            // Unbracketed multi-colon authority is invalid in HTTP Host / CONNECT target
            return null;
        }
        if (lastColon !== -1) {
            const host = trimmed.slice(0, lastColon);
            const portStr = trimmed.slice(lastColon + 1);
            if (!host) return null;
            if (!portStr) {
                return requireExplicitPort ? null : { host, port: defaultPort };
            }
            if (!/^\d{1,5}$/.test(portStr)) return null;
            const port = Number(portStr);
            if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
            return { host, port };
        }
        return requireExplicitPort ? null : { host: trimmed, port: defaultPort };
    };

    const hostHeaders = [];
    let hasTransferEncoding = false;
    let contentLength = null;

    for (let i = 1; i < (headerLines || []).length; i += 1) {
        const line = headerLines[i];
        if (!line) continue;
        // Reject obs-fold or malformed header field-name (including whitespace before ':') per RFC 9112 §5.1
        if (/^[ \t]/.test(line)) return { invalid: true };
        const colonIdx = line.indexOf(':');
        if (colonIdx <= 0) return { invalid: true };
        const name = line.slice(0, colonIdx);
        if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) {
            return { invalid: true };
        }
        const lowerName = name.toLowerCase();
        const rawVal = line.slice(colonIdx + 1).trim();
        if (lowerName === 'host') {
            hostHeaders.push(rawVal);
        } else if (lowerName === 'transfer-encoding') {
            hasTransferEncoding = true;
            if (!/^chunked$/i.test(rawVal)) {
                // Fail-closed against non-chunked / obfuscated TE smuggling on plain HTTP proxy
                if (method !== 'CONNECT') return { invalid: true };
            }
        } else if (lowerName === 'content-length') {
            if (!/^\d+$/.test(rawVal)) return { invalid: true };
            const parsedLen = Number(rawVal);
            if (!Number.isSafeInteger(parsedLen) || parsedLen < 0) return { invalid: true };
            if (contentLength !== null && contentLength !== parsedLen) return { invalid: true };
            contentLength = parsedLen;
        }
    }

    if (hostHeaders.length > 1) {
        return { invalid: true };
    }
    if (method !== 'CONNECT' && hasTransferEncoding && contentLength !== null) {
        // Reject CL+TE conflict per RFC 9112 §6.3
        return { invalid: true };
    }

    if (method === 'CONNECT') {
        const connectTarget = parseHostPort(target, 443);
        if (!connectTarget) return { invalid: true };
        if (hostHeaders.length === 1 && hostHeaders[0]) {
            const hostTarget = parseHostPort(hostHeaders[0], connectTarget.port);
            if (!hostTarget) return { invalid: true };
            if (
                canonicalizeAuthorityHostForCompare(hostTarget.host)
                !== canonicalizeAuthorityHostForCompare(connectTarget.host)
            ) {
                return { invalid: true };
            }
        }
        return connectTarget;
    }

    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target)) {
        if (!/^(?:https?|wss?):\/\//i.test(target)) {
            return { invalid: true };
        }
        try {
            const u = new URL(target);
            const defaultPort = (u.protocol === 'https:' || u.protocol === 'wss:') ? 443 : 80;
            const port = u.port ? Number(u.port) : defaultPort;
            if (!u.hostname || !Number.isInteger(port) || port < 1 || port > 65535) {
                return { invalid: true };
            }
            if (hostHeaders.length === 1 && hostHeaders[0]) {
                const hostTarget = parseHostPort(hostHeaders[0], defaultPort);
                if (!hostTarget) return { invalid: true };
                if (
                    canonicalizeAuthorityHostForCompare(hostTarget.host)
                    !== canonicalizeAuthorityHostForCompare(u.hostname)
                    || hostTarget.port !== port
                ) {
                    return { invalid: true };
                }
            }
            return {
                host: u.hostname,
                port,
                contentLength,
                chunked: hasTransferEncoding
            };
        } catch {
            return { invalid: true };
        }
    }

    // Origin-form (or OPTIONS *): reject scheme-relative '//host/...' smuggling!
    if (target === '*') {
        if (method !== 'OPTIONS') return { invalid: true };
    } else if (!target.startsWith('/') || target.startsWith('//')) {
        return { invalid: true };
    }

    if (hostHeaders.length !== 1 || !hostHeaders[0]) {
        return { invalid: true };
    }
    const originHostTarget = parseHostPort(hostHeaders[0], 80);
    if (!originHostTarget) {
        return { invalid: true };
    }
    return {
        ...originHostTarget,
        contentLength,
        chunked: hasTransferEncoding
    };
}

function configureRelaySocket(socket, onTimeout) {
    try {
        socket.setNoDelay(true);
        socket.setKeepAlive(true, 30_000);
        if (typeof onTimeout === 'function') {
            socket.setTimeout(IDLE_SOCKET_TIMEOUT_MS, onTimeout);
        }
    } catch {
        // ignore socket option errors on closing fds
    }
}

function createCachedHostResolver(rawHost) {
    const host = String(rawHost || '').trim();
    if (!host || net.isIP(host) !== 0) {
        return {
            resolve: async () => host,
            invalidate: () => {}
        };
    }
    let cachedIp = null;
    let cachedAt = 0;
    let expiresAt = 0;
    let inflight = null;

    return {
        async resolve() {
            const now = Date.now();
            if (cachedIp && now >= cachedAt && now < expiresAt) return cachedIp;
            if (inflight) return inflight;
            inflight = dns.lookup(host)
                .then((res) => {
                    if (res?.address) {
                        const resolvedAt = Date.now();
                        cachedIp = res.address;
                        cachedAt = resolvedAt;
                        expiresAt = resolvedAt + DNS_CACHE_TTL_MS;
                        return res.address;
                    }
                    return host;
                })
                .catch(() => host)
                .finally(() => {
                    inflight = null;
                });
            return inflight;
        },
        invalidate() {
            cachedIp = null;
            cachedAt = 0;
            expiresAt = 0;
        }
    };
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

        const timer = setTimeout(() => finish(new Error('SOCKS5 handshake timeout')), timeoutMs);

        const onData = (chunk) => {
            if (socket.__rxBuf.length + chunk.length > MAX_HANDSHAKE_BUFFER_BYTES) {
                finish(new Error('SOCKS5 handshake buffer limit exceeded'));
                return;
            }
            socket.__rxBuf = Buffer.concat([socket.__rxBuf, chunk]);
            if (socket.__rxBuf.length >= length) {
                const head = socket.__rxBuf.subarray(0, length);
                socket.__rxBuf = socket.__rxBuf.subarray(length);
                finish(null, head);
            }
        };

        const onErr = (err) => finish(err);
        const onClose = () => finish(new Error('SOCKS5 socket closed prematurely'));

        socket.on('data', onData);
        socket.on('error', onErr);
        socket.on('close', onClose);
    });
}

function drainBuffered(socket) {
    const buf = socket.__rxBuf;
    socket.__rxBuf = Buffer.alloc(0);
    return buf && buf.length > 0 ? buf : null;
}

async function readSocks5Address(socket, timeoutMs = 15000) {
    const deadline = Date.now() + Math.max(100, Number(timeoutMs) || 15000);
    const rem = () => Math.max(50, deadline - Date.now());
    const atypBuf = await readExact(socket, 1, rem());
    const atyp = atypBuf[0];
    let addrRaw;
    let host;

    if (atyp === 0x01) {
        addrRaw = await readExact(socket, 4, rem());
        host = Array.from(addrRaw).join('.');
    } else if (atyp === 0x03) {
        const lenBuf = await readExact(socket, 1, rem());
        const nameBuf = await readExact(socket, lenBuf[0], rem());
        addrRaw = Buffer.concat([lenBuf, nameBuf]);
        host = nameBuf.toString('utf8');
    } else if (atyp === 0x04) {
        addrRaw = await readExact(socket, 16, rem());
        const parts = [];
        for (let i = 0; i < 16; i += 2) {
            parts.push(addrRaw.readUInt16BE(i).toString(16));
        }
        host = parts.join(':');
    } else {
        throw new Error(`Unsupported SOCKS5 address type: ${atyp}`);
    }

    const portBuf = await readExact(socket, 2, rem());
    const port = portBuf.readUInt16BE(0);
    return {
        atyp,
        host,
        port,
        raw: Buffer.concat([atypBuf, addrRaw, portBuf])
    };
}

function encodeIpv6ToBytes(rawIp) {
    const clean = String(rawIp || '').trim().replace(/^\[|\]$/g, '').split('%')[0];
    if (!clean || net.isIP(clean) !== 6) return null;
    const sides = clean.split('::');
    if (sides.length > 2) return null;

    const parseSide = (part) => {
        if (!part) return [];
        const tokens = part.split(':');
        const words = [];
        for (let i = 0; i < tokens.length; i += 1) {
            const tok = tokens[i];
            if (tok.includes('.')) {
                if (i !== tokens.length - 1 || net.isIP(tok) !== 4) return null;
                const octs = tok.split('.').map((n) => Number.parseInt(n, 10));
                if (octs.length !== 4 || octs.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
                words.push((octs[0] << 8) | octs[1], (octs[2] << 8) | octs[3]);
            } else {
                if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
                words.push(Number.parseInt(tok, 16));
            }
        }
        return words;
    };

    const left = parseSide(sides[0]);
    if (!left) return null;
    let groups;
    if (sides.length === 1) {
        if (left.length !== 8) return null;
        groups = left;
    } else {
        const right = parseSide(sides[1]);
        if (!right) return null;
        const missing = 8 - (left.length + right.length);
        if (missing < 1) return null;
        groups = [...left, ...new Array(missing).fill(0), ...right];
    }
    const buf = Buffer.alloc(16);
    for (let i = 0; i < 8; i += 1) {
        buf.writeUInt16BE(groups[i] & 0xffff, i * 2);
    }
    return buf;
}

function encodeSocks5TargetRaw(rawHost, rawPort) {
    const host = String(rawHost || '').trim().replace(/^\[|\]$/g, '');
    const port = Number(rawPort);
    if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) return null;
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(port, 0);

    const ipVer = net.isIP(host);
    if (ipVer === 4) {
        const octs = host.split('.').map((n) => Number.parseInt(n, 10));
        if (octs.length !== 4 || octs.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
        return Buffer.concat([Buffer.from([0x01, octs[0], octs[1], octs[2], octs[3]]), portBuf]);
    }
    if (ipVer === 6) {
        const v6 = encodeIpv6ToBytes(host);
        if (!v6) return null;
        return Buffer.concat([Buffer.from([0x04]), v6, portBuf]);
    }
    const hostBuf = Buffer.from(host, 'utf8');
    if (hostBuf.length === 0 || hostBuf.length > 255) return null;
    return Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf, portBuf]);
}

function isRetryableUpstreamDialError(err) {
    const msg = safeRelayString(err?.message).toLowerCase();
    const code = safeRelayString(err?.code).toUpperCase();
    if (!msg && !code) return false;
    if (
        msg.includes('client cancelled')
        || msg.includes('authentication failed')
        || msg.includes('rejected auth methods')
        || msg.includes('unsupported socks5 address type')
        || msg.includes('handshake buffer limit exceeded')
    ) {
        return false;
    }
    if (code === 'ECONNREFUSED' || code === 'ENOTFOUND' || code === 'EAI_NONAME') {
        return false;
    }
    if (
        code === 'ECONNRESET'
        || code === 'EPIPE'
        || code === 'ETIMEDOUT'
        || code === 'ECONNABORTED'
        || code === 'EHOSTUNREACH'
        || code === 'ENETUNREACH'
        || code === 'EAI_AGAIN'
    ) {
        return true;
    }
    return (
        msg.includes('closed prematurely')
        || msg.includes('connect timeout')
        || msg.includes('handshake timeout')
        || msg.includes('timed out')
    );
}

function buildSocks5Reply(rep, ip = '127.0.0.1', port = 0) {
    const parts = ip.split('.').map((n) => Number.parseInt(n, 10) & 0xff);
    const buf = Buffer.alloc(10);
    buf[0] = SOCKS_VER;
    buf[1] = rep;
    buf[2] = 0x00;
    buf[3] = 0x01; // IPv4
    buf[4] = parts[0] || 0;
    buf[5] = parts[1] || 0;
    buf[6] = parts[2] || 0;
    buf[7] = parts[3] || 0;
    buf.writeUInt16BE(port & 0xffff, 8);
    return buf;
}

async function connectUpstreamSocks5(upstream, { hostResolver, activeSockets, isCancelled, timeoutMs = 15000 }) {
    const budgetMs = Math.max(200, Number(timeoutMs) || 15000);
    const deadline = Date.now() + budgetMs;
    const remainingMs = (stageMsg) => {
        const rem = deadline - Date.now();
        if (rem <= 0) throw new Error(stageMsg);
        return rem;
    };

    const connectHost = await hostResolver.resolve();
    if (isCancelled()) {
        throw new Error('Client cancelled before upstream dial');
    }

    const socket = net.createConnection({
        host: connectHost,
        port: Number(upstream.port),
        noDelay: true,
        keepAlive: true,
        keepAliveInitialDelay: 30_000
    });
    socket.on('error', () => {});
    activeSockets.add(socket);
    socket.once('close', () => activeSockets.delete(socket));

    try {
        await new Promise((resolve, reject) => {
            const connectBudget = remainingMs('Upstream SOCKS5 connect timeout');
            const timer = setTimeout(() => {
                hostResolver.invalidate();
                socket.destroy();
                reject(new Error('Upstream SOCKS5 connect timeout'));
            }, connectBudget);
            const onConnect = () => {
                clearTimeout(timer);
                socket.off('error', onErr);
                resolve();
            };
            const onErr = (err) => {
                clearTimeout(timer);
                socket.off('connect', onConnect);
                hostResolver.invalidate();
                reject(err);
            };
            socket.once('connect', onConnect);
            socket.once('error', onErr);
        });

        if (isCancelled()) {
            socket.destroy();
            throw new Error('Client cancelled during upstream connect');
        }

        const hasAuth = Boolean(upstream.username || upstream.password);
        const methods = hasAuth ? [0x00, 0x02] : [0x00];
        socket.write(Buffer.from([SOCKS_VER, methods.length, ...methods]));

        const greeting = await readExact(socket, 2, remainingMs('SOCKS5 handshake timeout'));
        if (greeting[0] !== SOCKS_VER || greeting[1] === 0xff) {
            socket.destroy();
            throw new Error('Upstream SOCKS5 rejected auth methods');
        }

        if (greeting[1] === 0x02) {
            const userBuf = Buffer.from(String(upstream.username || ''), 'utf8').subarray(0, 255);
            const passBuf = Buffer.from(String(upstream.password || ''), 'utf8').subarray(0, 255);
            const authReq = Buffer.concat([
                Buffer.from([0x01, userBuf.length]),
                userBuf,
                Buffer.from([passBuf.length]),
                passBuf
            ]);
            socket.write(authReq);
            const authResp = await readExact(socket, 2, remainingMs('SOCKS5 handshake timeout'));
            if (authResp[1] !== 0x00) {
                socket.destroy();
                throw new Error('Upstream SOCKS5 authentication failed');
            }
        }

        if (isCancelled()) {
            socket.destroy();
            throw new Error('Client cancelled after upstream auth');
        }

        return socket;
    } catch (err) {
        try { socket.destroy(); } catch { /* ignore */ }
        throw err;
    }
}

async function readLocalSocks5Request(clientSocket) {
    const head = await readExact(clientSocket, 2);
    if (head[0] !== SOCKS_VER) {
        throw new Error('Invalid SOCKS5 version');
    }
    await readExact(clientSocket, head[1]);
    clientSocket.write(Buffer.from([SOCKS_VER, 0x00]));

    const reqHead = await readExact(clientSocket, 3);
    const cmd = reqHead[1];
    const target = await readSocks5Address(clientSocket);
    return { cmd, target };
}

function findRelayValidIpv6BracketClose(str, openIdx, boundaryEndRe) {
    const cap = Math.min(str.length, openIdx + 128);
    let seenPct = false;
    for (let k = openIdx + 1; k < cap; k += 1) {
        const ch = str[k];
        if (ch === ']') {
            if (k <= openIdx + 1) return -1;
            let after = k + 1;
            if (after < str.length && str[after] === ':') {
                let p = after + 1;
                let digits = 0;
                while (p < str.length && digits < 6 && str.charCodeAt(p) >= 48 && str.charCodeAt(p) <= 57) {
                    p += 1;
                    digits += 1;
                }
                if (digits > 5) return -1;
                after = p;
            }
            if (after >= str.length || boundaryEndRe.test(str[after])) {
                return k;
            }
            return -1;
        }
        if (!seenPct) {
            if (ch === '%') {
                seenPct = true;
            } else if (!/^[0-9A-Fa-f:.]$/.test(ch)) {
                return -1;
            }
        } else if (!/^[0-9A-Za-z._~%-]$/.test(ch)) {
            return -1;
        }
    }
    return -1;
}

function redactRelayEmbeddedUrls(input, { preTruncated = false } = {}) {
    if (!input || !input.includes('://')) return input;
    const isAlpha = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    const isScheme = (c) => isAlpha(c) || (c >= 48 && c <= 57) || c === 43 || c === 45 || c === 46;
    const authEndRe = /[\s/?#'"<>\\|,;)`\}\]]/;
    const tokEndRe = /[\s'"<>|\\)`\}]/;

    let out = '';
    let cursor = 0;
    const len = input.length;

    while (cursor < len) {
        const sep = input.indexOf('://', cursor);
        if (sep === -1) {
            out += input.slice(cursor);
            break;
        }
        let schemeStart = sep;
        const minStart = Math.max(cursor, sep - 16);
        while (schemeStart > minStart && isScheme(input.charCodeAt(schemeStart - 1))) {
            schemeStart -= 1;
        }
        while (schemeStart < sep && !isAlpha(input.charCodeAt(schemeStart))) {
            schemeStart += 1;
        }
        if (schemeStart >= sep) {
            out += input.slice(cursor, sep + 3);
            cursor = sep + 3;
            continue;
        }

        const authStart = sep + 3;
        out += input.slice(cursor, authStart);

        let tokenBoundary = authStart;
        let inAuthRegion = true;
        let ipv6CloseIdx = -1;
        while (tokenBoundary < len) {
            const c = input[tokenBoundary];
            if (tokEndRe.test(c)) break;
            if (inAuthRegion && (c === '/' || c === '?' || c === '#' || c === ',' || c === ';')) {
                inAuthRegion = false;
            }
            if (c === '[') {
                if (inAuthRegion && ipv6CloseIdx === -1) {
                    ipv6CloseIdx = findRelayValidIpv6BracketClose(input, tokenBoundary, authEndRe);
                }
            } else if (c === ']') {
                if (tokenBoundary === ipv6CloseIdx) {
                    ipv6CloseIdx = -1;
                } else {
                    break;
                }
            }
            tokenBoundary += 1;
        }

        let authEnd = authStart;
        let authIpv6Close = -1;
        while (authEnd < tokenBoundary) {
            const ch = input[authEnd];
            if (ch === '[' && authIpv6Close === -1) {
                authIpv6Close = findRelayValidIpv6BracketClose(input, authEnd, authEndRe);
            }
            if (ch === ']' && authEnd === authIpv6Close) {
                authEnd += 1;
                authIpv6Close = -1;
                continue;
            }
            if (authEndRe.test(ch)) break;
            authEnd += 1;
        }

        let authority = input.slice(authStart, authEnd);
        if (!authority.includes('@') && authority.includes(':') && !authority.startsWith('[')) {
            if (!/^[^:@/?#\s]+:\d{0,5}$/.test(authority)) {
                let stopIdx = authStart;
                while (
                    stopIdx < tokenBoundary
                    && input[stopIdx] !== '/'
                    && input[stopIdx] !== '?'
                    && input[stopIdx] !== '#'
                    && input[stopIdx] !== ']'
                ) {
                    stopIdx += 1;
                }
                const preStop = input.slice(authStart, stopIdx);
                if (preStop.includes('@')) {
                    authEnd = stopIdx;
                    authority = preStop;
                }
            }
        }

        const cutAtPreWindow = preTruncated && authEnd === len;
        const lastAt = authority.lastIndexOf('@');
        if (lastAt > 0) {
            out += `[redacted]@${authority.slice(lastAt + 1)}`;
        } else if (lastAt === 0) {
            out += authority.slice(1);
        } else if (
            cutAtPreWindow
            || (
                !authority.startsWith('[')
                && (authority.startsWith(':') || (authority.includes(':') && !/^[^:@/?#\s]+:\d{0,5}$/.test(authority)))
            )
        ) {
            out += '[redacted]';
        } else {
            out += authority;
        }

        let tokenEnd = authEnd;
        let qhStart = -1;
        while (tokenEnd < tokenBoundary) {
            const ch = input[tokenEnd];
            if (qhStart === -1 && (ch === ',' || ch === ';')) break;
            if (qhStart === -1 && (ch === '?' || ch === '#')) qhStart = tokenEnd;
            tokenEnd += 1;
        }
        out += qhStart !== -1 ? input.slice(authEnd, qhStart) : input.slice(authEnd, tokenEnd);
        cursor = tokenEnd;
    }
    return out;
}

function escapeRegExpLiteral(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function redactSecretWithEncodings(msg, secret) {
    if (!secret || !msg) return msg;
    let out = msg.split(secret).join('[redacted]');
    const enc1 = encodeURIComponent(secret);
    if (enc1 !== secret) {
        const ciPattern1 = escapeRegExpLiteral(enc1).replace(/%[0-9A-Fa-f]{2}/g, (m) => m);
        out = out.replace(new RegExp(ciPattern1, 'gi'), '[redacted]');
        const enc2 = encodeURIComponent(enc1);
        if (enc2 !== enc1) {
            out = out.replace(new RegExp(escapeRegExpLiteral(enc2), 'gi'), '[redacted]');
        }
    }
    return out;
}

function sanitizeRelayAnomalyError(err, upstream = null) {
    let raw = safeRelayString(err?.message) || safeRelayString(err?.code) || safeRelayString(err);
    if (!raw) return '';
    let normalized = raw
        .replace(/[\r\n\u2028\u2029]+/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
    if (!normalized) return '';
    let preTruncated = false;
    if (normalized.length > 16384) {
        normalized = normalized.slice(0, 16384);
        preTruncated = true;
    }
    let msg = redactSecretWithEncodings(normalized, safeRelayString(upstream?.username));
    msg = redactSecretWithEncodings(msg, safeRelayString(upstream?.password));
    msg = redactRelayEmbeddedUrls(msg, { preTruncated })
        .replace(/(?<![A-Za-z0-9-])((?:proxy[_-]?)?authorization\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*(?:"|$)|'(?:[^'\\]|\\.)*(?:'|$)|[^\r\n\u2028\u2029|;'"}\]]+)/gis, '$1[redacted]')
        .replace(/(?<![A-Za-z0-9-])((?:set[_-]?)?cookie(?:s)?\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*(?:"|$)|'(?:[^'\\]|\\.)*(?:'|$)|[^\r\n\u2028\u2029|}"']+)/gis, '$1[redacted]')
        .replace(/\b(basic|bearer|sapisid[0-9a-z]*hash)\s+[A-Za-z0-9._~+/=-]{6,}\b/gi, '$1 [redacted]');
    return msg.slice(0, 240);
}

function inferRelayFailureReason(err) {
    const msg = safeRelayString(err?.message).slice(0, 4096).toLowerCase();
    const code = safeRelayString(err?.code).slice(0, 128).toUpperCase();
    if (msg.includes('authentication failed') || msg.includes('rejected auth methods') || msg.includes('auth')) {
        return 'auth_failed';
    }
    if (code === 'ETIMEDOUT' || msg.includes('timeout') || msg.includes('timed out')) {
        return 'timeout';
    }
    if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
        return 'dns_resolve_failed';
    }
    if (code === 'ECONNREFUSED') {
        return 'connection_refused';
    }
    if (code === 'ECONNRESET' || code === 'EPIPE' || msg.includes('prematurely')) {
        return 'reset';
    }
    if (msg.includes('tls') || msg.includes('ssl') || msg.includes('cert')) {
        return 'tls_error';
    }
    return 'upstream_connect_failed';
}

function isLoopbackIpv6Host(host) {
    const clean = String(host || '').trim().replace(/^\[|\]$/g, '').toLowerCase();
    return clean === '::1' || clean === '0:0:0:0:0:0:0:1';
}

async function handleSocks5Client(clientSocket, upstream, {
    activeSockets,
    activeClosers,
    hostResolver,
    blockUdp = false,
    udpMode = 'socks5-udp',
    tcp2udpFallback = true,
    ipv4Only = false,
    udpCapabilityBox = null,
    targetPolicy = {},
    reportAnomaly = null,
    resolveFailoverTargets = null,
    reportTargetConnectResult = null,
    connectBudgetMs = 13500,
    attemptDialTimeoutMs = 6000,
    attemptReplyTimeoutMs = 4500
}) {
    activeSockets.add(clientSocket);
    clientSocket.on('error', () => {});

    let closed = false;
    let upstreamSocket = null;
    let localUdp = null;
    let upstreamUdp = null;
    let reqTarget = null;
    let currentStage = 'local_handshake';
    let anomalyReported = false;
    const effectiveUdpMode = blockUdp
        ? 'block-udp'
        : (udpMode === 'udp-over-tcp' || udpMode === 'block-udp' ? udpMode : 'socks5-udp');

    const emitSocksAnomaly = (payload) => {
        if (anomalyReported || typeof reportAnomaly !== 'function') return;
        anomalyReported = true;
        try {
            reportAnomaly(payload);
        } catch {
            // Never disrupt relay sockets on telemetry callback errors
        }
    };

    const cleanup = () => {
        if (closed) return;
        closed = true;
        activeClosers.delete(cleanup);
        activeSockets.delete(clientSocket);
        try { upstreamSocket?.destroy(); } catch { /* ignore */ }
        try { clientSocket.destroy(); } catch { /* ignore */ }
        try { localUdp?.close(); } catch { /* ignore */ }
        try { upstreamUdp?.close(); } catch { /* ignore */ }
        localUdp = null;
        upstreamUdp = null;
    };

    activeClosers.add(cleanup);
    configureRelaySocket(clientSocket, cleanup);
    clientSocket.once('close', cleanup);
    clientSocket.once('error', cleanup);

    // Overlap WAN TCP + SOCKS5 auth handshake with local loopback SOCKS5 greeting
    const effectiveConnectBudgetMs = Math.max(1200, Number(connectBudgetMs) || 13500);
    const effectiveAttemptDialTimeoutMs = Math.max(500, Math.min(effectiveConnectBudgetMs, Number(attemptDialTimeoutMs) || 6000));
    const effectiveAttemptReplyTimeoutMs = Math.max(400, Math.min(effectiveConnectBudgetMs, Number(attemptReplyTimeoutMs) || 4500));
    const requestStartMs = Date.now();
    const requestDeadline = requestStartMs + effectiveConnectBudgetMs;
    const upstreamPromise = connectUpstreamSocks5(upstream, {
        hostResolver,
        activeSockets,
        isCancelled: () => closed || clientSocket.destroyed,
        timeoutMs: effectiveAttemptDialTimeoutMs
    });
    upstreamPromise.catch(() => {});

    try {
        const { cmd, target } = await readLocalSocks5Request(clientSocket);
        reqTarget = target;
        currentStage = 'upstream_connect';
        if (cmd === 0x01) {
            const policyCheck = evaluateRelayTargetPolicy(target.host, target.port, targetPolicy);
            if (policyCheck.blocked) {
                // Allow a brief grace window for any already-started upstream handshake to settle cleanly with FIN
                // (never forwarding the blocked CONNECT) without delaying fail-closed rejection if upstream is unreachable.
                await settleDroppedUpstream(upstreamPromise);
                try {
                    clientSocket.write(buildSocks5Reply(0x02));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
            if (ipv4Only && (target.atyp === 0x04 || net.isIP(String(target.host || '').trim()) === 6) && !isLoopbackIpv6Host(target.host)) {
                // Fail fast with RFC 1928 REP=0x08 (address_type_not_supported) on IPv4-only proxies
                // instead of forwarding IPv6 literals to an IPv4-only upstream SOCKS5 that resets the socket.
                await settleDroppedUpstream(upstreamPromise);
                emitSocksAnomaly({
                    stage: 'upstream_connect',
                    reason: 'ipv6_unreachable',
                    targetHost: target.host,
                    targetPort: target.port,
                    repCode: 8,
                    error: 'IPv6 target blocked on IPv4-only proxy'
                });
                try {
                    clientSocket.write(buildSocks5Reply(0x08));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
            if (policyCheck.directLocalLoopback) {
                // Local OAuth/app loopback callback: connect directly to this machine's loopback port
                // instead of forwarding localhost to the remote upstream proxy!
                void settleDroppedUpstream(upstreamPromise);
                const localHost = resolveDirectLoopbackConnectHost(target.host);
                const localSock = await new Promise((resolve, reject) => {
                    const s = net.createConnection({
                        host: localHost,
                        port: Number(target.port),
                        noDelay: true
                    });
                    const timer = setTimeout(() => {
                        try { s.destroy(); } catch { /* ignore */ }
                        reject(new Error('Local loopback callback connect timeout'));
                    }, 5000);
                    const done = (err) => {
                        clearTimeout(timer);
                        s.off('connect', onConnect);
                        s.off('error', onErr);
                        if (err) {
                            try { s.destroy(); } catch { /* ignore */ }
                            reject(err);
                        } else {
                            resolve(s);
                        }
                    };
                    const onConnect = () => done(null);
                    const onErr = (err) => done(err);
                    s.once('connect', onConnect);
                    s.once('error', onErr);
                }).catch(() => null);
                if (!localSock || closed || clientSocket.destroyed) {
                    try { localSock?.destroy(); } catch { /* ignore */ }
                    try {
                        clientSocket.write(buildSocks5Reply(0x05));
                        clientSocket.end();
                    } catch { /* ignore */ }
                    cleanup();
                    return;
                }
                upstreamSocket = localSock;
                activeSockets.add(upstreamSocket);
                upstreamSocket.once('close', () => activeSockets.delete(upstreamSocket));
                configureRelaySocket(upstreamSocket, cleanup);
                upstreamSocket.once('error', cleanup);
                upstreamSocket.once('close', cleanup);
                clientSocket.write(buildSocks5Reply(0x00, '127.0.0.1', Number(target.port) || 0));
                const leftC = drainBuffered(clientSocket);
                const leftU = drainBuffered(upstreamSocket);
                if (leftC) upstreamSocket.write(leftC);
                if (leftU) clientSocket.write(leftU);
                pipeline(clientSocket, upstreamSocket, cleanup);
                pipeline(upstreamSocket, clientSocket, cleanup);
                return;
            }
        }
        if (cmd === 0xf1 || cmd === 0xf2) {
            if (effectiveUdpMode === 'block-udp') {
                await settleDroppedUpstream(upstreamPromise);
                try {
                    clientSocket.write(buildSocks5Reply(0x07));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
            if (cmd === 0xf1) {
                if (isUdpRelayTargetBlocked(target.host, target.port, targetPolicy)) {
                    await settleDroppedUpstream(upstreamPromise);
                    try {
                        clientSocket.write(buildSocks5Reply(0x02));
                        clientSocket.end();
                    } catch { /* ignore */ }
                    cleanup();
                    return;
                }
                if (ipv4Only && (target.atyp === 0x04 || net.isIP(String(target.host || '').trim()) === 6) && !isLoopbackIpv6Host(target.host)) {
                    await settleDroppedUpstream(upstreamPromise);
                    try {
                        clientSocket.write(buildSocks5Reply(0x08));
                        clientSocket.end();
                    } catch { /* ignore */ }
                    cleanup();
                    return;
                }
            } else if (udpCapabilityBox?.muxUdpRejected) {
                await settleDroppedUpstream(upstreamPromise);
                try {
                    clientSocket.write(buildSocks5Reply(0x07));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
        }
        if (cmd === 0x03) {
            if (
                effectiveUdpMode === 'block-udp'
                || (effectiveUdpMode === 'udp-over-tcp' && udpCapabilityBox?.muxUdpRejected)
                || (
                    effectiveUdpMode === 'socks5-udp'
                    && udpCapabilityBox?.rawUdpRejected
                    && (!tcp2udpFallback || udpCapabilityBox?.muxUdpRejected)
                )
            ) {
                await settleDroppedUpstream(upstreamPromise);
                try {
                    clientSocket.write(buildSocks5Reply(0x07));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
        }
        if (cmd === 0x01) {
            // ---- TCP CONNECT (with bounded same-upstream dial/handshake/CONNECT retry & DoH IP failover; NEVER direct egress!) ----
            const initialCandidate = {
                host: target.host,
                port: target.port,
                raw: target.raw,
                kind: (target.atyp === 0x01 || target.atyp === 0x04) ? 'original-ip' : 'original-host',
                isOriginal: true
            };
            const candidates = [];
            const seenCandidates = new Set();
            const pushCandidate = (cand) => {
                if (!cand || !cand.host || !cand.raw) return;
                const dedupKey = `${String(cand.host).toLowerCase()}:${cand.port}`;
                if (seenCandidates.has(dedupKey)) return;
                seenCandidates.add(dedupKey);
                candidates.push(cand);
            };

            let failoverInfo = null;
            if ((target.atyp === 0x01 || target.atyp === 0x04) && typeof resolveFailoverTargets === 'function') {
                try {
                    failoverInfo = resolveFailoverTargets(target.host, target.port) || null;
                } catch {
                    failoverInfo = null;
                }
            }

            const validAlternates = [];
            if (failoverInfo && Array.isArray(failoverInfo.candidates)) {
                for (const alt of failoverInfo.candidates) {
                    if (!alt || !alt.host) continue;
                    if (ipv4Only && net.isIP(String(alt.host).trim()) === 6) continue;
                    const altPort = Number(alt.port || target.port);
                    const altPolicy = evaluateRelayTargetPolicy(alt.host, altPort, targetPolicy);
                    // Failover targets must strictly pass the transport firewall and NEVER redirect to local loopback.
                    if (altPolicy.blocked || altPolicy.directLocalLoopback) continue;
                    const altRaw = encodeSocks5TargetRaw(alt.host, altPort);
                    if (!altRaw) continue;
                    validAlternates.push({
                        host: String(alt.host),
                        port: altPort,
                        raw: altRaw,
                        kind: alt.kind === 'hostname' ? 'hostname' : 'sibling-ip',
                        isOriginal: false
                    });
                }
            }

            if (failoverInfo?.unhealthy && validAlternates.length > 0) {
                for (const alt of validAlternates) pushCandidate(alt);
                pushCandidate(initialCandidate);
            } else {
                pushCandidate(initialCandidate);
                for (const alt of validAlternates) pushCandidate(alt);
            }

            const maxAttempts = candidates.length > 1
                ? Math.max(3, Math.min(4, candidates.length + 1))
                : 3;
            let candIdx = 0;
            let sameCandRetryCount = 0;
            let switchedCandidate = false;
            let respHead = null;
            let bound = null;
            let lastConnectErr = null;
            let lastTriedTarget = candidates[0] || initialCandidate;

            for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
                const activeTarget = candidates[Math.min(candIdx, candidates.length - 1)] || initialCandidate;
                lastTriedTarget = activeTarget;

                if (attempt > 0) {
                    const remBeforeBackoff = requestDeadline - Date.now();
                    if (remBeforeBackoff < 350) {
                        break;
                    }
                    const rawBackoffMs = switchedCandidate
                        ? 30
                        : (sameCandRetryCount <= 1 ? 150 : 350);
                    const backoffMs = Math.min(rawBackoffMs, Math.max(0, remBeforeBackoff - 250));
                    if (backoffMs > 0) {
                        await new Promise((r) => setTimeout(r, backoffMs));
                    }
                    if (closed || clientSocket.destroyed) {
                        cleanup();
                        return;
                    }
                    const remForDial = requestDeadline - Date.now();
                    if (remForDial < 250) {
                        break;
                    }
                    const dialBudget = attempt < maxAttempts - 1
                        ? Math.min(effectiveAttemptDialTimeoutMs, remForDial)
                        : remForDial;
                    try {
                        upstreamSocket = await connectUpstreamSocks5(upstream, {
                            hostResolver,
                            activeSockets,
                            isCancelled: () => closed || clientSocket.destroyed,
                            timeoutMs: dialBudget
                        });
                    } catch (retryDialErr) {
                        lastConnectErr = retryDialErr;
                        respHead = null;
                        bound = null;
                        if (closed || clientSocket.destroyed) {
                            cleanup();
                            return;
                        }
                        if (!isRetryableUpstreamDialError(retryDialErr) || attempt >= maxAttempts - 1) {
                            break;
                        }
                        sameCandRetryCount += 1;
                        switchedCandidate = false;
                        continue;
                    }
                    if (closed || clientSocket.destroyed) {
                        try { upstreamSocket?.destroy(); } catch { /* ignore */ }
                        cleanup();
                        return;
                    }
                    configureRelaySocket(upstreamSocket, cleanup);
                } else {
                    try {
                        upstreamSocket = await upstreamPromise;
                    } catch (initialDialErr) {
                        lastConnectErr = initialDialErr;
                        respHead = null;
                        bound = null;
                        if (closed || clientSocket.destroyed) {
                            cleanup();
                            return;
                        }
                        if (!isRetryableUpstreamDialError(initialDialErr) || attempt >= maxAttempts - 1) {
                            break;
                        }
                        sameCandRetryCount += 1;
                        switchedCandidate = false;
                        continue;
                    }
                    if (closed || clientSocket.destroyed) {
                        cleanup();
                        return;
                    }
                    configureRelaySocket(upstreamSocket, cleanup);
                }

                upstreamSocket.off('close', cleanup);
                upstreamSocket.off('error', cleanup);
                upstreamSocket.on('error', () => {});

                const hasUntriedFailover = candIdx + 1 < candidates.length;
                const remForReply = Math.max(250, requestDeadline - Date.now());
                const replyBudget = (hasUntriedFailover && attempt < maxAttempts - 1)
                    ? Math.max(250, Math.min(effectiveAttemptReplyTimeoutMs, remForReply))
                    : remForReply;
                const upstreamReq = Buffer.concat([Buffer.from([SOCKS_VER, 0x01, 0x00]), activeTarget.raw]);

                try {
                    upstreamSocket.write(upstreamReq);
                    respHead = await readExact(upstreamSocket, 3, replyBudget);
                    bound = await readSocks5Address(upstreamSocket, Math.max(200, Math.min(replyBudget, requestDeadline - Date.now())));
                    lastConnectErr = null;
                } catch (ioErr) {
                    lastConnectErr = ioErr;
                    respHead = null;
                    bound = null;
                }

                if (respHead && respHead[1] === 0x00 && bound && !upstreamSocket.destroyed) {
                    if (typeof reportTargetConnectResult === 'function' && (activeTarget.kind === 'original-ip' || activeTarget.kind === 'sibling-ip')) {
                        try {
                            reportTargetConnectResult({
                                host: activeTarget.host,
                                port: activeTarget.port,
                                ok: true
                            });
                        } catch { /* ignore */ }
                    }
                    upstreamSocket.once('error', cleanup);
                    upstreamSocket.once('close', cleanup);
                    break;
                }

                const repCode = respHead ? respHead[1] : null;
                const ioRetryable = Boolean(!respHead && lastConnectErr && isRetryableUpstreamDialError(lastConnectErr));
                const isTargetLevelFailure = (
                    (repCode !== null && repCode !== 0x00 && repCode !== 0x02)
                    || ioRetryable
                );

                if (
                    isTargetLevelFailure
                    && typeof reportTargetConnectResult === 'function'
                    && (activeTarget.kind === 'original-ip' || activeTarget.kind === 'sibling-ip')
                ) {
                    try {
                        reportTargetConnectResult({
                            host: activeTarget.host,
                            port: activeTarget.port,
                            ok: false,
                            repCode,
                            reason: lastConnectErr ? inferRelayFailureReason(lastConnectErr) : 'upstream_socks_rejected'
                        });
                    } catch { /* ignore */ }
                }

                const remAfterAttempt = requestDeadline - Date.now();
                if (
                    isTargetLevelFailure
                    && hasUntriedFailover
                    && attempt < maxAttempts - 1
                    && remAfterAttempt >= 350
                ) {
                    candIdx += 1;
                    switchedCandidate = true;
                    try { upstreamSocket?.destroy(); } catch { /* ignore */ }
                    upstreamSocket = null;
                    continue;
                }

                // Only retry same-target transient General SOCKS server failure (0x01) or transient socket drop/timeout.
                // Deterministic rejections (0x02 ruleset, 0x03 net unreachable, 0x04 host, 0x05 refused) fail immediately
                // when no failover alternative exists.
                const canRetrySameUpstream = (
                    attempt < maxAttempts - 1
                    && remAfterAttempt >= 350
                    && (repCode === 0x01 || ioRetryable)
                );
                if (!canRetrySameUpstream) {
                    break;
                }
                sameCandRetryCount += 1;
                switchedCandidate = false;
                try { upstreamSocket?.destroy(); } catch { /* ignore */ }
                upstreamSocket = null;
            }

            if (lastConnectErr && !respHead) {
                throw lastConnectErr;
            }
            if (!respHead || respHead[1] !== 0x00 || !bound) {
                const failRep = respHead?.[1] || 0x01;
                emitSocksAnomaly({
                    stage: 'connect',
                    reason: 'upstream_socks_rejected',
                    targetHost: lastTriedTarget?.host || target.host,
                    targetPort: lastTriedTarget?.port || target.port,
                    repCode: failRep,
                    error: `SOCKS5 upstream CONNECT rejected (rep=${failRep})`
                });
                try {
                    clientSocket.write(buildSocks5Reply(failRep));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }

            clientSocket.write(Buffer.concat([Buffer.from([SOCKS_VER, 0x00, 0x00]), bound.raw]));
            const leftC = drainBuffered(clientSocket);
            const leftU = drainBuffered(upstreamSocket);
            if (leftC) upstreamSocket.write(leftC);
            if (leftU) clientSocket.write(leftU);
            pipeline(clientSocket, upstreamSocket, cleanup);
            pipeline(upstreamSocket, clientSocket, cleanup);
            return;
        }

        upstreamSocket = await upstreamPromise;
        if (closed || clientSocket.destroyed) {
            cleanup();
            return;
        }
        configureRelaySocket(upstreamSocket, cleanup);
        upstreamSocket.once('error', cleanup);
        upstreamSocket.once('close', cleanup);

        if (cmd === 0xf1) {
            // ---- xfrpc-ios 0xF1 S5_UDP_CONN (single-destination length-prefixed UDP-over-TCP) ----
            upstreamSocket.off('close', cleanup);
            upstreamSocket.off('error', cleanup);
            upstreamSocket.on('error', () => {});
            const upstreamReq = Buffer.concat([Buffer.from([SOCKS_VER, 0xf1, 0x00]), target.raw]);
            let respHead = null;
            let bound = null;
            try {
                upstreamSocket.write(upstreamReq);
                respHead = await readExact(upstreamSocket, 3);
                bound = await readSocks5Address(upstreamSocket);
            } catch {
                respHead = Buffer.from([SOCKS_VER, 0x07, 0x00]);
            }
            if (!respHead || respHead[1] !== 0x00 || !bound || upstreamSocket.destroyed) {
                try {
                    clientSocket.write(buildSocks5Reply(respHead?.[1] || 0x07));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
            upstreamSocket.once('error', cleanup);
            upstreamSocket.once('close', cleanup);

            clientSocket.write(Buffer.concat([Buffer.from([SOCKS_VER, 0x00, 0x00]), bound.raw]));
            const leftC = drainBuffered(clientSocket);
            const leftU = drainBuffered(upstreamSocket);
            if (leftC) upstreamSocket.write(leftC);
            if (leftU) clientSocket.write(leftU);
            pipeline(clientSocket, upstreamSocket, cleanup);
            pipeline(upstreamSocket, clientSocket, cleanup);
            return;
        }

        if (cmd === 0xf2) {
            // ---- xfrpc-ios 0xF2 S5_UDP_MUX (multiplexed UDP-over-TCP with per-packet target firewall!) ----
            upstreamSocket.off('close', cleanup);
            upstreamSocket.off('error', cleanup);
            upstreamSocket.on('error', () => {});
            const muxReq = Buffer.from([SOCKS_VER, 0xf2, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            let respHead = null;
            let bound = null;
            try {
                upstreamSocket.write(muxReq);
                respHead = await readExact(upstreamSocket, 3);
                bound = await readSocks5Address(upstreamSocket);
            } catch {
                respHead = Buffer.from([SOCKS_VER, 0x07, 0x00]);
            }
            if (!respHead || respHead[1] !== 0x00 || !bound || upstreamSocket.destroyed) {
                if (udpCapabilityBox) udpCapabilityBox.muxUdpRejected = true;
                try {
                    clientSocket.write(buildSocks5Reply(respHead?.[1] || 0x07));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
            upstreamSocket.once('error', cleanup);
            upstreamSocket.once('close', cleanup);

            clientSocket.write(Buffer.concat([Buffer.from([SOCKS_VER, 0x00, 0x00]), bound.raw]));
            const leftU = drainBuffered(upstreamSocket);
            if (leftU) clientSocket.write(leftU);
            let uplinkBuf = drainBuffered(clientSocket) || Buffer.alloc(0);

            const flushClientMuxFrames = () => {
                while (uplinkBuf.length >= 2) {
                    const frameLen = uplinkBuf.readUInt16BE(0);
                    if (frameLen === 0 || frameLen > 65507) {
                        cleanup();
                        return;
                    }
                    if (uplinkBuf.length < 2 + frameLen) break;
                    const fullFrame = uplinkBuf.subarray(0, 2 + frameLen);
                    const frameBody = uplinkBuf.subarray(2, 2 + frameLen);
                    uplinkBuf = uplinkBuf.subarray(2 + frameLen);
                    const muxTarget = parseSocks5MuxFrameBody(frameBody);
                    if (!muxTarget || isUdpRelayTargetBlocked(muxTarget.host, muxTarget.port, targetPolicy)) {
                        continue;
                    }
                    try {
                        upstreamSocket.write(fullFrame);
                    } catch {
                        cleanup();
                        return;
                    }
                }
            };

            flushClientMuxFrames();
            clientSocket.on('data', (chunk) => {
                if (closed) return;
                if (uplinkBuf.length + chunk.length > 1048576) {
                    cleanup();
                    return;
                }
                uplinkBuf = uplinkBuf.length > 0 ? Buffer.concat([uplinkBuf, chunk]) : chunk;
                flushClientMuxFrames();
            });
            clientSocket.on('end', () => {
                try { upstreamSocket?.end(); } catch { /* ignore */ }
            });
            pipeline(upstreamSocket, clientSocket, cleanup);
            return;
        }

        if (cmd === 0x03) {
            if (effectiveUdpMode === 'block-udp') {
                try {
                    clientSocket.write(buildSocks5Reply(0x07));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }

            const startUdpOverTcpMuxSession = async (muxSock) => {
                muxSock.off('close', cleanup);
                muxSock.off('error', cleanup);
                muxSock.on('error', () => {});
                const muxReq = Buffer.from([
                    SOCKS_VER, 0xf2, 0x00,
                    0x01, 0, 0, 0, 0,
                    0, 0
                ]);
                let muxHead = null;
                try {
                    muxSock.write(muxReq);
                    muxHead = await readExact(muxSock, 3);
                    await readSocks5Address(muxSock);
                } catch {
                    if (udpCapabilityBox) udpCapabilityBox.muxUdpRejected = true;
                    return { ok: false, repCode: 0x07 };
                }
                if (!muxHead || muxHead[1] !== 0x00 || muxSock.destroyed) {
                    if (udpCapabilityBox) udpCapabilityBox.muxUdpRejected = true;
                    return { ok: false, repCode: muxHead?.[1] || 0x07 };
                }
                muxSock.once('error', cleanup);
                muxSock.once('close', cleanup);

                const muxLocalUdp = dgram.createSocket('udp4');
                localUdp = muxLocalUdp;
                await new Promise((resolve, reject) => {
                    muxLocalUdp.once('error', reject);
                    muxLocalUdp.bind(0, '127.0.0.1', () => {
                        muxLocalUdp.off('error', reject);
                        resolve();
                    });
                });

                if (closed || clientSocket.destroyed) {
                    return { ok: false, cancelled: true, repCode: 0x01 };
                }

                let clientUdpEndpoint = null;
                muxLocalUdp.on('message', (msg, rinfo) => {
                    if (closed || rinfo.address !== '127.0.0.1') return;
                    if (!clientUdpEndpoint) {
                        clientUdpEndpoint = { address: rinfo.address, port: rinfo.port };
                    } else if (clientUdpEndpoint.port !== rinfo.port) {
                        return;
                    }
                    const udpTarget = parseSocks5UdpTarget(msg);
                    if (!udpTarget || isUdpRelayTargetBlocked(udpTarget.host, udpTarget.port, targetPolicy)) {
                        return;
                    }
                    const muxBody = msg.subarray(3);
                    if (muxBody.length === 0 || muxBody.length > 65507) return;
                    const frame = Buffer.allocUnsafe(2 + muxBody.length);
                    frame.writeUInt16BE(muxBody.length, 0);
                    muxBody.copy(frame, 2);
                    try {
                        muxSock.write(frame);
                    } catch {
                        // ignore transient write errors on closing socket
                    }
                });

                let downlinkBuf = drainBuffered(muxSock) || Buffer.alloc(0);
                const flushDownlinkMuxFrames = () => {
                    while (downlinkBuf.length >= 2) {
                        const frameLen = downlinkBuf.readUInt16BE(0);
                        if (frameLen === 0 || frameLen > 65507) {
                            cleanup();
                            return;
                        }
                        if (downlinkBuf.length < 2 + frameLen) break;
                        const muxBody = downlinkBuf.subarray(2, 2 + frameLen);
                        downlinkBuf = downlinkBuf.subarray(2 + frameLen);
                        if (!clientUdpEndpoint) continue;
                        const parsed = parseSocks5MuxFrameBody(muxBody);
                        if (!parsed || !parsed.port) continue;
                        const udpPkt = Buffer.allocUnsafe(3 + muxBody.length);
                        udpPkt[0] = 0x00;
                        udpPkt[1] = 0x00;
                        udpPkt[2] = 0x00;
                        muxBody.copy(udpPkt, 3);
                        try {
                            muxLocalUdp.send(udpPkt, clientUdpEndpoint.port, clientUdpEndpoint.address);
                        } catch {
                            // ignore transient send errors
                        }
                    }
                };

                flushDownlinkMuxFrames();
                muxSock.on('data', (chunk) => {
                    if (closed) return;
                    if (downlinkBuf.length + chunk.length > 1048576) {
                        cleanup();
                        return;
                    }
                    downlinkBuf = downlinkBuf.length > 0 ? Buffer.concat([downlinkBuf, chunk]) : chunk;
                    flushDownlinkMuxFrames();
                });

                muxLocalUdp.on('error', cleanup);
                const localUdpPort = muxLocalUdp.address().port;
                clientSocket.write(buildSocks5Reply(0x00, '127.0.0.1', localUdpPort));
                clientSocket.on('data', () => {});
                return { ok: true, repCode: 0x00 };
            };

            if (
                effectiveUdpMode === 'udp-over-tcp'
                || (effectiveUdpMode === 'socks5-udp' && udpCapabilityBox?.rawUdpRejected && tcp2udpFallback)
            ) {
                const muxRes = await startUdpOverTcpMuxSession(upstreamSocket);
                if (!muxRes.ok) {
                    if (!muxRes.cancelled) {
                        emitSocksAnomaly({
                            stage: 'udp_associate',
                            reason: 'upstream_udp_unsupported',
                            targetHost: target.host,
                            targetPort: target.port,
                            repCode: muxRes.repCode,
                            error: `SOCKS5 upstream UDP-over-TCP (0xF2) unsupported (rep=${muxRes.repCode})`
                        });
                        try {
                            clientSocket.write(buildSocks5Reply(muxRes.repCode));
                            clientSocket.end();
                        } catch { /* ignore */ }
                    }
                    cleanup();
                }
                return;
            }

            // ---- UDP ASSOCIATE (RFC 1928 §7) with automatic xfrpc-ios 0xF2 UDP-over-TCP fallback ----
            // Detach session-wide cleanup from upstreamSocket during the 0x03 probe so an upstream
            // that sends rep!=0x00 + immediate FIN/EOF does not tear down clientSocket before 0xF2 fallback.
            upstreamSocket.off('close', cleanup);
            upstreamSocket.off('error', cleanup);
            upstreamSocket.on('error', () => {});
            const udpAssocReq = Buffer.from([
                SOCKS_VER, 0x03, 0x00,
                0x01, 0, 0, 0, 0,
                0, 0
            ]);
            let respHead = null;
            let upstreamBound = null;
            try {
                upstreamSocket.write(udpAssocReq);
                respHead = await readExact(upstreamSocket, 3);
                upstreamBound = await readSocks5Address(upstreamSocket);
            } catch {
                respHead = Buffer.from([SOCKS_VER, 0x07, 0x00]);
                upstreamBound = { host: '0.0.0.0', port: 0 };
            }
            if (!respHead || respHead[1] !== 0x00 || !upstreamBound?.port || upstreamSocket.destroyed) {
                const failRep = respHead?.[1] || 0x01;
                if (udpCapabilityBox) udpCapabilityBox.rawUdpRejected = true;
                try {
                    upstreamSocket.destroy();
                } catch { /* ignore */ }
                upstreamSocket = null;

                if (tcp2udpFallback && !udpCapabilityBox?.muxUdpRejected && !closed && !clientSocket.destroyed) {
                    let fallbackSock = null;
                    try {
                        fallbackSock = await connectUpstreamSocks5(upstream, {
                            hostResolver,
                            activeSockets,
                            isCancelled: () => closed || clientSocket.destroyed
                        });
                        if (!closed && !clientSocket.destroyed) {
                            upstreamSocket = fallbackSock;
                            configureRelaySocket(upstreamSocket, cleanup);
                            upstreamSocket.once('error', cleanup);
                            upstreamSocket.once('close', cleanup);
                            const muxRes = await startUdpOverTcpMuxSession(upstreamSocket);
                            if (muxRes.ok) {
                                return;
                            }
                        } else {
                            try { fallbackSock.destroy(); } catch { /* ignore */ }
                            cleanup();
                            return;
                        }
                    } catch {
                        if (udpCapabilityBox) udpCapabilityBox.muxUdpRejected = true;
                        try { fallbackSock?.destroy(); } catch { /* ignore */ }
                    }
                }

                emitSocksAnomaly({
                    stage: 'udp_associate',
                    reason: 'upstream_udp_unsupported',
                    targetHost: target.host,
                    targetPort: target.port,
                    repCode: failRep,
                    error: `SOCKS5 upstream UDP ASSOCIATE rejected (rep=${failRep})`
                });
                try {
                    clientSocket.write(buildSocks5Reply(failRep));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
            upstreamSocket.once('error', cleanup);
            upstreamSocket.once('close', cleanup);

            const rawUdpHost = (!upstreamBound.host || upstreamBound.host === '0.0.0.0' || upstreamBound.host === '::' || upstreamBound.host === '0:0:0:0:0:0:0:0')
                ? upstream.host
                : upstreamBound.host;
            const upstreamUdpHost = rawUdpHost === upstream.host
                ? await hostResolver.resolve()
                : rawUdpHost;
            if (!upstreamUdpHost || net.isIP(upstreamUdpHost) === 0) {
                // Fail-closed: never resolve an unproxied SOCKS5 UDP ASSOCIATE domain BND.ADDR via host OS DNS.
                try {
                    clientSocket.write(buildSocks5Reply(0x01));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
            const upstreamUdpPort = upstreamBound.port;

            const rawLocalUdp = dgram.createSocket('udp4');
            const rawUpstreamUdp = dgram.createSocket(net.isIP(upstreamUdpHost) === 6 ? 'udp6' : 'udp4');
            localUdp = rawLocalUdp;
            upstreamUdp = rawUpstreamUdp;

            await new Promise((resolve, reject) => {
                rawLocalUdp.once('error', reject);
                rawLocalUdp.bind(0, '127.0.0.1', () => {
                    rawLocalUdp.off('error', reject);
                    resolve();
                });
            });

            await new Promise((resolve, reject) => {
                rawUpstreamUdp.once('error', reject);
                rawUpstreamUdp.connect(upstreamUdpPort, upstreamUdpHost, () => {
                    rawUpstreamUdp.off('error', reject);
                    resolve();
                });
            });

            if (closed || clientSocket.destroyed) {
                cleanup();
                return;
            }

            let clientUdpEndpoint = null;

            rawLocalUdp.on('message', (msg, rinfo) => {
                if (closed || rinfo.address !== '127.0.0.1') return;
                if (!clientUdpEndpoint) {
                    clientUdpEndpoint = { address: rinfo.address, port: rinfo.port };
                } else if (clientUdpEndpoint.port !== rinfo.port) {
                    return;
                }
                const udpTarget = parseSocks5UdpTarget(msg);
                if (!udpTarget || isUdpRelayTargetBlocked(udpTarget.host, udpTarget.port, targetPolicy)) {
                    return;
                }
                try {
                    rawUpstreamUdp.send(msg);
                } catch {
                    // ignore transient send errors
                }
            });

            rawUpstreamUdp.on('message', (msg) => {
                if (closed || !clientUdpEndpoint) return;
                try {
                    rawLocalUdp.send(msg, clientUdpEndpoint.port, clientUdpEndpoint.address);
                } catch {
                    // ignore transient send errors
                }
            });

            rawLocalUdp.on('error', cleanup);
            rawUpstreamUdp.on('error', cleanup);

            const localUdpPort = rawLocalUdp.address().port;
            clientSocket.write(buildSocks5Reply(0x00, '127.0.0.1', localUdpPort));

            clientSocket.on('data', () => {});
            upstreamSocket.on('data', () => {});
            return;
        }

        try {
            clientSocket.write(buildSocks5Reply(0x07));
            clientSocket.end();
        } catch { /* ignore */ }
        cleanup();
    } catch (err) {
        const errMsg = safeRelayString(err?.message);
        if (!closed && !clientSocket.destroyed && !errMsg.includes('Client cancelled')) {
            const reason = inferRelayFailureReason(err);
            const stage = currentStage === 'upstream_connect' && reason === 'auth_failed'
                ? 'upstream_auth'
                : currentStage;
            emitSocksAnomaly({
                stage,
                reason,
                targetHost: reqTarget?.host || null,
                targetPort: reqTarget?.port || null,
                repCode: null,
                error: sanitizeRelayAnomalyError(err, upstream)
            });
        }
        try {
            const up = await upstreamPromise.catch(() => null);
            up?.destroy();
        } catch { /* ignore */ }
        try {
            if (!clientSocket.destroyed) {
                clientSocket.write(buildSocks5Reply(0x01));
                clientSocket.end();
            }
        } catch {
            // ignore
        }
        cleanup();
    }
}

function handleHttpProxyClient(clientSocket, upstream, { activeSockets, activeClosers, hostResolver, tlsSessionBox, targetPolicy = {}, reportAnomaly = null }) {
    activeSockets.add(clientSocket);
    clientSocket.on('error', () => {});

    const authHeader = (upstream.username || upstream.password)
        ? `Proxy-Authorization: Basic ${Buffer.from(`${upstream.username || ''}:${upstream.password || ''}`).toString('base64')}\r\n`
        : '';

    let buffered = Buffer.alloc(0);
    let upstreamSocket = null;
    let closed = false;
    let httpTargetRef = null;
    let upstreamConnected = false;
    let anomalyReported = false;

    const emitHttpAnomaly = (payload) => {
        if (anomalyReported || typeof reportAnomaly !== 'function') return;
        anomalyReported = true;
        try {
            reportAnomaly(payload);
        } catch {
            // Never disrupt relay sockets on telemetry callback errors
        }
    };

    let connectTimer = setTimeout(() => {
        if (httpTargetRef && !upstreamConnected && !closed) {
            emitHttpAnomaly({
                stage: 'http_upstream_connect',
                reason: 'timeout',
                targetHost: httpTargetRef.host || null,
                targetPort: httpTargetRef.port || null,
                repCode: null,
                error: 'HTTP upstream proxy connect timeout'
            });
        }
        cleanup();
    }, 15000);

    const clearConnectTimer = () => {
        if (connectTimer) {
            clearTimeout(connectTimer);
            connectTimer = null;
        }
    };

    const cleanup = () => {
        if (closed) return;
        closed = true;
        clearConnectTimer();
        activeClosers.delete(cleanup);
        activeSockets.delete(clientSocket);
        try { upstreamSocket?.destroy(); } catch { /* ignore */ }
        try { clientSocket.destroy(); } catch { /* ignore */ }
    };

    activeClosers.add(cleanup);
    configureRelaySocket(clientSocket, cleanup);
    clientSocket.once('error', cleanup);
    clientSocket.once('close', cleanup);

    const pipePlainHttpSingleRequest = (initialRest, { contentLength = null, chunked = false } = {}) => {
        if (!chunked) {
            let remainingBody = Number.isInteger(contentLength) && contentLength > 0 ? contentLength : 0;
            if (remainingBody > 0 && initialRest.length > 0) {
                const slice = initialRest.subarray(0, Math.min(initialRest.length, remainingBody));
                remainingBody -= slice.length;
                upstreamSocket.write(slice);
            }
            if (remainingBody > 0) {
                clientSocket.on('data', (bodyChunk) => {
                    if (closed || !upstreamSocket || upstreamSocket.destroyed || remainingBody <= 0) return;
                    const slice = bodyChunk.subarray(0, Math.min(bodyChunk.length, remainingBody));
                    remainingBody -= slice.length;
                    if (slice.length > 0) {
                        try { upstreamSocket.write(slice); } catch { cleanup(); }
                    }
                });
            } else {
                // Consume/discard any trailing pipelined bytes without forwarding uninspected requests upstream
                clientSocket.on('data', () => {});
            }
            clientSocket.resume();
            pipeline(upstreamSocket, clientSocket, cleanup);
            return;
        }

        // Strict RFC 9112 chunked body framer: forward ONLY the single request's chunked body up to terminal 0-chunk + trailers
        let chunkBuf = initialRest;
        let state = 'size'; // 'size' | 'data' | 'crlf' | 'trailers' | 'done'
        let bytesLeft = 0;

        const processChunkBuf = () => {
            while (chunkBuf.length > 0 && state !== 'done' && !closed && upstreamSocket && !upstreamSocket.destroyed) {
                if (state === 'size') {
                    const nl = chunkBuf.indexOf(0x0a);
                    if (nl === -1) {
                        if (chunkBuf.length > 4096) { cleanup(); return; }
                        break;
                    }
                    const line = chunkBuf.subarray(0, nl + 1);
                    const lineStr = line.toString('latin1').replace(/\r?\n$/, '');
                    const sizeToken = lineStr.split(';')[0].trim();
                    if (!/^[0-9a-fA-F]{1,12}$/.test(sizeToken)) {
                        cleanup();
                        return;
                    }
                    const chunkSize = Number.parseInt(sizeToken, 16);
                    if (!Number.isSafeInteger(chunkSize) || chunkSize < 0) {
                        cleanup();
                        return;
                    }
                    upstreamSocket.write(line);
                    chunkBuf = chunkBuf.subarray(nl + 1);
                    if (chunkSize === 0) {
                        state = 'trailers';
                    } else {
                        bytesLeft = chunkSize;
                        state = 'data';
                    }
                } else if (state === 'data') {
                    const take = Math.min(chunkBuf.length, bytesLeft);
                    upstreamSocket.write(chunkBuf.subarray(0, take));
                    chunkBuf = chunkBuf.subarray(take);
                    bytesLeft -= take;
                    if (bytesLeft === 0) state = 'crlf';
                } else if (state === 'crlf') {
                    const nl = chunkBuf.indexOf(0x0a);
                    if (nl === -1) {
                        if (chunkBuf.length > 2) { cleanup(); return; }
                        break;
                    }
                    const crlfSlice = chunkBuf.subarray(0, nl + 1);
                    if (crlfSlice.toString('latin1') !== '\r\n' && crlfSlice.toString('latin1') !== '\n') {
                        cleanup();
                        return;
                    }
                    upstreamSocket.write(crlfSlice);
                    chunkBuf = chunkBuf.subarray(nl + 1);
                    state = 'size';
                } else if (state === 'trailers') {
                    const nl = chunkBuf.indexOf(0x0a);
                    if (nl === -1) {
                        if (chunkBuf.length > 16384) { cleanup(); return; }
                        break;
                    }
                    const trailerLine = chunkBuf.subarray(0, nl + 1);
                    upstreamSocket.write(trailerLine);
                    chunkBuf = chunkBuf.subarray(nl + 1);
                    if (trailerLine.toString('latin1').replace(/\r?\n$/, '') === '') {
                        state = 'done';
                        chunkBuf = Buffer.alloc(0);
                        break;
                    }
                }
            }
        };

        processChunkBuf();
        clientSocket.on('data', (more) => {
            if (closed || state === 'done') return;
            chunkBuf = Buffer.concat([chunkBuf, more]);
            processChunkBuf();
        });
        clientSocket.resume();
        pipeline(upstreamSocket, clientSocket, cleanup);
    };

    const onData = (chunk) => {
        if (buffered.length + chunk.length > MAX_HANDSHAKE_BUFFER_BYTES) {
            cleanup();
            return;
        }
        buffered = Buffer.concat([buffered, chunk]);
        const bufStr = buffered.toString('latin1');
        const sepMatch = /\r?\n\r?\n/.exec(bufStr);
        if (!sepMatch) {
            return;
        }
        const headerEnd = sepMatch.index;
        const sepLen = sepMatch[0].length;
        clientSocket.off('data', onData);
        clientSocket.pause();

        const rawHead = bufStr.slice(0, headerEnd);
        const rest = buffered.subarray(headerEnd + sepLen);
        buffered = Buffer.alloc(0);

        const lines = rawHead.split(/\r?\n/);
        const httpTarget = extractHttpProxyTarget(lines[0], lines);
        if (!httpTarget || httpTarget.invalid) {
            // Fail-closed: reject unparseable, bare-LF/whitespace-smuggled, scheme-relative, or conflicting Host requests
            try {
                clientSocket.write('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
                clientSocket.end();
            } catch { /* ignore */ }
            cleanup();
            return;
        }
        httpTargetRef = httpTarget;
        const httpPolicyCheck = evaluateRelayTargetPolicy(httpTarget.host, httpTarget.port, targetPolicy);
        if (httpPolicyCheck.blocked) {
            try {
                clientSocket.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
                clientSocket.end();
            } catch { /* ignore */ }
            cleanup();
            return;
        }
        const isConnectTunnel = /^CONNECT\s+/i.test(lines[0] || '');
        // Never allow non-CONNECT plain HTTP proxy requests to bypass single-request policy auditing via Upgrade/Keep-Alive pipelining
        const forceClosePlainHttp = !isConnectTunnel;
        const filtered = lines.filter((line, idx) => {
            if (idx === 0) return true;
            if (/^proxy-authorization\s*:/i.test(line)) return false;
            if (forceClosePlainHttp && /^(?:connection|proxy-connection|keep-alive|upgrade)\s*:/i.test(line)) return false;
            return true;
        });
        if (httpPolicyCheck.directLocalLoopback && httpTarget) {
            const localHost = resolveDirectLoopbackConnectHost(httpTarget.host);
            const directLines = filtered.map((line, idx) => (
                idx === 0 && !isConnectTunnel ? rewriteProxyRequestToOriginForm(line) : line
            ));
            const directConnHeader = forceClosePlainHttp ? 'Connection: close\r\n' : '';
            const directPayload = `${directLines.join('\r\n')}\r\n${directConnHeader}\r\n`;
            upstreamSocket = net.createConnection({
                host: localHost,
                port: Number(httpTarget.port),
                noDelay: true
            });
            activeSockets.add(upstreamSocket);
            upstreamSocket.once('close', () => activeSockets.delete(upstreamSocket));
            configureRelaySocket(upstreamSocket, cleanup);
            upstreamSocket.once('connect', () => {
                clearConnectTimer();
                if (closed || clientSocket.destroyed) {
                    cleanup();
                    return;
                }
                if (isConnectTunnel) {
                    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
                    if (rest.length > 0) upstreamSocket.write(rest);
                    clientSocket.resume();
                    pipeline(clientSocket, upstreamSocket, cleanup);
                    pipeline(upstreamSocket, clientSocket, cleanup);
                } else {
                    upstreamSocket.write(Buffer.from(directPayload, 'latin1'));
                    pipePlainHttpSingleRequest(rest, {
                        contentLength: httpTarget.contentLength,
                        chunked: httpTarget.chunked
                    });
                }
            });
            upstreamSocket.once('error', () => {
                try {
                    clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
            });
            upstreamSocket.once('close', cleanup);
            return;
        }
        const connHeaders = forceClosePlainHttp ? 'Connection: close\r\nProxy-Connection: close\r\n' : '';
        const injected = `${filtered.join('\r\n')}\r\n${authHeader}${connHeaders}\r\n`;

        void (async () => {
            const connectHost = await hostResolver.resolve();
            if (closed || clientSocket.destroyed) {
                cleanup();
                return;
            }
            const isTlsUpstream = String(upstream.kind || '').toLowerCase() === 'https';
            const connectEvent = isTlsUpstream ? 'secureConnect' : 'connect';
            upstreamSocket = isTlsUpstream
                ? tls.connect({
                    host: connectHost,
                    port: Number(upstream.port),
                    servername: net.isIP(upstream.host) ? undefined : upstream.host,
                    noDelay: true,
                    keepAlive: true,
                    keepAliveInitialDelay: 30_000,
                    ...(tlsSessionBox.session ? { session: tlsSessionBox.session } : {})
                })
                : net.createConnection({
                    host: connectHost,
                    port: Number(upstream.port),
                    noDelay: true,
                    keepAlive: true,
                    keepAliveInitialDelay: 30_000
                });
            activeSockets.add(upstreamSocket);
            upstreamSocket.once('close', () => activeSockets.delete(upstreamSocket));
            configureRelaySocket(upstreamSocket, cleanup);

            if (isTlsUpstream) {
                upstreamSocket.once('session', (sess) => {
                    tlsSessionBox.session = sess;
                });
            }

            upstreamSocket.once(connectEvent, () => {
                upstreamConnected = true;
                clearConnectTimer();
                if (closed || clientSocket.destroyed) {
                    cleanup();
                    return;
                }
                upstreamSocket.write(Buffer.from(injected, 'latin1'));
                if (isConnectTunnel) {
                    if (rest.length > 0) upstreamSocket.write(rest);
                    clientSocket.resume();
                    pipeline(clientSocket, upstreamSocket, cleanup);
                    pipeline(upstreamSocket, clientSocket, cleanup);
                } else {
                    pipePlainHttpSingleRequest(rest, {
                        contentLength: httpTarget.contentLength,
                        chunked: httpTarget.chunked
                    });
                }
            });
            upstreamSocket.once('error', (err) => {
                if (!upstreamConnected && !closed) {
                    emitHttpAnomaly({
                        stage: 'http_upstream_connect',
                        reason: inferRelayFailureReason(err),
                        targetHost: httpTargetRef?.host || null,
                        targetPort: httpTargetRef?.port || null,
                        repCode: null,
                        error: sanitizeRelayAnomalyError(err, upstream)
                    });
                }
                hostResolver.invalidate();
                cleanup();
            });
            upstreamSocket.once('close', cleanup);
        })().catch(cleanup);
    };

    clientSocket.on('data', onData);
}

/**
 * Start a local loopback proxy relay for a single browser profile session.
 * Returns `{ host: '127.0.0.1', port, kind, udpSupported, setUpstream(), updateTargetPolicy(), close() }`.
 */
export async function startLocalProxyRelay(proxy, {
    blockUdp = false,
    udpMode = null,
    tcp2udpFallback = true,
    ipv4Only = false,
    blockPrivateTargets = true,
    protectedPorts = null,
    allowedLoopbackPorts = null,
    allowLoopbackCallbacks = false,
    onAnomaly = null,
    resolveFailoverTargets = null,
    reportTargetConnectResult = null,
    connectBudgetMs = 13500,
    attemptDialTimeoutMs = 6000,
    attemptReplyTimeoutMs = 4500
} = {}) {
    if (!proxy || !proxy.host || !proxy.port || proxy.kind === 'wireguard') {
        return null;
    }

    const kind = String(proxy.kind || 'http').toLowerCase();
    const isSocks5 = kind === 'socks5' || kind === 'socks5h';
    const isHttp = kind === 'http' || kind === 'https';

    if (!isSocks5 && !isHttp) {
        return null;
    }

    const activeSockets = new Set();
    const activeClosers = new Set();
    const targetPolicy = {
        blockPrivateTargets: blockPrivateTargets !== false,
        protectedPorts: normalizePortSet(protectedPorts),
        allowedLoopbackPorts: normalizePortSet(allowedLoopbackPorts),
        allowLoopbackCallbacks: Boolean(allowLoopbackCallbacks)
    };
    // upstream 可变：隧道/代理会"假活"（上一秒可用、下一秒 rep=1），支持热切换而不用重启浏览器。
    // 每条连接在 accept 时拍下不可变快照（connUpstream / connHostResolver / connTlsSessionBox），
    // 只在“新连接”上生效，杜绝并发热切时在途连接向旧上游错发新上游凭据或串用 TLS session ticket。
    let currentUpstream = Object.freeze({
        host: String(proxy.host),
        port: Number(proxy.port),
        kind: proxy.kind || (isSocks5 ? 'socks5' : 'http'),
        username: proxy.username ?? null,
        password: proxy.password ?? null
    });
    let currentHostResolver = createCachedHostResolver(currentUpstream.host);
    let currentTlsSessionBox = { session: null };
    let currentUdpMode = blockUdp
        ? 'block-udp'
        : (udpMode === 'udp-over-tcp' || udpMode === 'block-udp' ? udpMode : 'socks5-udp');
    let currentUdpCapabilityBox = { rawUdpRejected: false, muxUdpRejected: false };

    // Pre-warm DNS resolution of upstream gateway asynchronously on relay creation
    void currentHostResolver.resolve();

    const reportAnomaly = typeof onAnomaly === 'function'
        ? (ev) => {
            try {
                onAnomaly({
                    source: 'proxy-relay',
                    proxyKind: isSocks5 ? 'socks5' : kind,
                    ...ev
                });
            } catch {
                // Never disrupt relay on anomaly callback error
            }
        }
        : null;

    const server = net.createServer((socket) => {
        socket.on('error', () => {});
        const connUpstream = currentUpstream;
        const connHostResolver = currentHostResolver;
        const connTlsSessionBox = currentTlsSessionBox;
        const connUdpMode = currentUdpMode;
        const connUdpCapabilityBox = currentUdpCapabilityBox;
        if (isSocks5) {
            void handleSocks5Client(socket, connUpstream, {
                activeSockets,
                activeClosers,
                hostResolver: connHostResolver,
                blockUdp: connUdpMode === 'block-udp',
                udpMode: connUdpMode,
                tcp2udpFallback: tcp2udpFallback !== false,
                ipv4Only: Boolean(ipv4Only),
                udpCapabilityBox: connUdpCapabilityBox,
                targetPolicy,
                reportAnomaly,
                resolveFailoverTargets,
                reportTargetConnectResult,
                connectBudgetMs,
                attemptDialTimeoutMs,
                attemptReplyTimeoutMs
            });
        } else {
            handleHttpProxyClient(socket, connUpstream, {
                activeSockets,
                activeClosers,
                hostResolver: connHostResolver,
                tlsSessionBox: connTlsSessionBox,
                targetPolicy,
                reportAnomaly
            });
        }
    });
    server.on('error', () => {});

    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
            server.off('error', reject);
            resolve();
        });
    });

    const address = server.address();
    const port = typeof address === 'object' && address ? address.port : 0;
    if (port > 0) {
        targetPolicy.protectedPorts.add(port);
    }

    return {
        host: '127.0.0.1',
        port,
        kind: isSocks5 ? 'socks5' : 'http',
        get udpMode() {
            return currentUdpMode;
        },
        get udpSupported() {
            return isSocks5 && currentUdpMode !== 'block-udp';
        },
        setUdpMode: (nextMode) => {
            if (nextMode === 'block-udp' || nextMode === 'udp-over-tcp' || nextMode === 'socks5-udp') {
                currentUdpMode = nextMode;
                return true;
            }
            return false;
        },
        updateTargetPolicy: (next = {}) => {
            if (next.blockPrivateTargets !== undefined) {
                targetPolicy.blockPrivateTargets = Boolean(next.blockPrivateTargets);
            }
            if (next.protectedPorts !== undefined) {
                targetPolicy.protectedPorts = normalizePortSet(next.protectedPorts);
                if (port > 0) targetPolicy.protectedPorts.add(port);
            }
            if (next.allowedLoopbackPorts !== undefined) {
                targetPolicy.allowedLoopbackPorts = normalizePortSet(next.allowedLoopbackPorts);
            }
            if (next.allowLoopbackCallbacks !== undefined) {
                targetPolicy.allowLoopbackCallbacks = Boolean(next.allowLoopbackCallbacks);
            }
        },
        /** 热切换上游代理（无需重启浏览器）；返回是否接受 */
        setUpstream: (next) => {
            if (!next || !next.host || !next.port) return false;
            const nextPort = Number(next.port);
            if (!Number.isInteger(nextPort) || nextPort < 1 || nextPort > 65535) return false;
            const nextKind = String(next.kind || 'http').toLowerCase();
            const nextIsSocks = nextKind === 'socks5' || nextKind === 'socks5h';
            const nextIsHttp = nextKind === 'http' || nextKind === 'https';
            if (isSocks5 ? !nextIsSocks : !nextIsHttp) return false; // 协议必须一致，否则要重建监听
            currentUpstream = Object.freeze({
                host: String(next.host),
                port: nextPort,
                kind: next.kind || (isSocks5 ? 'socks5' : 'http'),
                username: next.username ?? null,
                password: next.password ?? null
            });
            // Isolate TLS session box per upstream generation so in-flight connections to the old upstream
            // can never overwrite the new upstream's session ticket.
            currentTlsSessionBox = { session: null };
            currentUdpCapabilityBox = { rawUdpRejected: false, muxUdpRejected: false };
            currentHostResolver = createCachedHostResolver(currentUpstream.host);
            void currentHostResolver.resolve();
            return true;
        },
        close: () => {
            for (const closeFn of [...activeClosers]) {
                try { closeFn(); } catch { /* ignore */ }
            }
            activeClosers.clear();
            for (const sock of activeSockets) {
                try { sock.destroy(); } catch { /* ignore */ }
            }
            activeSockets.clear();
            try { server.close(); } catch { /* ignore */ }
        }
    };
}
