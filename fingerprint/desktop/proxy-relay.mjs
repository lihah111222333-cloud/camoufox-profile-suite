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

/**
 * Classifies whether a target host is loopback, RFC1918 private, link-local, or ULA.
 * Returns null for public/non-private targets, or a reason string ('loopback' | 'rfc1918' | 'link-local' | 'ula' | 'cgnat').
 */
export function classifyPrivateOrLoopbackHost(rawHost) {
    const host = stripHostFormatting(rawHost);
    if (!host) return 'loopback';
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
        return 'loopback';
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
    if (category === 'loopback') {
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
    const atyp = msg[3];
    let host = '';
    let off = 4;
    if (atyp === 0x01) {
        if (msg.length < off + 6) return null;
        host = `${msg[off]}.${msg[off + 1]}.${msg[off + 2]}.${msg[off + 3]}`;
        off += 4;
    } else if (atyp === 0x03) {
        const len = msg[off];
        off += 1;
        if (msg.length < off + len + 2) return null;
        host = msg.subarray(off, off + len).toString('utf8');
        off += len;
    } else if (atyp === 0x04) {
        if (msg.length < off + 18) return null;
        const parts = [];
        for (let i = 0; i < 16; i += 2) {
            parts.push(msg.readUInt16BE(off + i).toString(16));
        }
        host = parts.join(':');
        off += 16;
    } else {
        return null;
    }
    const port = msg.readUInt16BE(off);
    return { host, port };
}

function extractHttpProxyTarget(requestLine, headerLines) {
    const parts = String(requestLine || '').trim().split(/\s+/);
    const method = (parts[0] || '').toUpperCase();
    const target = parts[1] || '';

    const parseHostPort = (authority, defaultPort) => {
        const trimmed = String(authority || '').trim();
        if (!trimmed) return null;
        if (trimmed.startsWith('[')) {
            const close = trimmed.indexOf(']');
            if (close === -1) return null;
            const host = trimmed.slice(1, close);
            const rest = trimmed.slice(close + 1);
            if (rest.startsWith(':')) {
                const port = Number.parseInt(rest.slice(1), 10);
                return { host, port: Number.isInteger(port) ? port : defaultPort };
            }
            return { host, port: defaultPort };
        }
        const colon = trimmed.lastIndexOf(':');
        if (colon !== -1 && trimmed.indexOf(':') === colon) {
            const host = trimmed.slice(0, colon);
            const port = Number.parseInt(trimmed.slice(colon + 1), 10);
            return { host, port: Number.isInteger(port) ? port : defaultPort };
        }
        return { host: trimmed, port: defaultPort };
    };

    if (method === 'CONNECT') {
        return parseHostPort(target, 443);
    }
    if (/^https?:\/\//i.test(target) || /^wss?:\/\//i.test(target)) {
        try {
            const u = new URL(target);
            const defaultPort = (u.protocol === 'https:' || u.protocol === 'wss:') ? 443 : 80;
            const port = u.port ? Number.parseInt(u.port, 10) : defaultPort;
            return { host: u.hostname, port: Number.isInteger(port) ? port : defaultPort };
        } catch {
            return null;
        }
    }
    // Fallback to Host header if origin-form HTTP request
    for (let i = 1; i < (headerLines || []).length; i += 1) {
        const line = headerLines[i];
        if (/^host:/i.test(line)) {
            return parseHostPort(line.slice(line.indexOf(':') + 1), 80);
        }
    }
    return null;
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
    let expiresAt = 0;
    let inflight = null;

    return {
        async resolve() {
            const now = Date.now();
            if (cachedIp && now < expiresAt) return cachedIp;
            if (inflight) return inflight;
            inflight = dns.lookup(host)
                .then((res) => {
                    if (res?.address) {
                        cachedIp = res.address;
                        expiresAt = Date.now() + DNS_CACHE_TTL_MS;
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

async function readSocks5Address(socket) {
    const atypBuf = await readExact(socket, 1);
    const atyp = atypBuf[0];
    let addrRaw;
    let host;

    if (atyp === 0x01) {
        addrRaw = await readExact(socket, 4);
        host = Array.from(addrRaw).join('.');
    } else if (atyp === 0x03) {
        const lenBuf = await readExact(socket, 1);
        const nameBuf = await readExact(socket, lenBuf[0]);
        addrRaw = Buffer.concat([lenBuf, nameBuf]);
        host = nameBuf.toString('utf8');
    } else if (atyp === 0x04) {
        addrRaw = await readExact(socket, 16);
        const parts = [];
        for (let i = 0; i < 16; i += 2) {
            parts.push(addrRaw.readUInt16BE(i).toString(16));
        }
        host = parts.join(':');
    } else {
        throw new Error(`Unsupported SOCKS5 address type: ${atyp}`);
    }

    const portBuf = await readExact(socket, 2);
    const port = portBuf.readUInt16BE(0);
    return {
        atyp,
        host,
        port,
        raw: Buffer.concat([atypBuf, addrRaw, portBuf])
    };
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

async function connectUpstreamSocks5(upstream, { hostResolver, activeSockets, isCancelled }) {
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
            const timer = setTimeout(() => {
                hostResolver.invalidate();
                socket.destroy();
                reject(new Error('Upstream SOCKS5 connect timeout'));
            }, 15000);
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

        const greeting = await readExact(socket, 2);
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
            const authResp = await readExact(socket, 2);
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

function redactRelayEmbeddedUrls(input) {
    if (!input || !input.includes('://')) return input;
    const isAlpha = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    const isScheme = (c) => isAlpha(c) || (c >= 48 && c <= 57) || c === 43 || c === 45 || c === 46;
    const authEndRe = /[\s/?#'"<>\\|,;)`\}]/;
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
        let bracketDepth = 0;
        while (tokenBoundary < len) {
            const c = input[tokenBoundary];
            if (tokEndRe.test(c)) break;
            if (c === '[') {
                bracketDepth += 1;
            } else if (c === ']') {
                if (bracketDepth <= 0) break;
                bracketDepth -= 1;
            }
            tokenBoundary += 1;
        }

        let authEnd = authStart;
        while (authEnd < tokenBoundary && !authEndRe.test(input[authEnd])) {
            authEnd += 1;
        }

        let authority = input.slice(authStart, authEnd);
        if (!authority.includes('@') && authority.includes(':') && !authority.startsWith('[')) {
            if (!/^[^:\s]+:\d{1,5}$/.test(authority)) {
                let slashIdx = authStart;
                while (slashIdx < tokenBoundary && input[slashIdx] !== '/') {
                    slashIdx += 1;
                }
                const preSlash = input.slice(authStart, slashIdx);
                if (preSlash.includes('@')) {
                    authEnd = slashIdx;
                    authority = preSlash;
                }
            }
        }

        const lastAt = authority.lastIndexOf('@');
        if (lastAt > 0) {
            out += `[redacted]@${authority.slice(lastAt + 1)}`;
        } else if (lastAt === 0) {
            out += authority.slice(1);
        } else if (
            !authority.startsWith('[')
            && (authority.startsWith(':') || (/^[^:\s]+:[^:\s]+$/.test(authority) && !/^[^:\s]+:\d{1,5}$/.test(authority)))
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

function sanitizeRelayAnomalyError(err, upstream = null) {
    let raw = safeRelayString(err?.message) || safeRelayString(err?.code) || safeRelayString(err);
    if (!raw) return '';
    if (raw.length > 16384) raw = raw.slice(0, 16384);
    let msg = raw.replace(/\r?\n/g, ' ').trim();
    const rawUser = safeRelayString(upstream?.username);
    if (rawUser) {
        msg = msg.split(rawUser).join('[redacted]');
        const encUser = encodeURIComponent(rawUser);
        if (encUser !== rawUser) msg = msg.split(encUser).join('[redacted]');
    }
    const rawPass = safeRelayString(upstream?.password);
    if (rawPass) {
        msg = msg.split(rawPass).join('[redacted]');
        const encPass = encodeURIComponent(rawPass);
        if (encPass !== rawPass) msg = msg.split(encPass).join('[redacted]');
    }
    msg = redactRelayEmbeddedUrls(msg)
        .replace(/(?<![A-Za-z0-9-])((?:proxy[_-]?)?authorization\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*(?:"|$)|'(?:[^'\\]|\\.)*(?:'|$)|[^\r\n|;'"}\]]+)/gi, '$1[redacted]')
        .replace(/(?<![A-Za-z0-9-])((?:set[_-]?)?cookie(?:s)?\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*(?:"|$)|'(?:[^'\\]|\\.)*(?:'|$)|[^\r\n|}"']+)/gi, '$1[redacted]')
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

async function handleSocks5Client(clientSocket, upstream, { activeSockets, activeClosers, hostResolver, blockUdp = false, targetPolicy = {}, reportAnomaly = null }) {
    activeSockets.add(clientSocket);
    clientSocket.on('error', () => {});

    let closed = false;
    let upstreamSocket = null;
    let localUdp = null;
    let upstreamUdp = null;
    let reqTarget = null;
    let currentStage = 'local_handshake';
    let anomalyReported = false;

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
    const upstreamPromise = connectUpstreamSocks5(upstream, {
        hostResolver,
        activeSockets,
        isCancelled: () => closed || clientSocket.destroyed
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
        upstreamSocket = await upstreamPromise;
        if (closed || clientSocket.destroyed) {
            cleanup();
            return;
        }
        configureRelaySocket(upstreamSocket, cleanup);
        upstreamSocket.once('error', cleanup);
        upstreamSocket.once('close', cleanup);

        if (cmd === 0x01) {
            // ---- TCP CONNECT ----
            const upstreamReq = Buffer.concat([Buffer.from([SOCKS_VER, 0x01, 0x00]), target.raw]);
            upstreamSocket.write(upstreamReq);

            const respHead = await readExact(upstreamSocket, 3);
            const bound = await readSocks5Address(upstreamSocket);
            if (respHead[1] !== 0x00) {
                emitSocksAnomaly({
                    stage: 'connect',
                    reason: 'upstream_socks_rejected',
                    targetHost: target.host,
                    targetPort: target.port,
                    repCode: respHead[1],
                    error: `SOCKS5 upstream CONNECT rejected (rep=${respHead[1]})`
                });
                try {
                    clientSocket.write(buildSocks5Reply(respHead[1]));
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

        if (cmd === 0x03) {
            if (blockUdp) {
                try {
                    clientSocket.write(buildSocks5Reply(0x07));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
            // ---- UDP ASSOCIATE (RFC 1928 §7) ----
            const udpAssocReq = Buffer.from([
                SOCKS_VER, 0x03, 0x00,
                0x01, 0, 0, 0, 0,
                0, 0
            ]);
            upstreamSocket.write(udpAssocReq);

            const respHead = await readExact(upstreamSocket, 3);
            const upstreamBound = await readSocks5Address(upstreamSocket);
            if (respHead[1] !== 0x00 || !upstreamBound.port) {
                const failRep = respHead[1] || 0x01;
                emitSocksAnomaly({
                    stage: 'udp_associate',
                    reason: 'upstream_socks_rejected',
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

            localUdp = dgram.createSocket('udp4');
            upstreamUdp = dgram.createSocket(net.isIP(upstreamUdpHost) === 6 ? 'udp6' : 'udp4');

            await new Promise((resolve, reject) => {
                localUdp.once('error', reject);
                localUdp.bind(0, '127.0.0.1', () => {
                    localUdp.off('error', reject);
                    resolve();
                });
            });

            await new Promise((resolve, reject) => {
                upstreamUdp.once('error', reject);
                upstreamUdp.connect(upstreamUdpPort, upstreamUdpHost, () => {
                    upstreamUdp.off('error', reject);
                    resolve();
                });
            });

            if (closed || clientSocket.destroyed) {
                cleanup();
                return;
            }

            let clientUdpEndpoint = null;

            localUdp.on('message', (msg, rinfo) => {
                if (rinfo.address !== '127.0.0.1') return;
                if (!clientUdpEndpoint) {
                    clientUdpEndpoint = { address: rinfo.address, port: rinfo.port };
                } else if (clientUdpEndpoint.port !== rinfo.port) {
                    return;
                }
                const udpTarget = parseSocks5UdpTarget(msg);
                if (!udpTarget) return;
                if (evaluateRelayTargetPolicy(udpTarget.host, udpTarget.port, targetPolicy).blocked) {
                    return;
                }
                try {
                    upstreamUdp?.send(msg);
                } catch {
                    // ignore transient send errors
                }
            });

            upstreamUdp.on('message', (msg) => {
                if (!clientUdpEndpoint) return;
                try {
                    localUdp?.send(msg, clientUdpEndpoint.port, clientUdpEndpoint.address);
                } catch {
                    // ignore transient send errors
                }
            });

            localUdp.on('error', cleanup);
            upstreamUdp.on('error', cleanup);

            const localUdpPort = localUdp.address().port;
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

    const onData = (chunk) => {
        if (buffered.length + chunk.length > MAX_HANDSHAKE_BUFFER_BYTES) {
            cleanup();
            return;
        }
        buffered = Buffer.concat([buffered, chunk]);
        const headerEnd = buffered.indexOf('\r\n\r\n');
        if (headerEnd === -1) {
            return;
        }
        clientSocket.off('data', onData);
        clientSocket.pause();

        const rawHead = buffered.subarray(0, headerEnd).toString('latin1');
        const rest = buffered.subarray(headerEnd + 4);
        buffered = Buffer.alloc(0);

        const lines = rawHead.split('\r\n');
        const httpTarget = extractHttpProxyTarget(lines[0], lines);
        httpTargetRef = httpTarget;
        const httpPolicyCheck = httpTarget
            ? evaluateRelayTargetPolicy(httpTarget.host, httpTarget.port, targetPolicy)
            : { blocked: false, reason: null, directLocalLoopback: false };
        if (httpPolicyCheck.blocked) {
            try {
                clientSocket.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
                clientSocket.end();
            } catch { /* ignore */ }
            cleanup();
            return;
        }
        const isConnectTunnel = /^CONNECT\s+/i.test(lines[0] || '');
        const hasUpgrade = lines.some((l, i) => i > 0 && /^upgrade:/i.test(l));
        const forceClosePlainHttp = !isConnectTunnel && !hasUpgrade;
        const filtered = lines.filter((line, idx) => {
            if (idx === 0) return true;
            if (/^proxy-authorization:/i.test(line)) return false;
            if (forceClosePlainHttp && /^(?:connection|proxy-connection):/i.test(line)) return false;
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
                } else {
                    upstreamSocket.write(Buffer.from(directPayload, 'latin1'));
                }
                if (rest.length > 0) upstreamSocket.write(rest);
                clientSocket.resume();
                pipeline(clientSocket, upstreamSocket, cleanup);
                pipeline(upstreamSocket, clientSocket, cleanup);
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
                if (rest.length > 0) upstreamSocket.write(rest);
                clientSocket.resume();
                pipeline(clientSocket, upstreamSocket, cleanup);
                pipeline(upstreamSocket, clientSocket, cleanup);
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
    blockPrivateTargets = true,
    protectedPorts = null,
    allowedLoopbackPorts = null,
    allowLoopbackCallbacks = false,
    onAnomaly = null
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
        if (isSocks5) {
            void handleSocks5Client(socket, connUpstream, {
                activeSockets,
                activeClosers,
                hostResolver: connHostResolver,
                blockUdp,
                targetPolicy,
                reportAnomaly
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
        udpSupported: isSocks5 && !blockUdp,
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
