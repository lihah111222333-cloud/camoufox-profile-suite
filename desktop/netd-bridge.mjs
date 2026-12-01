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
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
    ensurePrivateDirectory,
    writePrivateFile
} from '../src/utils/private-storage.js';
import { ensureStateDirectory } from '../src/utils/state-paths.js';
import { startLocalProxyRelay } from './proxy-relay.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VENDOR_NETD_DIR = path.join(__dirname, 'vendor', 'netd');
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

/**
 * Mirror vendored `netd` + `nexus-doh` + plugins into a private user-owned 0700 directory on the internal disk
 * (`~/Library/Caches/CamoufoxStudio/netd/`) so netd's strict ancestor-permission check passes
 * even when Camoufox Studio is launched from `/Applications/Camoufox Studio.app` (where `/Applications` is group-writable).
 */
function resolveExecutableNetdPaths() {
    if (process.platform !== 'darwin' || !fs.existsSync(NETD_BIN)) {
        return {
            bin: NETD_BIN,
            dohBin: fs.existsSync(NEXUS_DOH_BIN) ? NEXUS_DOH_BIN : null,
            pluginsDir: NETD_PLUGINS_DIR
        };
    }
    try {
        const base = path.join(os.homedir(), 'Library', 'Caches', 'CamoufoxStudio');
        const dstRoot = path.join(base, 'netd');
        const dstPlugins = path.join(dstRoot, 'plugins');
        ensurePrivateDirectory(base, { requireOwner: true });
        ensurePrivateDirectory(dstRoot, { requireOwner: true });
        ensurePrivateDirectory(dstPlugins, { requireOwner: true });

        const copyIfChanged = (src, dst, mode) => {
            const sst = fs.statSync(src);
            let need = true;
            try {
                const dstStat = fs.statSync(dst);
                if (dstStat.size === sst.size && Math.abs(dstStat.mtimeMs - sst.mtimeMs) < 1000) {
                    need = false;
                }
            } catch {
                // missing
            }
            if (need) {
                const tmp = `${dst}.mirror-${process.pid}-${Date.now()}.tmp`;
                fs.copyFileSync(src, tmp);
                fs.chmodSync(tmp, mode);
                fs.renameSync(tmp, dst);
                try {
                    fs.utimesSync(dst, sst.atime, sst.mtime);
                } catch {
                    // ignore
                }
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
        return { bin: dstBin, dohBin: dstDohBin, pluginsDir: dstPlugins };
    } catch {
        return {
            bin: NETD_BIN,
            dohBin: fs.existsSync(NEXUS_DOH_BIN) ? NEXUS_DOH_BIN : null,
            pluginsDir: NETD_PLUGINS_DIR
        };
    }
}

export const DNS_DISGUISE_PRESETS = {
    'xfrpc-private-dns': {
        id: 'xfrpc-private-dns',
        label: '自建私有加密 DNS (xfrpc-ios DoH/DoT · 走代理出口)',
        sni: 'localhost',
        servers: 'https://cloudflare-dns.com/dns-query,https://dns.google/dns-query',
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

export const DEFAULT_NETWORK_CONFIG = {
    engine: 'xfrpc-netd',            // 'xfrpc-netd' | 'node-relay'
    udp_mode: 'socks5-udp',          // 'socks5-udp' | 'udp-over-tcp' | 'block-udp'
    dns_disguise: 'xfrpc-private-dns',
    dns_custom_servers: '',          // e.g. https://dns.private.example/dns-query or 203.0.113.53:853#dns.private.example
    dns_custom_ca_file: '',          // optional absolute PEM path for private CA verification
    dns_split_rules: '',
    egress: 'prefer_v4',             // 'v4' | 'v6' | 'prefer_v4' | 'prefer_v6'
    tcp2udp_enable: true
};

export function normalizeNetworkConfig(raw = {}) {
    const engine = raw?.engine === 'node-relay' ? 'node-relay' : 'xfrpc-netd';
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

export function detectNetdAvailability() {
    const hasBin = fs.existsSync(NETD_BIN);
    const hasDoh = fs.existsSync(NEXUS_DOH_BIN);
    const plugins = CORE_PLUGIN_NAMES.map((name) => ({
        name,
        present: fs.existsSync(path.join(NETD_PLUGINS_DIR, name))
    }));
    const available = process.platform === 'darwin' && hasBin && plugins.every((p) => p.present);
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
        ? path.join(os.homedir(), 'Library', 'Caches', 'CamoufoxStudio')
        : ensureStateDirectory();
    const runtimeRoot = path.join(runtimeBase, 'netd-runtime');
    ensurePrivateDirectory(runtimeBase, { requireOwner: true });
    ensurePrivateDirectory(runtimeRoot, { requireOwner: true });
    return runtimeRoot;
}

let cachedPrivateDnsIdentity = null;
const PRIVATE_DNS_IDENTITY_MEM_TTL_MS = 10 * 60 * 1000;

/**
 * Generates (and caches) a private self-signed TLS identity (EC P-256, 365 days, SAN=localhost/127.0.0.1,
 * CA:TRUE + serverAuth) trusted by Apple Security.framework, OpenSSL, and Go crypto/tls.
 */
function ensurePrivateDnsIdentity(runtimeRoot = getRuntimeRootDir()) {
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

    let needsGenerate = true;
    if (fs.existsSync(identityPath) && fs.existsSync(caPath)) {
        try {
            const st = fs.statSync(identityPath);
            const ageDays = (Date.now() - st.mtimeMs) / (24 * 3600 * 1000);
            const rawIdentity = fs.readFileSync(identityPath, 'utf8');
            const rawCa = fs.readFileSync(caPath, 'utf8');
            if (
                ageDays < 300
                && rawIdentity.includes('-----BEGIN CERTIFICATE-----')
                && rawIdentity.includes('-----BEGIN PRIVATE KEY-----')
            ) {
                const x509 = new crypto.X509Certificate(rawCa);
                const validToMs = Date.parse(x509.validTo);
                const pkDer = crypto.createPrivateKey(rawIdentity).export({ type: 'pkcs8', format: 'der' });
                // Standard RFC 5480 namedCurve P-256 PKCS#8 DER is ~138B; LibreSSL explicit EC domain
                // parameters (~381B) fail Go crypto/x509 ParsePKCS8PrivateKey in nexus-doh.
                if (
                    Number.isFinite(validToMs)
                    && validToMs > Date.now() + 7 * 24 * 3600 * 1000
                    && pkDer.length > 0
                    && pkDer.length <= 180
                ) {
                    needsGenerate = false;
                }
            }
        } catch {
            needsGenerate = true;
        }
    }

    if (needsGenerate) {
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
            writePrivateFile(caPath, certPem);
            writePrivateFile(identityPath, certPem + keyPem);
        } finally {
            try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }
        }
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

/**
 * Dial a remote host:port through an upstream SOCKS5 or HTTP/HTTPS proxy (used to tunnel
 * nexus-doh encrypted DNS queries through the profile's own proxy exit with zero ISP DNS leak).
 */
async function dialTargetThroughProxy(proxy, resolvedProxyHost, targetHost, targetPort, timeoutMs = 8000) {
    const kind = String(proxy.kind || 'socks5').toLowerCase();
    const host = resolvedProxyHost || proxy.host;
    const port = Number(proxy.port);

    if (kind === 'socks5') {
        const sock = net.createConnection({ host, port, noDelay: true });
        await new Promise((resolve, reject) => {
            const t = setTimeout(() => {
                sock.destroy();
                reject(new Error('SOCKS5 upstream dial timeout'));
            }, timeoutMs);
            sock.once('connect', () => { clearTimeout(t); resolve(); });
            sock.once('error', (err) => { clearTimeout(t); reject(err); });
        });
        try {
            const hasAuth = Boolean(proxy.username || proxy.password);
            sock.write(hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
            const greet = await readExact(sock, 2, timeoutMs);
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
                const authRep = await readExact(sock, 2, timeoutMs);
                if (authRep[1] !== 0x00) throw new Error('Upstream SOCKS5 auth failed');
            }

            const ipVer = net.isIP(targetHost);
            let addrBuf;
            if (ipVer === 4) {
                addrBuf = Buffer.from([0x01, ...targetHost.split('.').map(Number)]);
            } else if (ipVer === 6) {
                const hostBuf = Buffer.from(targetHost, 'utf8');
                addrBuf = Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf]);
            } else {
                const hostBuf = Buffer.from(targetHost, 'utf8');
                addrBuf = Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf]);
            }
            const portBuf = Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff]);
            sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrBuf, portBuf]));

            const repHead = await readExact(sock, 4, timeoutMs);
            if (repHead[0] !== 0x05 || repHead[1] !== 0x00) {
                throw new Error(`Upstream SOCKS5 CONNECT failed (${repHead[1]})`);
            }
            if (repHead[3] === 0x01) {
                await readExact(sock, 6, timeoutMs);
            } else if (repHead[3] === 0x04) {
                await readExact(sock, 18, timeoutMs);
            } else if (repHead[3] === 0x03) {
                const ln = (await readExact(sock, 1, timeoutMs))[0];
                await readExact(sock, ln + 2, timeoutMs);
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
        }, timeoutMs);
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
            }, timeoutMs);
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
        stderrTail = (stderrTail + d.toString('utf8')).slice(-512);
    });

    const payload = JSON.stringify({
        identity: identityPath,
        port: 0,
        upstreams
    }) + '\n';

    const boundPort = await new Promise((resolve, reject) => {
        let out = '';
        let settled = false;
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
            finish(new Error(`nexus-doh startup timeout${stderrTail ? `: ${stderrTail.trim()}` : ''}`));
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
                        finish(new Error(`nexus-doh returned invalid port payload: ${line}`));
                    }
                } catch (err) {
                    finish(new Error(`nexus-doh returned unreadable handshake: ${line}`));
                }
            }
        };
        const onExit = (code) => {
            finish(new Error(`nexus-doh exited (${code})${stderrTail ? `: ${stderrTail.trim()}` : ''}`));
        };
        const onErr = (err) => finish(err);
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

    const close = () => {
        try { child.stdin.end(); } catch { /* ignore */ }
        try { child.kill('SIGTERM'); } catch { /* ignore */ }
        setTimeout(() => {
            try {
                if (child.exitCode === null && !child.killed) child.kill('SIGKILL');
            } catch { /* ignore */ }
        }, 1200).unref?.();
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

function canPassProxyDirectlyToNetdRouter(proxy, blockUdp) {
    if (!proxy || blockUdp) return false;
    const kind = String(proxy.kind || 'socks5').toLowerCase();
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
    const ipVer = net.isIP(host);
    let addrPart;
    if (ipVer === 4) {
        addrPart = Buffer.from([0x01, ...host.split('.').map(Number)]);
    } else if (ipVer === 6) {
        const groups = host.split(':');
        const full = [];
        const emptyIdx = groups.indexOf('');
        if (emptyIdx !== -1) {
            const left = groups.slice(0, emptyIdx).filter(Boolean);
            const right = groups.slice(emptyIdx + 1).filter(Boolean);
            const fill = Math.max(0, 8 - left.length - right.length);
            full.push(...left, ...Array(fill).fill('0'), ...right);
        } else {
            full.push(...groups);
        }
        const raw = Buffer.alloc(16);
        for (let i = 0; i < 8; i++) {
            raw.writeUInt16BE(parseInt(full[i] || '0', 16) || 0, i * 2);
        }
        addrPart = Buffer.concat([Buffer.from([0x04]), raw]);
    } else {
        const hBuf = Buffer.from(String(host), 'utf8');
        addrPart = Buffer.concat([Buffer.from([0x03, hBuf.length]), hBuf]);
    }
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

async function startTcp2UdpBridge(socksHost, socksPort) {
    const activeSockets = new Set();
    const server = net.createServer((client) => {
        activeSockets.add(client);
        let closed = false;
        let upAssoc = null;
        const cleanup = () => {
            if (closed) return;
            closed = true;
            activeSockets.delete(client);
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
                    const up = net.createConnection({ host: socksHost, port: socksPort });
                    up.once('connect', () => {
                        up.write(Buffer.from([0x05, 0x01, 0x00]));
                    });
                    await readExact(up, 2);
                    const hostPart = net.isIP(dst.host) === 4
                        ? Buffer.from([0x01, ...dst.host.split('.').map(Number)])
                        : Buffer.concat([Buffer.from([0x03, Buffer.byteLength(dst.host)]), Buffer.from(dst.host, 'utf8')]);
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
                client.write(buildSocks5Reply(0x00));
                upAssoc.ctrl.on('close', cleanup);
                upAssoc.ctrl.on('error', cleanup);

                upAssoc.udp.on('message', (msg) => {
                    if (closed) return;
                    const decoded = decodeSocks5UdpPacket(msg);
                    if (!decoded) return;
                    if (cmd === 0xf1) {
                        const frame = Buffer.alloc(2 + decoded.payload.length);
                        frame.writeUInt16BE(decoded.payload.length, 0);
                        decoded.payload.copy(frame, 2);
                        client.write(frame);
                    } else {
                        const s5 = encodeSocks5UdpPacket(decoded.host, decoded.port, decoded.payload);
                        const frame = Buffer.alloc(2 + s5.length);
                        frame.writeUInt16BE(s5.length, 0);
                        s5.copy(frame, 2);
                        client.write(frame);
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
                        if (cmd === 0xf1) {
                            const pkt = encodeSocks5UdpPacket(dst.host, dst.port, body);
                            upAssoc.udp.send(pkt, upAssoc.relayPort, upAssoc.relayHost);
                        } else {
                            upAssoc.udp.send(body, upAssoc.relayPort, upAssoc.relayHost);
                        }
                    }
                };
                flushFrames();
                client.on('data', (chunk) => {
                    if (rxBuf.length + chunk.length > 262144) {
                        cleanup();
                        client.destroy();
                        return;
                    }
                    rxBuf = Buffer.concat([rxBuf, chunk]);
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

async function startCustomCaDohBridge({ identityPath, customCaFile, endpoints, proxy, resolvedProxyHost }) {
    const identityPem = fs.readFileSync(identityPath, 'utf8');
    const customCaPem = customCaFile && fs.existsSync(customCaFile)
        ? fs.readFileSync(customCaFile, 'utf8')
        : undefined;
    const tunnels = [];
    const targets = [];

    try {
        for (const ep of endpoints) {
            if (ep.kind !== 'doh') continue;
            if (proxy) {
                const tunnel = await startProxyUplinkTunnel(proxy, resolvedProxyHost, ep.host, ep.port);
                tunnels.push(tunnel);
                targets.push({ ep, connectHost: '127.0.0.1', connectPort: tunnel.port });
            } else {
                const ip = net.isIP(ep.host) ? ep.host : await resolveProxyBootstrapIp(ep.host);
                targets.push({ ep, connectHost: ip, connectPort: ep.port });
            }
        }
        if (targets.length === 0) throw new Error('No HTTPS DoH endpoints for Node DoH bridge');

        const queryOne = (t, wire) => new Promise((resolve, reject) => {
            const u = new URL(t.ep.url);
            const isIpSni = net.isIP(t.ep.sni) !== 0;
            const req = https.request({
                host: t.connectHost,
                port: t.connectPort,
                path: `${u.pathname}${u.search || ''}`,
                method: 'POST',
                servername: isIpSni ? undefined : t.ep.sni,
                checkServerIdentity: (_host, cert) => tls.checkServerIdentity(t.ep.sni, cert),
                ...(customCaPem ? { ca: customCaPem } : {}),
                rejectUnauthorized: true,
                timeout: 5500,
                headers: {
                    'Host': u.host,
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
                        reject(new Error(`Custom DoH HTTP ${res.statusCode}`));
                        return;
                    }
                    resolve(Buffer.concat(chunks));
                });
            });
            req.on('timeout', () => req.destroy(new Error('Custom DoH query timeout')));
            req.on('error', reject);
            req.end(wire);
        });

        const queryAny = async (wire) => {
            let lastErr = null;
            for (const t of targets) {
                try {
                    return await queryOne(t, wire);
                } catch (err) {
                    lastErr = err;
                }
            }
            throw lastErr || new Error('All custom DoH upstreams failed');
        };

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
                if (buf.length + chunk.length > 131072) { cleanup(); return; }
                buf = Buffer.concat([buf, chunk]);
                while (buf.length >= 2) {
                    const msgLen = buf.readUInt16BE(0);
                    if (msgLen < 12 || msgLen > 65535) { cleanup(); return; }
                    if (buf.length < 2 + msgLen) break;
                    const wire = Buffer.from(buf.subarray(2, 2 + msgLen));
                    buf = buf.subarray(2 + msgLen);
                    queryAny(wire)
                        .then((reply) => {
                            if (closed || sock.destroyed) return;
                            const hdr = Buffer.allocUnsafe(2);
                            hdr.writeUInt16BE(reply.length, 0);
                            sock.write(Buffer.concat([hdr, reply]));
                        })
                        .catch(() => {
                            if (closed || sock.destroyed) return;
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
            port: server.address().port,
            close: () => {
                for (const s of activeSockets) {
                    try { s.destroy(); } catch { /* ignore */ }
                }
                activeSockets.clear();
                try { server.close(); } catch { /* ignore */ }
                for (const t of tunnels) {
                    try { t.close(); } catch { /* ignore */ }
                }
            }
        };
    } catch (err) {
        for (const t of tunnels) {
            try { t.close(); } catch { /* ignore */ }
        }
        throw err;
    }
}

async function startProxyTunnelledNodeDnsFallback({
    identityPath,
    caPath,
    customCaFile,
    endpoints,
    proxy,
    resolvedProxyHost
}) {
    if (!proxy) {
        throw new Error('Proxy-tunnelled Node DNS fallback requires an active upstream proxy');
    }
    const dohOnly = endpoints.filter((e) => e.kind === 'doh');
    const dotOnly = endpoints.filter((e) => e.kind === 'dot');

    // Verify at least one upstream encrypted DNS endpoint is reachable through the proxy tunnel
    // so a dead/broken proxy fails closed immediately rather than binding an inert loopback stub.
    let reachableCount = 0;
    let lastDialErr = null;
    for (const ep of endpoints) {
        try {
            const probeSock = await dialTargetThroughProxy(proxy, resolvedProxyHost, ep.host, ep.port, 4500);
            try { probeSock.destroy(); } catch { /* ignore */ }
            reachableCount += 1;
            break;
        } catch (err) {
            lastDialErr = err;
        }
    }
    if (reachableCount === 0) {
        throw new Error(`Proxy tunnel dial to encrypted DNS upstream failed (${lastDialErr?.message || 'unreachable'})`);
    }

    if (dohOnly.length > 0) {
        const bridge = await startCustomCaDohBridge({
            identityPath,
            customCaFile,
            endpoints: dohOnly,
            proxy,
            resolvedProxyHost
        });
        return {
            dohPort: null,
            dohUrl: null,
            dohPid: null,
            dotBridgePort: bridge.port,
            caPath,
            identityPath,
            serversSummary: dohOnly.map((e) => e.url).join(','),
            tunnelledViaProxy: true,
            fallbackBridge: 'node-doh-tunnel',
            close: bridge.close
        };
    }

    if (dotOnly.length > 0) {
        const tunnels = [];
        try {
            const dotSpecs = [];
            for (const ep of dotOnly) {
                const t = await startProxyUplinkTunnel(proxy, resolvedProxyHost, ep.host, ep.port);
                tunnels.push(t);
                dotSpecs.push(`127.0.0.1:${t.port}#${ep.sni}`);
            }
            const hasCustomCa = Boolean(customCaFile && fs.existsSync(customCaFile));
            return {
                dohPort: null,
                dohUrl: null,
                dohPid: null,
                dotBridgePort: null,
                directDotServers: dotSpecs.join(','),
                caPath: hasCustomCa ? customCaFile : null,
                identityPath,
                serversSummary: dotOnly.map((e) => e.netdSpec).join(','),
                tunnelledViaProxy: true,
                fallbackBridge: 'node-dot-tunnel',
                close: () => {
                    for (const t of tunnels) {
                        try { t.close(); } catch { /* ignore */ }
                    }
                }
            };
        } catch (err) {
            for (const t of tunnels) {
                try { t.close(); } catch { /* ignore */ }
            }
            throw err;
        }
    }

    throw new Error('No proxy-tunnelled DoH or DoT endpoints available for Node DNS fallback');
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
 * Builds and starts the per-profile private encrypted DNS stack powered by xfrpc-ios `nexus-doh`,
 * tunneling encrypted DoH/DoT queries strictly through the profile's own proxy exit.
 */
async function startPrivateEncryptedDnsStack({
    dohBin,
    runtimeRoot,
    proxy,
    resolvedProxyHost,
    cfg,
    disableNodeDnsFallback = false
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

    // macOS Go crypto/x509 ignores SSL_CERT_FILE; when a private custom CA is supplied:
    // - Custom DoT endpoints tunnel straight into libnetd_dot + libnetd_tls `private_dns.ca=...`
    // - Custom HTTPS DoH endpoints verify against `customCaFile` directly via Node TLS
    if (hasCustomCa && customSpec) {
        return await startProxyTunnelledNodeDnsFallback({
            identityPath,
            caPath,
            customCaFile: cfg.dns_custom_ca_file,
            endpoints,
            proxy,
            resolvedProxyHost
        });
    }

    if (!dohBin || !fs.existsSync(dohBin)) {
        if (proxy && !disableNodeDnsFallback) {
            return await startProxyTunnelledNodeDnsFallback({
                identityPath,
                caPath,
                customCaFile: cfg.dns_custom_ca_file,
                endpoints,
                proxy,
                resolvedProxyHost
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

        const cleanup = () => {
            try { dotBridge.close(); } catch { /* ignore */ }
            try { doh.close(); } catch { /* ignore */ }
            for (const t of tunnels) {
                try { t.close(); } catch { /* ignore */ }
            }
        };

        return {
            dohPort: doh.port,
            dohUrl: doh.url,
            dohPid: doh.pid,
            dotBridgePort: dotBridge.port,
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

/**
 * Start a per-profile network engine:
 * - Primary: xfrpc-ios native `netd` (tls + dot + router + fwd_local) + `nexus-doh` private encrypted DNS
 *   (tunnelled through the profile's own proxy exit so there is ZERO local ISP DNS leak and ZERO geo mismatch)
 *   + 0xF1/0xF2 TCP<->UDP bridge.
 * - Automatic fallback: pure Node.js `proxy-relay.mjs` + `nexus-doh` if `netd` is unavailable or fails to boot.
 */
export async function startProfileNetworkEngine(profileId, proxy, rawNetConfig = {}, _internalOpts = {}) {
    const cfg = normalizeNetworkConfig(rawNetConfig);
    const netdInfo = detectNetdAvailability();

    const hasProxy = Boolean(proxy && proxy.host && proxy.port && proxy.kind !== 'wireguard');
    // Never wrap direct no-proxy sessions in a loopback SOCKS5 proxy (which triggers proxy-only ICE suppression)
    if (!hasProxy) return null;

    const blockUdp = cfg.udp_mode === 'block-udp';
    const resolvedProxyHost = await resolveProxyBootstrapIp(proxy.host);
    const runtimeRoot = getRuntimeRootDir();
    const { bin: netdExec, dohBin: dohExec, pluginsDir: execPluginsDir } = resolveExecutableNetdPaths();
    const effectiveDohExec = _internalOpts && Object.prototype.hasOwnProperty.call(_internalOpts, 'dohBin')
        ? _internalOpts.dohBin
        : dohExec;

    // 1. Start our own xfrpc-ios `nexus-doh` private encrypted DNS engine (tunnelled via profile proxy).
    // Fail-closed: when dns_disguise !== 'remote-proxy' on a proxied profile, we allow fallback ONLY
    // to a proxy-tunnelled (127.0.0.1:<tunnelPort>) Node DoH/DoT bridge, NEVER to direct WAN DoT or
    // silent unencrypted remote DNS.
    let privateDns = null;
    if (cfg.dns_disguise !== 'remote-proxy') {
        try {
            privateDns = await startPrivateEncryptedDnsStack({
                dohBin: effectiveDohExec,
                runtimeRoot,
                proxy,
                resolvedProxyHost,
                cfg,
                disableNodeDnsFallback: Boolean(_internalOpts?.disableNodeDnsFallback)
            });
        } catch (err) {
            throw new Error(
                `[netd-bridge] Fail-closed: encrypted DNS tunnel over proxy failed (${err?.message || err}); refusing to fall back to direct public DoT or unencrypted DNS.`
            );
        }
        if (!privateDns || !privateDns.tunnelledViaProxy) {
            try { privateDns?.close(); } catch { /* ignore */ }
            throw new Error('[netd-bridge] Fail-closed: encrypted DNS stack did not establish a proxy-tunnelled upstream.');
        }
    }

    // 2. Launch native xfrpc-ios `netd` engine when enabled & available
    if (cfg.engine === 'xfrpc-netd' && netdInfo.available) {
        let innerRelay = null;
        let netdChild = null;
        let tcp2udp = null;
        try {
            const proxyPort = await reserveLoopbackPort();
            const dnsPort = privateDns ? await reserveLoopbackPort() : null;

            const safeId = String(profileId || 'default').replace(/[^a-zA-Z0-9._-]/g, '_');
            const profRunDir = path.join(runtimeRoot, safeId);
            ensurePrivateDirectory(profRunDir, { requireOwner: true });

            // Determine upstream router target for libnetd_router
            let upstreamUri;
            let effectiveKind = String(proxy.kind || 'socks5').toLowerCase();
            if (canPassProxyDirectlyToNetdRouter(proxy, blockUdp)) {
                const authPrefix = (proxy.username || proxy.password)
                    ? `${proxy.username || ''}:${proxy.password || ''}@`
                    : '';
                const targetHost = resolvedProxyHost.includes(':') ? `[${resolvedProxyHost}]` : resolvedProxyHost;
                upstreamUri = `${effectiveKind}://${authPrefix}${targetHost}:${proxy.port}`;
            } else {
                innerRelay = await startLocalProxyRelay(proxy, { blockUdp });
                if (!innerRelay) {
                    throw new Error('Failed to start inner proxy relay for netd');
                }
                effectiveKind = innerRelay.kind;
                upstreamUri = `${effectiveKind}://${innerRelay.host}:${innerRelay.port}`;
            }

            // Configure libnetd_tls (+ libnetd_dot ONLY when proxy-tunnelled privateDns is active).
            // Never load libnetd_dot with public WAN IPs (1.1.1.1:853 / 8.8.8.8:853) on a proxied profile!
            const tlsCfgParts = ['backend=auto'];
            let dotServers = null;
            let dotTlsProfile = '';
            if (privateDns) {
                dotServers = privateDns.directDotServers || `127.0.0.1:${privateDns.dotBridgePort}#localhost`;
                assertLoopbackOnlyDotServers(dotServers);
                if (privateDns.caPath) {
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

            const pluginLines = [
                `plugin = tls|${path.join(execPluginsDir, 'libnetd_tls.dylib')}||${tlsCfgParts.join(';')}`
            ];
            if (privateDns && dnsPort) {
                pluginLines.push(
                    `plugin = dot|${path.join(execPluginsDir, 'libnetd_dot.dylib')}||servers=${dotServers}${dotTlsProfile};listen=127.0.0.1:${dnsPort};timeout_ms=6000;fallback_plain=0;min_ttl=5;max_ttl=300${splitPart}`
                );
            }
            pluginLines.push(
                `plugin = router|${path.join(execPluginsDir, 'libnetd_router.dylib')}||default=proxy;upstream=${upstreamUri}`,
                `plugin = fwd_local|${path.join(execPluginsDir, 'libnetd_fwd_local.dylib')}||listen=127.0.0.1:${proxyPort};mode=mixed;workers=1;socks5_local_dns=${useSocks5LocalDns ? 1 : 0}`
            );

            const iniPath = path.join(profRunDir, 'netd.ini');
            const iniContent = [
                '[common]',
                'server_addr = none',
                'log_level = warn',
                '',
                '[plugins]',
                'async_load = false',
                ...pluginLines,
                ''
            ].join('\n');
            writePrivateFile(iniPath, iniContent);

            const netdEnv = {
                ...process.env,
                NETD_EGRESS: cfg.egress
            };
            if (privateDns && dnsPort) {
                netdEnv.NETD_DNS = `127.0.0.1:${dnsPort}`;
            } else {
                delete netdEnv.NETD_DNS;
            }
            netdChild = spawn(netdExec, ['-f', '-c', iniPath], {
                cwd: path.dirname(netdExec),
                env: netdEnv,
                stdio: ['ignore', 'pipe', 'pipe']
            });

            let netdStderr = '';
            netdChild.stderr.on('data', (d) => {
                netdStderr = (netdStderr + d.toString('utf8')).slice(-512);
            });
            netdChild.stdout.on('data', () => {});

            let exitedEarly = false;
            netdChild.once('exit', () => { exitedEarly = true; });

            await waitForTcpReady('127.0.0.1', proxyPort, 4500, () => !exitedEarly && netdChild.exitCode === null);
            if (exitedEarly || netdChild.exitCode !== null) {
                throw new Error(`netd exited early${netdStderr ? `: ${netdStderr.trim()}` : ''}`);
            }

            if (cfg.tcp2udp_enable && !blockUdp && effectiveKind === 'socks5') {
                try {
                    tcp2udp = await startTcp2UdpBridge('127.0.0.1', proxyPort);
                } catch {
                    tcp2udp = null;
                }
            }

            const closeAll = () => {
                try { tcp2udp?.close(); } catch { /* ignore */ }
                if (netdChild) {
                    try { netdChild.kill('SIGTERM'); } catch { /* ignore */ }
                    const childRef = netdChild;
                    setTimeout(() => {
                        try {
                            if (childRef.exitCode === null && !childRef.killed) childRef.kill('SIGKILL');
                        } catch { /* ignore */ }
                    }, 1200).unref?.();
                }
                try { innerRelay?.close(); } catch { /* ignore */ }
                try { privateDns?.close(); } catch { /* ignore */ }
                try { fs.rmSync(iniPath, { force: true }); } catch { /* ignore */ }
            };

            return {
                engine: 'xfrpc-netd',
                host: '127.0.0.1',
                port: proxyPort,
                kind: effectiveKind === 'http' ? 'http' : 'socks5',
                dnsStubPort: dnsPort,
                dohPort: privateDns?.dohPort || null,
                dohUrl: privateDns?.dohUrl || null,
                dnsCaPath: privateDns?.caPath || null,
                dnsDisguise: cfg.dns_disguise,
                dnsServers: privateDns ? privateDns.serversSummary : null,
                dnsMode: privateDns
                    ? (useSocks5LocalDns ? 'xfrpc-private-doh+dot-local' : 'xfrpc-private-doh+dot')
                    : 'remote-proxy',
                udpMode: cfg.udp_mode,
                udpSupported: effectiveKind === 'socks5' && !blockUdp,
                tcp2udpPort: tcp2udp?.port || null,
                upstreamMode: innerRelay ? `${proxy.kind || 'socks5'}-via-relay` : String(proxy.kind || 'socks5'),
                pid: netdChild.pid || null,
                dohPid: privateDns?.dohPid || null,
                close: closeAll
            };
        } catch (err) {
            if (String(err?.message || '').includes('Fail-closed:')) {
                try { tcp2udp?.close(); } catch { /* ignore */ }
                try { netdChild?.kill('SIGKILL'); } catch { /* ignore */ }
                try { innerRelay?.close(); } catch { /* ignore */ }
                try { privateDns?.close(); } catch { /* ignore */ }
                throw err;
            }
            console.warn(`[netd-bridge] Native netd boot failed (${err?.message || err}); falling back to node-relay.`);
            try { tcp2udp?.close(); } catch { /* ignore */ }
            try { netdChild?.kill('SIGKILL'); } catch { /* ignore */ }
            try { innerRelay?.close(); } catch { /* ignore */ }
        }
    }

    // 3. Fallback: pure Node.js SOCKS5/HTTP relay (+ private nexus-doh if started)
    const fallback = await startLocalProxyRelay(proxy, { blockUdp });
    if (!fallback) {
        try { privateDns?.close(); } catch { /* ignore */ }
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

    return {
        engine: 'node-relay',
        host: fallback.host,
        port: fallback.port,
        kind: fallback.kind,
        dnsStubPort: null,
        dohPort: privateDns?.dohPort || null,
        dohUrl: privateDns?.dohUrl || null,
        dnsCaPath: privateDns?.caPath || null,
        dnsDisguise: cfg.dns_disguise,
        dnsServers: privateDns?.serversSummary || null,
        dnsMode: privateDns ? 'xfrpc-private-doh' : 'remote-proxy',
        udpMode: cfg.udp_mode,
        udpSupported: Boolean(fallback.udpSupported) && cfg.udp_mode !== 'block-udp',
        tcp2udpPort: tcp2udp?.port || null,
        upstreamMode: String(proxy.kind || 'socks5'),
        pid: null,
        dohPid: privateDns?.dohPid || null,
        close: () => {
            try { tcp2udp?.close(); } catch { /* ignore */ }
            try { fallback.close(); } catch { /* ignore */ }
            try { privateDns?.close(); } catch { /* ignore */ }
        }
    };
}
