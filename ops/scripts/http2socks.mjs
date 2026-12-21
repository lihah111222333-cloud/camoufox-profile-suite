/**
 * http2socks.mjs —— 把「HTTP 代理」转成「走我们隧道的 SOCKS5 上游」
 *
 * 用途：iOS 的 Wi-Fi 设置里只支持 HTTP 代理，不支持 SOCKS5。
 *   iPhone 扫码验证需要「和指纹浏览器同一个出口 IP」，所以给 iPhone 一个
 *   本地 HTTP 代理，背后接到 relay 上的越南隧道。
 *
 * 用法：
 *   node ops/scripts/http2socks.mjs --group vn-a07 --port 8888
 * 然后在 iPhone 上：Wi-Fi → 配置代理 → 手动 → 服务器 <Mac LAN IP> 端口 8888
 *
 * 只监听 0.0.0.0 是必须的（iPhone 要从局域网连进来），所以务必只在可信局域网使用。
 */
import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SocksClient } from 'socks';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

const __filename = fileURLToPath(import.meta.url);
const HERE = path.dirname(__filename);
const ROOT = path.resolve(HERE, '..', '..');

function arg(name, dflt = null) {
    const i = process.argv.indexOf('--' + name);
    return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
}

function hasFlag(name) {
    return process.argv.includes('--' + name);
}

/**
 * 解析 socks5 / socks5h 代理 URL：
 * - 自动对 URL 编码的用户名/密码执行 decodeURIComponent（兼容 DataImpulse `cr.VN;sessttl.600` 编码为 `%3B`、密码含 `%40` 等）；
 * - 兼容无鉴权本地 SOCKS5（如 `socks5h://127.0.0.1:50908`）与 IPv6 字面量主机。
 */
export function parseSocksUpstreamUrl(raw) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) return null;
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        return null;
    }
    const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
    if (scheme !== 'socks5' && scheme !== 'socks5h') return null;
    const host = String(parsed.hostname || '').replace(/^\[|\]$/g, '');
    const uport = parsed.port ? Number(parsed.port) : 1080;
    if (!host || !Number.isInteger(uport) || uport < 1 || uport > 65535) return null;
    let user = '';
    let pass = '';
    try {
        user = parsed.username ? decodeURIComponent(parsed.username) : '';
    } catch {
        user = parsed.username || '';
    }
    try {
        pass = parsed.password ? decodeURIComponent(parsed.password) : '';
    } catch {
        pass = parsed.password || '';
    }
    const out = { host, port: uport, type: 5 };
    if (user || pass) {
        out.userId = user;
        out.password = pass;
    }
    return out;
}

export const parseSocksUpstream = parseSocksUpstreamUrl;

const _ipv4DnsCache = new Map();
const IPV4_CACHE_TTL_MS = 60_000;

/**
 * 在启用 ipv4Only 时将目标域名解析为 IPv4 A 记录（优先 Cloudflare/Google DoH JSON，回退系统 resolve4），
 * 以 ATYP=0x01（IPv4 字面量）向双栈 SOCKS5 上游发起连接，确保 API 出站与浏览器 xfrpc-netd (`egress: 'v4'`) 走完全一致的 IPv4 出口，
 * 避免双栈住宅代理（如 DataImpulse）在域名直传时分流到高风控 IPv6 出口。
 */
export async function resolveDestinationForSocks(dest, { ipv4Only = false, resolver4 = null } = {}) {
    if (!dest || !dest.host || !ipv4Only) return dest;
    const cleanHost = String(dest.host).replace(/^\[|\]$/g, '').trim();
    if (!cleanHost || net.isIP(cleanHost) === 4 || isPrivateHost(cleanHost)) {
        return { host: cleanHost, port: dest.port };
    }
    if (net.isIP(cleanHost) === 6) {
        return dest;
    }
    const now = Date.now();
    const cached = _ipv4DnsCache.get(cleanHost.toLowerCase());
    if (cached && cached.expiresAt > now) {
        return { host: cached.ip, port: dest.port };
    }
    let resolvedIp = null;
    if (typeof resolver4 === 'function') {
        const list = await resolver4(cleanHost);
        if (Array.isArray(list) && list[0] && net.isIP(list[0]) === 4) {
            resolvedIp = list[0];
        }
    } else {
        for (const dohUrl of [
            `https://1.1.1.1/dns-query?name=${encodeURIComponent(cleanHost)}&type=A`,
            `https://dns.google/resolve?name=${encodeURIComponent(cleanHost)}&type=A`
        ]) {
            try {
                const res = await fetch(dohUrl, {
                    headers: { accept: 'application/dns-json' },
                    signal: AbortSignal.timeout(3500)
                });
                if (res.ok) {
                    const data = await res.json();
                    const ans = Array.isArray(data?.Answer)
                        ? data.Answer.find((a) => a && Number(a.type) === 1 && net.isIP(String(a.data || '').trim()) === 4)
                        : null;
                    if (ans) {
                        resolvedIp = String(ans.data).trim();
                        break;
                    }
                }
            } catch {
                /* try next resolver */
            }
        }
        if (!resolvedIp) {
            try {
                const addrs = await dns.promises.resolve4(cleanHost);
                if (Array.isArray(addrs) && addrs[0] && net.isIP(addrs[0]) === 4) {
                    resolvedIp = addrs[0];
                }
            } catch {
                /* fallback to hostname ATYP=0x03 if local A resolution unavailable */
            }
        }
    }
    if (resolvedIp) {
        _ipv4DnsCache.set(cleanHost.toLowerCase(), { ip: resolvedIp, expiresAt: now + IPV4_CACHE_TTL_MS });
        return { host: resolvedIp, port: dest.port };
    }
    return dest;
}

/**
 * 局域网/回环地址必须直连，不能丢进隧道（除非启用了 --block-private fail-closed 模式）。
 */
export function isPrivateHost(host) {
    const h = String(host || '').toLowerCase().replace(/^\[|\]$/g, '');
    if (!h) return false;
    if (h === 'localhost' || h === '::1') return true;
    if (/^127\./.test(h)) return true;
    if (/^10\./.test(h)) return true;
    if (/^192\.168\./.test(h)) return true;
    if (/^172\.(1[6-9]|2[0-9]|3[01])\./.test(h)) return true;
    if (/^169\.254\./.test(h)) return true;
    return false;
}

function parseConnectTarget(rawReqUrl) {
    const s = String(rawReqUrl || '').trim();
    if (s.startsWith('[')) {
        const closeIdx = s.indexOf(']');
        if (closeIdx > 0) {
            const host = s.slice(1, closeIdx);
            const rest = s.slice(closeIdx + 1);
            const port = rest.startsWith(':') ? Number(rest.slice(1) || 443) : 443;
            return { host, port };
        }
    }
    const lastColon = s.lastIndexOf(':');
    if (lastColon > 0) {
        return { host: s.slice(0, lastColon), port: Number(s.slice(lastColon + 1) || 443) };
    }
    return { host: s, port: 443 };
}

export function createHttpToSocksServer({ upstream, ipv4Only = false, blockPrivate = false, log = () => {} }) {
    const server = http.createServer((req, res) => {
        let url;
        try { url = new URL(req.url); } catch { res.writeHead(400); res.end('bad url'); return; }
        const dest = { host: url.hostname, port: Number(url.port || 80) };
        if (isPrivateHost(dest.host)) {
            if (blockPrivate) {
                try { res.writeHead(403); res.end('private target blocked'); } catch { /* ignore */ }
                return;
            }
            const socket = net.connect({ host: dest.host, port: dest.port }, () => {
                const head = [`${req.method} ${url.pathname}${url.search} HTTP/1.1`];
                for (const [k, v] of Object.entries(req.headers)) {
                    if (/^proxy-/i.test(k)) continue;
                    if (/^connection$/i.test(k)) continue;
                    head.push(`${k}: ${Array.isArray(v) ? v.join(', ') : v}`);
                }
                head.push('Connection: close', '', '');
                socket.write(head.join('\r\n'));
                req.pipe(socket);
                socket.pipe(res);
                log('HTTP(直连)', req.method, dest.host + (url.port ? ':' + url.port : ''));
            });
            socket.on('error', () => { try { res.writeHead(502); res.end(); } catch { /* ignore */ } });
            return;
        }
        resolveDestinationForSocks(dest, { ipv4Only })
            .then((effectiveDest) =>
                SocksClient.createConnection({ proxy: upstream, command: 'connect', destination: effectiveDest, timeout: 20000 })
            )
            .then(({ socket }) => {
                const head = [`${req.method} ${url.pathname}${url.search} HTTP/1.1`];
                for (const [k, v] of Object.entries(req.headers)) {
                    if (/^proxy-/i.test(k)) continue;
                    if (/^connection$/i.test(k)) continue;
                    head.push(`${k}: ${Array.isArray(v) ? v.join(', ') : v}`);
                }
                head.push('Connection: close', '', '');
                socket.write(head.join('\r\n'));
                req.pipe(socket);
                socket.pipe(res);
                socket.on('error', () => { try { res.end(); } catch { /* ignore */ } });
                log('HTTP', req.method, url.hostname + (url.port ? ':' + url.port : ''));
            })
            .catch((e) => {
                log('HTTP 转发失败', url.hostname, e.message);
                try { res.writeHead(502); res.end(); } catch { /* ignore */ }
            });
    });

    server.on('connect', (req, clientSocket, head) => {
        const dest = parseConnectTarget(req.url);
        const h = dest.host;
        clientSocket.on('error', () => { /* iPhone 断连很常见，忽略 */ });

        if (isPrivateHost(dest.host)) {
            if (blockPrivate) {
                try { clientSocket.end('HTTP/1.1 403 Forbidden\r\n\r\n'); } catch { /* ignore */ }
                return;
            }
            const socket = net.connect({ host: dest.host, port: dest.port }, () => {
                clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
                if (head && head.length) socket.write(head);
                socket.pipe(clientSocket);
                clientSocket.pipe(socket);
                log('CONNECT(直连)', dest.host + ':' + dest.port);
            });
            socket.on('error', () => { try { clientSocket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch { /* ignore */ } });
            return;
        }
        const RETRY = Number(process.env.H2S_RETRY || 3);
        function dial(effectiveDest, attempt) {
            return SocksClient.createConnection({ proxy: upstream, command: 'connect', destination: effectiveDest, timeout: 20000 })
                .catch((e) => {
                    if (attempt >= RETRY) throw e;
                    const wait = attempt === 1 ? 400 : attempt === 2 ? 1200 : 2500;
                    log('CONNECT 重试', dest.host + ':' + dest.port, '第' + (attempt + 1) + '次', String(e.message || e).slice(0, 60));
                    return new Promise((r) => setTimeout(r, wait)).then(() => dial(effectiveDest, attempt + 1));
                });
        }

        resolveDestinationForSocks(dest, { ipv4Only })
            .then((effectiveDest) => dial(effectiveDest, 1))
            .then(({ socket }) => {
                clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
                if (head && head.length) socket.write(head);
                socket.pipe(clientSocket);
                clientSocket.pipe(socket);
                socket.on('error', () => clientSocket.destroy());
                log('CONNECT', h + ':' + dest.port);
            })
            .catch((e) => { log('CONNECT 失败', h, e.message); try { clientSocket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch { /* ignore */ } });
    });

    server.on('clientError', (err, socket) => { try { socket.destroy(); } catch { /* ignore */ } });
    return server;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
    const group = arg('group', process.env.EXIT_GROUP || 'vn-a07');
    const port = Number(arg('port', process.env.PROXY_PORT || 8888));
    const bindHost = String(arg('bind', process.env.PROXY_BIND || process.env.H2S_BIND || '0.0.0.0')).trim() || '0.0.0.0';
    const ipv4Only = hasFlag('ipv4-only') || process.env.H2S_IPV4_ONLY === '1';
    const blockPrivate = hasFlag('block-private') || process.env.H2S_BLOCK_PRIVATE === '1';
    const upstreamOverride = arg('upstream', process.env.H2S_UPSTREAM || '');

    let raw = upstreamOverride;
    if (!raw) {
        const tunnels = JSON.parse(fs.readFileSync(path.join(ROOT, 'farm', 'state', 'tunnels.json'), 'utf8'));
        raw = tunnels.groups?.[group]?.proxy;
        if (!raw) { console.error('tunnels.json 里没有分组 ' + group + '（也可以直接用 --upstream 传一条 socks5 串）'); process.exit(1); }
    }

    const upstream = parseSocksUpstreamUrl(raw);
    if (!upstream) { console.error('代理串格式不认识:', String(raw || '').slice(0, 32)); process.exit(1); }

    const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
    const flags = [
        group,
        ipv4Only ? 'ipv4-only' : '',
        blockPrivate ? 'fail-closed private' : ''
    ].filter(Boolean).join(', ');
    log(`HTTP 代理启动 ${bindHost}:${port}  →  SOCKS5 ${upstream.host}:${upstream.port} (${flags})`);
    const server = createHttpToSocksServer({ upstream, ipv4Only, blockPrivate, log });
    server.listen(port, bindHost, () => {
        if (bindHost === '127.0.0.1' || bindHost === '::1') return;
        const nets = require('node:os').networkInterfaces();
        const ips = [];
        for (const list of Object.values(nets)) for (const n of list || []) if (n.family === 'IPv4' && !n.internal) ips.push(n.address);
        log('局域网可用地址: ' + ips.join(', '));
        log('iPhone 设置 → Wi-Fi → 配置代理 → 手动 → 服务器填上面任一 IP，端口 ' + port);
    });
}
