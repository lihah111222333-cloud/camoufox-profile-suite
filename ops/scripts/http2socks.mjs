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
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SocksClient } from 'socks';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');

function arg(name, dflt = null) {
    const i = process.argv.indexOf('--' + name);
    return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
}

const group = arg('group', process.env.EXIT_GROUP || 'vn-a07');
const port = Number(arg('port', process.env.PROXY_PORT || 8888));
// --upstream 直接给一条 socks5 串（edge 隧道 scanner_entry），跳过 tunnels.json 查表。
// 用途：临时用 edge 新建的隧道做单变量出口测试，不必先写进注册表。
const upstreamOverride = arg('upstream', process.env.H2S_UPSTREAM || '');

let raw = upstreamOverride;
if (!raw) {
    const tunnels = JSON.parse(fs.readFileSync(path.join(ROOT, 'farm', 'state', 'tunnels.json'), 'utf8'));
    raw = tunnels.groups?.[group]?.proxy;
    if (!raw) { console.error('tunnels.json 里没有分组 ' + group + '（也可以直接用 --upstream 传一条 socks5 串）'); process.exit(1); }
}

// socks5h://scanner+SN:PASS@host:port  →  结构化
const m = /^socks5h?:\/\/([^:]+):([^@]+)@([^:]+):(\d+)$/.exec(raw);
if (!m) { console.error('代理串格式不认识:', raw.slice(0, 40)); process.exit(1); }
const [, user, pass, host, uport] = m;
const upstream = { host, port: Number(uport), type: 5, userId: user, password: pass };

const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
log(`HTTP 代理启动 :${port}  →  SOCKS5 ${host}:${uport} (${group})`);

/**
 * 普通 HTTP（非 CONNECT）：不要用 http.request 二次封装 —— 会踩 createConnection、
 * keep-alive、Proxy-Connection 这些坑，实测 http://neverssl.com 直接 000。
 * 做法是拿到 SOCKS socket 后【原样透传】：自己拼请求行（只留 path）+ 头，
 * 然后把响应字节流原封不动 pipe 回去。这样 GET/POST/Upgrade(ws://) 全都通。
 */
/**
 * 局域网/回环地址必须直连，不能丢进隧道。
 * 2026-12-09 实测：iPhone 把 Wi-Fi 代理指向本机后，连访问 192.168.10.91:8001
 * 这种本机服务都会被送进 SOCKS5 → 绕到越南再回来 → 必然失败。
 */
function isPrivateHost(host) {
    const h = String(host || '').toLowerCase();
    if (!h) return false;
    if (h === 'localhost' || h === '::1') return true;
    if (/^127\./.test(h)) return true;
    if (/^10\./.test(h)) return true;
    if (/^192\.168\./.test(h)) return true;
    if (/^172\.(1[6-9]|2[0-9]|3[01])\./.test(h)) return true;
    if (/^169\.254\./.test(h)) return true;
    return false;
}

const server = http.createServer((req, res) => {
    let url;
    try { url = new URL(req.url); } catch { res.writeHead(400); res.end('bad url'); return; }
    const dest = { host: url.hostname, port: Number(url.port || 80) };
    if (isPrivateHost(dest.host)) {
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
    SocksClient.createConnection({ proxy: upstream, command: 'connect', destination: dest, timeout: 20000 })
        .then(({ socket }) => {
            const head = [`${req.method} ${url.pathname}${url.search} HTTP/1.1`];
            for (const [k, v] of Object.entries(req.headers)) {
                if (/^proxy-/i.test(k)) continue;              // 逐跳头，别转给源站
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
    const [h, p] = String(req.url).split(':');
    const dest = { host: h, port: Number(p || 443) };
    clientSocket.on('error', () => { /* iPhone 断连很常见，忽略 */ });

    if (isPrivateHost(dest.host)) {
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
    // ★ 中继在并发高时会拒绝新建 SOCKS5（Socks5 proxy rejected connection）。
    // 关键域名（accounts.google 等）被拒一次就会让整条验证流程卡死，所以加失败重试 + 退避。
    const RETRY = Number(process.env.H2S_RETRY || 3);
    function dial(attempt) {
      return SocksClient.createConnection({ proxy: upstream, command: 'connect', destination: dest, timeout: 20000 })
        .catch((e) => {
          if (attempt >= RETRY) throw e;
          const wait = attempt === 1 ? 400 : attempt === 2 ? 1200 : 2500;
          log('CONNECT 重试', dest.host + ':' + dest.port, '第' + (attempt + 1) + '次', String(e.message || e).slice(0, 60));
          return new Promise((r) => setTimeout(r, wait)).then(() => dial(attempt + 1));
        });
    }

    dial(1)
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

server.listen(port, '0.0.0.0', () => {
    const nets = require('node:os').networkInterfaces();
    const ips = [];
    for (const list of Object.values(nets)) for (const n of list || []) if (n.family === 'IPv4' && !n.internal) ips.push(n.address);
    log('局域网可用地址: ' + ips.join(', '));
    log('iPhone 设置 → Wi-Fi → 配置代理 → 手动 → 服务器填上面任一 IP，端口 ' + port);
});