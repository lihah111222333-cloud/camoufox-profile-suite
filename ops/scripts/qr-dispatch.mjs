/**
 * qr-dispatch.mjs —— 把当前这一轮的验证 URL 分发给 iPhone 快捷指令
 *
 * 设计背景（2026-12-09 实测）：
 *   · iOS 快捷指令的「打开 URL」会走系统 App Link 派发 → 直接拉起 YouTube（已验证）
 *   · 但 Google 的 plt token 是一次性的：同一个 URL 被打开两次，第二次必然报
 *     "We couldn't verify your info"
 *   · 所以分发器必须保证 /next 每次返回的都是一个【从未被打开过】的新 URL
 *
 * 接口：
 *   POST /publish   { url }       注册脚本发布新一轮 URL（覆盖旧的，并把旧标为作废）
 *   GET  /next                    快捷指令取 URL（返回纯文本；只发给第一次请求者）
 *   GET  /state                   查询状态（pending / taken / advanced / done）
 *   POST /advance   { landing }   注册脚本汇报页面已推进
 *   POST /ack                     手机端（可选）确认已打开
 *
 * 启动：node ops/scripts/qr-dispatch.mjs --port 8000
 */
import http from 'node:http';
import fs from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

function argOf(name, dflt) {
    const i = process.argv.indexOf('--' + name);
    return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
}
const PORT = Number(argOf('port', process.env.QR_DISPATCH_PORT || 8000));
const STATE_FILE = process.env.QR_DISPATCH_STATE || '/tmp/qr-dispatch.json';

function load() {
    try { return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')); } catch (e) { return {}; }
}
function save(s) {
    try { fs.writeFileSync(STATE_FILE, JSON.stringify(s, null, 2), { mode: 0o600 }); } catch (e) { /* 忽略 */ }
}
let st = load();
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);

function body(req) {
    return new Promise((resolve) => {
        let d = '';
        req.on('data', (c) => { d += c; if (d.length > 1e6) req.destroy(); });
        req.on('end', () => resolve(d));
    });
}

const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://localhost');
    const p = u.pathname;
    const json = (o, code = 200) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };

    if (p === '/publish' && req.method === 'POST') {
        const raw = await body(req);
        let url = '';
        try { url = (JSON.parse(raw).url || '').trim(); } catch (e) { url = String(raw).trim(); }
        if (!url) return json({ ok: false, error: 'url required' }, 400);
        st = { url, publishedAt: new Date().toISOString(), state: 'pending', takenAt: null, landing: null };
        save(st);
        log('发布新一轮 URL: ' + url.slice(0, 60) + '...');
        return json({ ok: true, state: st.state });
    }

    if (p === '/next' && (req.method === 'GET' || req.method === 'POST')) {
        if (!st.url) { res.writeHead(404); return res.end(''); }
        if (st.state !== 'pending') {
            // 已经发过一次：再要就明确拒绝，避免一次性 token 被二次打开
            log('拒绝重复取用（state=' + st.state + '）');
            res.writeHead(409, { 'content-type': 'text/plain; charset=utf-8' });
            return res.end('ALREADY_TAKEN');
        }
        st.state = 'taken';
        st.takenAt = new Date().toISOString();
        save(st);
        log('分发 URL（标记为已取用）');
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
        return res.end(st.url);
    }

    if (p === '/advance' && req.method === 'POST') {
        const raw = await body(req);
        let landing = '';
        try { landing = JSON.parse(raw).landing || ''; } catch (e) { landing = raw; }
        st.state = 'advanced';
        st.landing = landing;
        st.advancedAt = new Date().toISOString();
        save(st);
        log('页面已推进: ' + landing);
        return json({ ok: true });
    }

    if (p === '/ack' && req.method === 'POST') {
        st.ackedAt = new Date().toISOString();
        save(st);
        return json({ ok: true });
    }

    if (p === '/state') return json(st);
    res.writeHead(404);
    res.end('not found');
});

server.listen(PORT, '0.0.0.0', () => {
    const networkInterfaces = require('node:os').networkInterfaces;
    const ips = [];
    for (const list of Object.values(networkInterfaces())) for (const n of list || []) if (n.family === 'IPv4' && !n.internal) ips.push(n.address);
    log('QR 分发服务 :' + PORT + ' 监听 0.0.0.0');
    log('局域网地址: ' + ips.join(', '));
    log('快捷指令用: http://' + (ips[0] || '127.0.0.1') + ':' + PORT + '/next');
});