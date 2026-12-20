#!/usr/bin/env node
// 把现有 YTVerify 本地 HTTP 控制面适配到 Sekiro。
// 现有 qr-only / gmail-upleveling 只调用 /sv2 与 /sv2/state，这里做最小适配。
//
// 环境变量：
//   SEKIRO_MGMT      Sekiro HTTP 管理地址，例如 http://127.0.0.1:15614
//   SEKIRO_GROUP     默认 youtube-iosguard
//   SEKIRO_CLIENT    指定 clientId（可选）
//   SEKIRO_SN        指定设备 SN；优先查 bindings，再查 ios-<SN> client
//   SEKIRO_BRIDGE_PORT 默认 19181
// 一个 bridge 进程绑定一个目标设备；多设备并发时按设备启动独立端口/进程。
import http from 'node:http';

const MGMT = (process.env.SEKIRO_MGMT || 'http://127.0.0.1:15614').replace(/\/$/, '');
const GROUP = process.env.SEKIRO_GROUP || 'youtube-iosguard';
const FIXED_CLIENT = process.env.SEKIRO_CLIENT || '';
const WANT_SN = process.env.SEKIRO_SN || '';
const PORT = Number(process.env.SEKIRO_BRIDGE_PORT || 19181);

const json = (res, code, obj) => {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
  res.end(body);
};

function isPlainObject(v) {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

async function mgmt(path) {
  const r = await fetch(MGMT + path, { signal: AbortSignal.timeout(15000) });
  const text = await r.text();
  let parsed = null;
  let validObject = false;
  try {
    parsed = JSON.parse(text);
    validObject = isPlainObject(parsed);
  } catch {
    validObject = false;
  }
  const data = validObject ? parsed : { raw: text, invalidPayload: true };
  return { status: r.status, data, validObject };
}

async function resolveClient() {
  if (FIXED_CLIENT) return FIXED_CLIENT;
  // Sekiro 客户端空闲约 60s 自己断开重连，中间有 ~5s 空窗；等它回来再继续
  const deadline = Date.now() + Number(process.env.SEKIRO_WAIT_MS || 20000);
  for (;;) {
    let data = {};
    try {
      const res = await mgmt('/clients');
      if (isPlainObject(res.data)) data = res.data;
    } catch (e) {
      if (Date.now() < deadline) { await new Promise(r => setTimeout(r, 1000)); continue; }
      throw e;
    }
    const rawClients = Array.isArray(data.clients) ? data.clients : [];
    const clients = rawClients.filter(c => isPlainObject(c) && c.group === GROUP && c.client_id);
    if (WANT_SN) {
      const rawBindings = isPlainObject(data.bindings) ? Object.values(data.bindings) : [];
      const binding = rawBindings.find(b => isPlainObject(b) && String(b.sn) === WANT_SN);
      const cid = binding && binding.client_id ? binding.client_id : `ios-${WANT_SN}`;
      if (clients.some(c => c.client_id === cid)) return cid;
      if (Date.now() < deadline) { await new Promise(r => setTimeout(r, 1000)); continue; }
      throw new Error(`device SN ${WANT_SN} not online (expected ${cid})`);
    }
    if (clients.length === 1) return clients[0].client_id;
    if (clients.length > 1) {
      const err = new Error(`multiple clients online: ${clients.map(c => c.client_id).join(',')}`);
      err.code = 'ambiguous';
      throw err;
    }
    if (Date.now() < deadline) { await new Promise(r => setTimeout(r, 1000)); continue; }
    const err = new Error('no client online');
    err.code = 'ambiguous';
    throw err;
  }
}

async function invoke(action, params = {}) {
  const deadline = Date.now() + Number(process.env.SEKIRO_WAIT_MS || 20000);
  for (;;) {
    const cid = await resolveClient();
    const q = new URLSearchParams({ group: GROUP, action, bind_client: cid });
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') q.set(k, v);
    const { status, data, validObject } = await mgmt('/business/invoke?' + q);
    if (!validObject) {
      if (status < 400 && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 500));
        continue;
      }
      return { ok: false, error: (data && data.raw) ? String(data.raw).slice(0, 120) : ('http ' + status), client_id: cid };
    }
    if (status >= 400 || data.ok === false) {
      return { ok: false, error: (data && (data.error || data.raw)) || ('http ' + status), client_id: cid };
    }
    return data;
  }
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/ping') {
      const cid = await resolveClient();
      return json(res, 200, { ok: true, bridge: true, client_id: cid, sn: WANT_SN || '', transport: 'sekiro' });
    }
    if (u.pathname === '/sv2') {
      const params = {};
      for (const k of ['url', 'fresh', 'ua', 'pageonly', 'activate']) {
        const v = u.searchParams.get(k); if (v !== null) params[k] = v;
      }
      return json(res, 200, await invoke('sv2', params));
    }
    if (u.pathname === '/sv2/state') return json(res, 200, await invoke('sv2state'));
    if (u.pathname === '/sv2/showpage') return json(res, 200, await invoke('sv2show'));
    if (u.pathname === '/sv2/hidepage') return json(res, 200, await invoke('sv2hide'));
    if (u.pathname === '/silent' || u.pathname === '/silent2') {
      const url = u.searchParams.get('url') || '';
      if (!url) return json(res, 400, { ok: false, error: 'url_required' });
      return json(res, 200, await invoke(u.pathname === '/silent' ? 'silent' : 'silent2', { url }));
    }
    if (u.pathname === '/silent/state') return json(res, 200, await invoke('silentstate'));
    if (u.pathname === '/silent/stop') return json(res, 200, await invoke('silentstop'));
    if (u.pathname === '/open') {
      const url = u.searchParams.get('url') || '';
      if (!url) return json(res, 400, { ok: false, error: 'url_required' });
      const params = { url };
      const activate = u.searchParams.get('activate'); if (activate !== null) params.activate = activate;
      return json(res, 200, await invoke('open', params));
    }
    if (u.pathname === '/paneloff') return json(res, 200, await invoke('paneloff'));
    if (u.pathname === '/panelrestore') return json(res, 200, await invoke('panelrestore'));
    if (u.pathname === '/shrink') return json(res, 200, await invoke('shrink'));
    if (u.pathname === '/unshrink') return json(res, 200, await invoke('unshrink'));
    if (u.pathname === '/jsclick') {
      const text = u.searchParams.get('text') || 'Yes, continue';
      return json(res, 200, await invoke('jsclick', { text }));
    }
    if (u.pathname === '/jslast') return json(res, 200, await invoke('jslast'));
    return json(res, 404, { ok: false, error: 'not_found' });
  } catch (e) {
    return json(res, 503, { ok: false, error: String(e && e.message || e) });
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`[sekiro-bridge] http://127.0.0.1:${PORT} -> ${MGMT} group=${GROUP}` + (FIXED_CLIENT ? ` client=${FIXED_CLIENT}` : '') + (WANT_SN ? ` sn=${WANT_SN}` : ''));
});
