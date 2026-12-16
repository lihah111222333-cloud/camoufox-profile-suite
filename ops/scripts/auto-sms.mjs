// auto-sms.mjs —— 薄封装：监听插件 /sms/target，复用现成 sendSmsSingleCard
import fs from 'node:fs';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const CTRL = process.env.YTV_CTRL || 'http://127.0.0.1:19081';
const COUNTRY = process.env.SMS_COUNTRY || 'VN';
const MAX_DEVICES = Number(process.env.MAX_DEVICES || 8);
const LOGF = '/tmp/auto-sms.log';
const log = (...a) => { const s = new Date().toISOString().slice(11,19) + ' ' + a.join(' '); console.log(s); fs.appendFileSync(LOGF, s + '\n'); };

const RP = await import(ROOT + '/farm/core/recovery-phone.mjs');
const V = await import(ROOT + '/farm/core/gmail-phone-verify.mjs');
const { edgeJson } = RP;

const peer = {
  request: async (path, opts = {}) => {
    const method = (opts && opts.method) || 'GET';
    const body = (opts && opts.body) || null;
    return await edgeJson(method, path, body, 110000);
  },
};

let devices = [];
try {
  const devRes = await peer.request('/api/v1/sms/sendable-devices?limit=300');
  const all = (devRes && (devRes.devices || devRes.items)) || [];
  devices = all
    .filter(d => String(d.country_code || '') === COUNTRY)
    .filter(d => !(d.imessage_account_type === 'email' && !String(d.imessage_account || '').startsWith('+')))
    .slice(0, MAX_DEVICES);
  log('预选 ' + COUNTRY + ' 设备 ' + devices.length + ' 台');
} catch (e) { log('取设备失败: ' + e.message); }

log('开始监听 /sms/target ...');
let lastAt = '';
for (;;) {
  let t = null;
  try {
    const r = await fetch(CTRL + '/sms/target', { signal: AbortSignal.timeout(4000) });
    t = await r.json().catch(() => null);
  } catch { t = null; }

  if (t && t.number && t.at && t.at !== lastAt) {
    lastAt = t.at;
    const t0 = Date.now();
    log('★ 捕获 number=' + t.number + ' body=' + t.body);
    const sent = await V.sendSmsSingleCard({ peer, number: t.number, body: t.body, devices, log: (m) => log('  ' + m) });
    log('=== 结果 ' + (sent.ok ? 'DELIVERED ✅ 设备=' + (sent.device && sent.device.device_number) : '全部失败') +
        ' 耗时 ' + ((Date.now()-t0)/1000).toFixed(1) + 's ===');
  }
  await new Promise(r => setTimeout(r, 1500));
}

