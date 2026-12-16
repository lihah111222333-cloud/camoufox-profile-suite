// gmail-upleveling-qr.mjs — 用同一账号 profile 走 Gmail upleveling 的 QR + 新 SIM 路径。
// 用途：收码路径中断/不适合时，保留已建好的账号，按扫码方式重试 Gmail upleveling。
// 用法：V_EMAIL=xxx@gmail.com [G_LOG=/tmp/...log] [AG_PREFERRED_SIM=...] node ops/scripts/gmail-upleveling-qr.mjs
const fs = await import('node:fs');
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const EMAIL = String(process.env.V_EMAIL || '').trim();
const G_LOG = String(process.env.G_LOG || '/tmp/new-account-step4.log').trim();
if (!EMAIL) { console.error('缺 V_EMAIL'); process.exit(2); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const curl = (args) => new Promise((resolve) => {
  const { spawn } = requireChild();
  const c = spawn('curl', args);
  let s = '';
  c.stdout.on('data', (d) => { s += d; });
  c.on('exit', () => resolve(s));
  c.on('error', () => resolve(''));
});
function requireChild() { return require('node:child_process'); }
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const jsonFetch = async (url) => { try { return JSON.parse(await curl(['-s', '--max-time', '25', url])); } catch { return null; } };
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const D = await import(ROOT + '/farm/core/dpv-sms.mjs');
const QR = await import(ROOT + '/farm/core/qr-verify.mjs');
const CRED = await import(ROOT + '/farm/core/credentials.mjs');
const ST = await import(ROOT + '/farm/core/signup-tracker.mjs');
const L = await import(ROOT + '/farm/core/resource-lock.mjs');
const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');

const rec = {};
for (const line of fs.readFileSync(ROOT + '/farm/state/accounts-qr.jsonl', 'utf8').split('\n')) {
  if (!line.trim()) continue;
  try { const j = JSON.parse(line); if (j.email === EMAIL) Object.assign(rec, j); } catch {}
}
const password = String(rec.password || '');
const profileId = String(rec.nativeProfile || rec.profileId || '');
const exitSn = String(rec.exit || '');
let totp = String(rec.totpSecret || '');
if (!totp) {
  try {
    const t = fs.readFileSync(G_LOG, 'utf8');
    const ms = [...t.matchAll(/拿到 secret\s+([A-Z2-7]+)/g)];
    if (ms.length) totp = ms[ms.length - 1][1];
  } catch {}
}
if (!password || !totp || !profileId || !exitSn) {
  log('账号信息不完整: password=' + Boolean(password) + ' totp=' + Boolean(totp) + ' profile=' + Boolean(profileId) + ' exit=' + Boolean(exitSn));
  process.exit(3);
}
log('账号 profile=' + profileId + ' exit=' + exitSn + '（不打印凭据）');

let tunnels = [];
for (let i = 0; i < 8 && !tunnels.length; i += 1) {
  tunnels = (await jsonFetch(EDGE + '/api/v1/frontend/tunnels?limit=400'))?.items || [];
  if (!tunnels.length) await sleep(3000);
}
let t = tunnels.find((x) => x.sn === exitSn);
if (!t || !t.scanner_entry) {
  const one = await jsonFetch(EDGE + '/api/v1/frontend/tunnels/' + encodeURIComponent(exitSn));
  if (one && one.scanner_entry) t = one;
}
if (!t || !t.scanner_entry) { log('出口隧道不可用: ' + exitSn); process.exit(4); }
const proxy = t.scanner_entry.replace('socks5h://', 'socks5://');
const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };

let tracker = null;
try {
  if (process.env.SIGNUP_TRACKING === '1') {
    tracker = ST.createSignupTracker({ edgeBase: EDGE, log, flowType: 'gmail_upleveling' });
    if (tracker && tracker.enabled) tracker.start({ flowType: 'gmail_upleveling', email: EMAIL, profileId, exitSn, exitIp: rec.exitIp || '' });
  }
} catch (e) { log('追踪初始化失败（继续）: ' + String((e && e.message) || e).slice(0, 120)); tracker = null; }

let session = null;
let B = null;
let sendLock = null;
try {
  const r = await AP.openAccountBrowser({ email: EMAIL, proxy, options: P, log, nativeProfileId: profileId });
  session = r.session;
  const pa = await session.getPage();
  await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
  const readPath = async () => String(await pa.evaluate(() => location.pathname).catch(() => ''));
  const readText = async () => String(await pa.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ')).catch(() => ''));
  let path = '';
  for (let i = 0; i < 25; i += 1) {
    await pa.waitForTimeout(3000);
    path = await readPath();
    if (/\/verification\/selfie/.test(path)) {
      const notNow = pa.getByText('Not now', { exact: true }).first();
      if (await notNow.count().catch(() => 0)) {
        await notNow.click().catch(() => {});
        log('已点 Not now，跳过自拍验证');
        await pa.waitForTimeout(6000);
        continue;
      }
    }
    if (/\/mail\/u\//.test(path)) {
      log('已在 Gmail 收件箱，无需 upleveling: ' + path);
      break;
    }
    if (/uplevelingstep|challenge\/iap/.test(path)) break;
  }
  if (/\/mail\/u\//.test(path)) {
    CRED.persistCredentials({ email: EMAIL, password, totpSecret: totp, exit: exitSn, profileId, via: 'gmail-upleveling-browser-qr' });
    fs.appendFileSync(ROOT + '/farm/state/accounts-qr.jsonl', JSON.stringify({
      ts: new Date().toISOString(), email: EMAIL, password, exit: exitSn, exitIp: rec.exitIp || '', exitOrg: rec.exitOrg || '', exitCity: rec.exitCity || '', exitRegion: rec.exitRegion || '',
      stage: 'final', gmailOk: true, gmailPending: false, totpSecret: totp, via: 'gmail-upleveling-browser-qr', profileId, nativeProfile: profileId, upleveling: { ok: true, via: 'already-inbox' }, identity: rec.identity || undefined,
    }) + '\n', { mode: 0o600 });
    log('账号已可用，凭据与 final 已写入');
    if (tracker && tracker.enabled) { try { tracker.finish('succeeded'); await tracker.flush(1500); } catch {} }
    try { await AP.saveLoginState(session); } catch {}
    try { await session.stop(); } catch {}
    process.exit(0);
  }
  log('当前 Gmail 页面: ' + path + ' | ' + (await readText()).slice(0, 180));

  // 找到 Scan QR code；若在收码表单页，先点 Try another way 返回选择页。
  for (let i = 0; i < 4; i += 1) {
    const scan = pa.getByText('Scan QR code', { exact: false }).first();
    if (await scan.count().catch(() => 0)) { await scan.click().catch(() => {}); log('已点 Scan QR code'); break; }
    const alt = pa.getByText('Try another way', { exact: false }).first();
    if (await alt.count().catch(() => 0)) { await alt.click().catch(() => {}); log('已点 Try another way'); await pa.waitForTimeout(5000); continue; }
    await pa.waitForTimeout(3000);
  }
  await pa.waitForTimeout(7000);
  const qrUrl = await QR.waitForQr(pa, { log });
  if (!qrUrl) throw new Error('没有解出 Gmail upleveling 二维码');
  log('二维码已解出，准备用 B 浏览器打开');
  let target = null;
  for (let attempt = 1; attempt <= 2 && !target; attempt += 1) {
    B = await createAndStartProfile('gmailupqrB' + Date.now() + '-' + process.pid + '-' + attempt, proxy, { ...P, headless: true });
    try {
      const pb = await B.getPage();
      target = await D.captureSmsTarget(pb, qrUrl, { log: (m) => log('[B] ' + m) });
    } catch (e) { log('[B] 异常: ' + String((e && e.message) || e).slice(0, 140)); }
    if (!target) { try { await B.stop(); } catch {} B = null; }
  }
  if (!target) throw new Error('浏览器 B 未抓到目标号码/正文');
  log('目标号码 ' + target.number + ' | 正文长度 ' + target.body.length);

  // 设备用量：排除 server quota 和本地坏卡。
  const hours = Math.max(1, Math.min(2160, Number(process.env.SIGNUP_USAGE_HOURS || 24) || 24));
  const serverUsage = new Map();
  let du = null;
  for (let i = 0; i < 6 && !du; i += 1) {
    du = await jsonFetch(EDGE + '/api/v1/frontend/device-usage?hours=' + hours + '&limit=1000');
    if (!du) { log('设备用量接口暂不可用，重试 ' + (i + 1)); await sleep(3000); }
  }
  if (du && Array.isArray(du.items)) {
    const add = (key, v) => { if (key !== undefined && key !== null && String(key).trim()) serverUsage.set(String(key).trim(), v); };
    for (const item of du.items) {
      const v = { sent: Number(item.sent || 0), received: Number(item.received || 0), quota: Number(item.quota || 0), by_flow: item.by_flow || [] };
      add(item.device_number, v); add(item.sys_device_uid, v); add(item.device_id, v);
    }
  }
  const recent = (await jsonFetch(EDGE + '/api/v1/sms/tasks?limit=300')) || {};
  const localUsage = new Map();
  const badDevs = new Set();
  for (const x of (recent.items || recent.tasks || [])) {
    const key = String(x.device_number || x.sys_device_uid || '');
    if (!key) continue;
    localUsage.set(key, (localUsage.get(key) || 0) + 1);
    if (/smc_unreachable|not_transmitted|device_no_sim/i.test(String(x.result_message || ''))) badDevs.add(key);
  }
  let devs = [];
  for (let i = 0; i < 8 && !devs.length; i += 1) {
    const dj = await jsonFetch(EDGE + '/api/v1/sms/sendable-devices?limit=400');
    devs = dj?.devices || [];
    if (!devs.length) { log('发信设备列表暂不可用，重试 ' + (i + 1)); await sleep(3000); }
  }
  const keyOf = (x) => String(x.device_number || x.sys_device_uid || x.sn || '');
  const preferred = String(process.env.AG_PREFERRED_SIM || '').split(',').map((x) => x.trim()).filter(Boolean);
  const excluded = new Set(String(process.env.AG_EXCLUDE_SIM || '').split(',').map((x) => x.trim()).filter(Boolean));
  const country = String(process.env.AG_SIM_COUNTRY || 'VN').toUpperCase();
  const maxUses = Number(process.env.SMS_MAX_USES || 5);
  const usable = devs.filter((x) => {
    const k = keyOf(x);
    if (!k || excluded.has(k) || x.online === false || x.frozen === true) return false;
    if (!String(x.sim_phone_number || '').trim()) return false;
    if (country && String(x.country_code || '').toUpperCase() !== country) return false;
    if (badDevs.has(k)) return false;
    const s = serverUsage.get(k);
    if (s && Number(s.quota || 0) > 0) return false;
    if ((localUsage.get(k) || 0) >= maxUses) return false;
    return true;
  });
  usable.sort((a, b) => {
    const aK = keyOf(a), bK = keyOf(b), as = serverUsage.get(aK) || {}, bs = serverUsage.get(bK) || {};
    return ((as.sent || 0) + (as.received || 0) + (localUsage.get(aK) || 0)) - ((bs.sent || 0) + (bs.received || 0) + (localUsage.get(bK) || 0));
  });
  const pref = preferred.map((sn) => usable.find((x) => keyOf(x) === sn)).filter(Boolean);
  const ordered = [...pref, ...usable.filter((x) => !pref.includes(x))];
  log('可用设备 ' + ordered.length + ' 台');
  if (!ordered.length) throw new Error('没有可用发送设备');
  let dev = null, rr = null;
  for (const cand of ordered.slice(0, 10)) {
    const lk = await L.acquireResource(L.lockKeys.smsDevice(cand.device_id || keyOf(cand)), { ttlMs: 10 * 60 * 1000, meta: { role: 'send', flow: 'gmail_upleveling', account: EMAIL, device: keyOf(cand) } });
    if (!lk) { log('设备 ' + keyOf(cand) + ' 正被其他并发任务占用，跳过'); continue; }
    const r2 = await D.sendSmsViaEdge(EDGE, { sn: keyOf(cand), number: target.number, body: target.body });
    if (!r2.ok) { await lk.release(); continue; }
    dev = cand; rr = r2; sendLock = lk; break;
  }
  if (!dev) throw new Error('没有可用发送设备');
  log('发信 ' + keyOf(dev) + ' → http=' + rr.status);
  if (tracker && tracker.enabled) {
    const tid = rr.data && (rr.data.task_id || rr.data.id);
    if (tid) tracker.sms({ direction: 'sent', deviceId: dev.device_id || undefined, taskId: String(tid), phoneNumber: target.number, taskStatus: 'pending', matchMethod: 'task_id' });
  }
  let landed = '', reason = '';
  const deadline = Date.now() + Number(process.env.SEND_CONFIRM_MS || 150000);
  for (let i = 1; Date.now() < deadline; i += 1) {
    await pa.waitForTimeout(4000);
    path = await readPath();
    const txt = await readText();
    if (/used too many times for verification|Try using another device to verify/i.test(txt)) { reason = 'device-quota'; break; }
    if (/couldn.t verify|Something went wrong and we couldn.t verify/i.test(txt)) { reason = 'verify-failed'; break; }
    if (/\/mail\/u\//.test(path)) { landed = path; break; }
    if (!/uplevelingstep|challenge\/iap/.test(path)) { landed = path; break; }
    if (i % 5 === 0) log('等待页面推进... ' + path);
  }
  if (!landed) {
    log('upleveling 未通过: ' + (reason || 'timeout') + ' | ' + path);
    if (reason === 'device-quota' && tracker && tracker.enabled) tracker.quota({ deviceId: dev.device_id || undefined, senderDeviceId: dev.device_id || undefined, targetNumber: target.number, scope: 'unknown', reason: 'device_quota', flowType: 'gmail_upleveling', exitIp: rec.exitIp || '', taskId: rr.data && (rr.data.task_id || rr.data.id) ? String(rr.data.task_id || rr.data.id) : undefined });
    process.exitCode = 6;
  } else {
    log('Gmail upleveling 通过 → ' + landed);
    if (tracker && tracker.enabled) {
      tracker.event({ eventType: 'page_advanced', deviceId: dev.device_id || undefined, senderDeviceId: dev.device_id || undefined, targetNumber: target.number, scope: 'target', reason: 'verified', flowType: 'gmail_upleveling', exitIp: rec.exitIp || '', taskId: rr.data && (rr.data.task_id || rr.data.id) ? String(rr.data.task_id || rr.data.id) : undefined, evidenceExcerpt: ('landed: ' + landed).slice(0, 500), occurredAt: new Date().toISOString() });
    }
    CRED.persistCredentials({ email: EMAIL, password, totpSecret: totp, exit: exitSn, profileId, via: 'gmail-upleveling-browser-qr' });
    const row = {
      ts: new Date().toISOString(), email: EMAIL, password, exit: exitSn, exitIp: rec.exitIp || '', exitOrg: rec.exitOrg || '', exitCity: rec.exitCity || '', exitRegion: rec.exitRegion || '',
      stage: 'final', gmailOk: true, gmailPending: false, totpSecret: totp, via: 'gmail-upleveling-browser-qr', profileId,
      nativeProfile: profileId, upleveling: { ok: true, via: 'browser-b-qr', phone: target.number, device: keyOf(dev) }, identity: rec.identity || undefined,
    };
    fs.appendFileSync(ROOT + '/farm/state/accounts-qr.jsonl', JSON.stringify(row) + '\n', { mode: 0o600 });
    log('账号 final 已写入，凭据已保存');
  }
  try { await AP.saveLoginState(session); } catch {}
} finally {
  if (sendLock) { try { await sendLock.release(); } catch {} sendLock = null; }
  if (tracker && tracker.enabled) { try { tracker.finish(process.exitCode ? 'failed' : 'succeeded'); await tracker.flush(1500); } catch {} }
  if (B) { try { await B.stop(); } catch {} }
  if (session) { try { await session.stop(); } catch {} }
  log('结束');
}
