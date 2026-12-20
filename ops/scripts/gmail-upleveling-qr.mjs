// gmail-upleveling-qr.mjs — 用同一账号 profile 走 Gmail upleveling 的 QR + 新 SIM 路径。
// 用途：收码路径中断/不适合时，保留已建好的账号，按扫码方式重试 Gmail upleveling。
// 用法：V_EMAIL=xxx@gmail.com [G_LOG=/tmp/...log] [AG_PREFERRED_SIM=...] node ops/scripts/gmail-upleveling-qr.mjs
const fs = await import('node:fs');
const nodePath = await import('node:path');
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
const { resolveFarmStateFile } = await import(ROOT + '/farm/core/state-dir.mjs');
const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');
const { resolveDefaultHeadless } = await import(ROOT + '/farm/core/env-matrix.js');

const LEDGER_FILE = resolveFarmStateFile('accounts-qr.jsonl');
const PHONE_USAGE_FILE = String(process.env.PHONE_USAGE_FILE || '').trim()
  ? nodePath.resolve(String(process.env.PHONE_USAGE_FILE).trim())
  : resolveFarmStateFile('phone-usage.jsonl');
const VERIFY_EVENTS_FILE = String(process.env.SIGNUP_EVENT_SPOOL || '').trim()
  ? nodePath.resolve(String(process.env.SIGNUP_EVENT_SPOOL).trim())
  : resolveFarmStateFile('verification-events.jsonl');

function appendLocalVerificationEvent(spoolFile, body) {
  try {
    const occurredAt = body?.occurred_at || new Date().toISOString();
    fs.mkdirSync(nodePath.dirname(spoolFile), { recursive: true, mode: 0o700 });
    fs.appendFileSync(spoolFile, JSON.stringify({ ts: occurredAt, kind: 'event', run_id: '', ...body, occurred_at: occurredAt }) + '\n', { mode: 0o600 });
  } catch { /* 本地审计写失败不改变主流程 */ }
}

function selectUplevelingSmsDevices({
  devs = [],
  duItems = [],
  recentItems = [],
  env = process.env,
  phoneUsageFile = String(env?.PHONE_USAGE_FILE || '').trim()
    ? nodePath.resolve(String(env.PHONE_USAGE_FILE).trim())
    : resolveFarmStateFile('phone-usage.jsonl', env),
  verifyEventsFile = String(env?.SIGNUP_EVENT_SPOOL || '').trim()
    ? nodePath.resolve(String(env.SIGNUP_EVENT_SPOOL).trim())
    : resolveFarmStateFile('verification-events.jsonl', env),
  nowMs = Date.now(),
} = {}) {
  const devWindowHours = Math.max(1, Math.min(24 * 365, Number(env.SMS_DEVICE_WINDOW_HOURS || env.SIGNUP_USAGE_HOURS || 168) || 168));
  const devVerifyLimit = Math.max(1, Number(env.SMS_DEVICE_VERIFY_LIMIT || 2) || 2);
  const devCutoff = nowMs - devWindowHours * 3600 * 1000;

  const serverUsage = new Map();
  if (Array.isArray(duItems)) {
    const add = (key, v) => {
      if (key !== undefined && key !== null && String(key).trim()) {
        serverUsage.set(String(key).trim(), v);
      }
    };
    for (const item of duItems) {
      if (!item || typeof item !== 'object') continue;
      const byFlow = Array.isArray(item.by_flow) ? item.by_flow : [];
      const flowVerified = byFlow.reduce((sum, z) => sum + Number(z?.verified ?? z?.page_advanced ?? z?.verified_count ?? 0), 0);
      const flowQuota = byFlow.reduce((sum, z) => sum + Number(z?.quota || 0), 0);
      const topVerified = Number(item.verified ?? item.page_advanced ?? item.verified_count ?? 0);
      const v = {
        sent: Number(item.sent || 0),
        received: Number(item.received || 0),
        quota: Math.max(Number(item.quota || 0), flowQuota),
        verified: Math.max(topVerified, flowVerified),
        by_flow: byFlow,
      };
      add(item.device_number, v);
      add(item.sys_device_uid, v);
      add(item.device_id, v);
      add(item.sn, v);
    }
  }

  const localUsage = new Map();
  const badDevs = new Set();
  for (const x of (Array.isArray(recentItems) ? recentItems : [])) {
    if (!x || typeof x !== 'object') continue;
    const key = String(x.device_number || x.sys_device_uid || '');
    if (!key) continue;
    localUsage.set(key, (localUsage.get(key) || 0) + 1);
    if (/smc_unreachable|not_transmitted|device_no_sim/i.test(String(x.result_message || ''))) badDevs.add(key);
  }

  const quota7d = new Set();
  const spoolEventsByKey = new Map();
  const usageEventsByKey = new Map();
  const seenEventIds = new Set();

  try {
    for (const line of fs.readFileSync(verifyEventsFile, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try {
        const j = JSON.parse(line);
        if (!j || typeof j !== 'object' || Array.isArray(j)) continue;
        const evId = String(j.event_id || j.eventId || '').trim();
        if (evId) {
          if (seenEventIds.has(evId)) continue;
          seenEventIds.add(evId);
        }
        const ts = Date.parse(String(j.occurred_at || j.occurredAt || j.ts || ''));
        if (!Number.isFinite(ts) || ts < devCutoff || ts > nowMs + 60_000) continue;
        const keys = [...new Set(
          [j.device_id, j.deviceId, j.sender_device_id, j.senderDeviceId, j.scan_device_sn, j.scanDeviceSn, j.device]
            .map((v) => String(v || '').trim())
            .filter(Boolean)
        )];
        if (!keys.length) continue;
        const evType = String(j.event_type || j.eventType || '').trim();
        const reason = String(j.reason || '').trim();
        if (evType === 'quota') {
          for (const k of keys) quota7d.add(k);
        } else if (evType === 'page_advanced' && reason === 'verified') {
          const evObj = {
            tsMs: ts,
            taskId: String(j.sms_task_id || j.taskId || '').trim(),
            target: String(j.target_number || j.targetNumber || '').trim(),
          };
          for (const k of keys) {
            if (!spoolEventsByKey.has(k)) spoolEventsByKey.set(k, []);
            spoolEventsByKey.get(k).push(evObj);
          }
        }
      } catch { /* ignore */ }
    }
  } catch { /* ignore */ }

  try {
    for (const line of fs.readFileSync(phoneUsageFile, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try {
        const j = JSON.parse(line);
        if (!j || typeof j !== 'object' || Array.isArray(j)) continue;
        if (j.kind === 'send' && j.device) {
          localUsage.set(String(j.device), (localUsage.get(String(j.device)) || 0) + 1);
        }
        const keys = [...new Set(
          [j.device_id, j.deviceId, j.device]
            .map((v) => String(v || '').trim())
            .filter(Boolean)
        )];
        if (!keys.length) continue;
        const ts = Date.parse(String(j.occurred_at || j.occurredAt || j.ts || ''));
        if (Number.isFinite(ts) && (ts < devCutoff || ts > nowMs + 60_000)) continue;
        const kind = String(j.kind || '').trim();
        const resStr = String(j.result || '').trim();
        if (kind === 'quota' || resStr === 'device-quota') {
          for (const k of keys) quota7d.add(k);
        } else if (
          (kind === 'page_advanced' && (!j.reason || String(j.reason) === 'verified'))
          || resStr === 'page-advanced'
          || resStr === 'delivered'
        ) {
          const taskId = String(j.task_id || j.taskId || '').trim();
          const target = String(j.target || j.phone || j.phoneE164 || '').trim();
          const isDup = keys.some((k) => (spoolEventsByKey.get(k) || []).some((sp) => {
            if (taskId && sp.taskId && taskId === sp.taskId) return true;
            if (Number.isFinite(ts) && Math.abs(ts - sp.tsMs) <= 5000) {
              if (!target || !sp.target || target === sp.target) return true;
            }
            return false;
          }));
          if (!isDup) {
            const evObj = { tsMs: ts, taskId, target };
            for (const k of keys) {
              if (!usageEventsByKey.has(k)) usageEventsByKey.set(k, []);
              usageEventsByKey.get(k).push(evObj);
            }
          }
        }
      } catch { /* ignore */ }
    }
  } catch { /* ignore */ }

  const keyOf = (x) => String(x.device_number || x.sys_device_uid || x.sn || x.device_id || '');
  const devKeysOf = (x) => [...new Set([x.device_id, x.device_number, x.sys_device_uid, x.sn].map((v) => String(v || '').trim()).filter(Boolean))];
  const verifiedCountOf = (x) => {
    const distinctLocal = new Set();
    let maxSrv = 0;
    for (const k of devKeysOf(x)) {
      for (const ev of (spoolEventsByKey.get(k) || [])) distinctLocal.add(ev);
      for (const ev of (usageEventsByKey.get(k) || [])) distinctLocal.add(ev);
      const s = serverUsage.get(k);
      if (s && Number(s.verified || 0) > maxSrv) maxSrv = Number(s.verified || 0);
    }
    return Math.max(distinctLocal.size, maxSrv);
  };

  const preferred = String(env.AG_PREFERRED_SIM || '').split(',').map((x) => x.trim()).filter(Boolean);
  const excluded = new Set(String(env.AG_EXCLUDE_SIM || '').split(',').map((x) => x.trim()).filter(Boolean));
  const country = String(env.AG_SIM_COUNTRY || 'VN').toUpperCase();
  const maxUses = Number(env.SMS_MAX_USES || 5);

  const usable = (Array.isArray(devs) ? devs : []).filter((x) => {
    if (!x || typeof x !== 'object') return false;
    const k = keyOf(x);
    const keys = devKeysOf(x);
    if (!k || keys.some((dk) => excluded.has(dk)) || x.online === false || x.frozen === true) return false;
    if (!String(x.sim_phone_number || '').trim()) return false;
    if (country && String(x.country_code || '').toUpperCase() !== country) return false;
    if (keys.some((dk) => badDevs.has(dk) || quota7d.has(dk))) return false;
    if (keys.some((dk) => Number(serverUsage.get(dk)?.quota || 0) > 0)) return false;
    if (verifiedCountOf(x) >= devVerifyLimit) return false;
    const localCnt = Math.max(0, ...keys.map((dk) => localUsage.get(dk) || 0));
    if (localCnt >= maxUses) return false;
    return true;
  });

  usable.sort((a, b) => {
    const av = verifiedCountOf(a), bv = verifiedCountOf(b);
    if (av !== bv) return av - bv;
    const aK = keyOf(a), bK = keyOf(b), as = serverUsage.get(aK) || {}, bs = serverUsage.get(bK) || {};
    return ((as.sent || 0) + (as.received || 0) + (localUsage.get(aK) || 0)) - ((bs.sent || 0) + (bs.received || 0) + (localUsage.get(bK) || 0));
  });
  const pref = preferred.map((sn) => usable.find((x) => devKeysOf(x).includes(sn))).filter(Boolean);
  const ordered = [...pref, ...usable.filter((x) => !pref.includes(x))];
  return { ordered, serverUsage, verifiedCountOf, keyOf, devWindowHours, devVerifyLimit };
}

const rec = {};
for (const line of fs.readFileSync(LEDGER_FILE, 'utf8').split('\n')) {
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
    fs.appendFileSync(LEDGER_FILE, JSON.stringify({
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
    B = await createAndStartProfile('gmailupqrB' + Date.now() + '-' + process.pid + '-' + attempt, proxy, { ...P, headless: resolveDefaultHeadless() });
    try {
      const pb = await B.getPage();
      target = await D.captureSmsTarget(pb, qrUrl, { log: (m) => log('[B] ' + m) });
    } catch (e) { log('[B] 异常: ' + String((e && e.message) || e).slice(0, 140)); }
    if (!target) { try { await B.stop(); } catch {} B = null; }
  }
  if (!target) throw new Error('浏览器 B 未抓到目标号码/正文');
  log('目标号码 ' + target.number + ' | 正文长度 ' + target.body.length);

  // 设备用量（默认 168h = 7 天）：排除 server/本地 quota、本地坏卡，以及 7 天内已达 2 次成功验证（page_advanced, reason=verified）的设备。
  const hours = Math.max(1, Math.min(2160, Number(process.env.SIGNUP_USAGE_HOURS || 168) || 168));
  let du = null;
  for (let i = 0; i < 6 && !du; i += 1) {
    du = await jsonFetch(EDGE + '/api/v1/frontend/device-usage?hours=' + hours + '&limit=1000');
    if (!du) { log('设备用量接口暂不可用，重试 ' + (i + 1)); await sleep(3000); }
  }
  const recent = (await jsonFetch(EDGE + '/api/v1/sms/tasks?limit=300')) || {};
  let devs = [];
  for (let i = 0; i < 8 && !devs.length; i += 1) {
    const dj = await jsonFetch(EDGE + '/api/v1/sms/sendable-devices?limit=400');
    devs = dj?.devices || [];
    if (!devs.length) { log('发信设备列表暂不可用，重试 ' + (i + 1)); await sleep(3000); }
  }
  const { ordered, keyOf, devVerifyLimit } = selectUplevelingSmsDevices({
    devs,
    duItems: du && Array.isArray(du.items) ? du.items : [],
    recentItems: recent.items || recent.tasks || [],
  });
  log('可用设备 ' + ordered.length + ' 台（窗口 ' + hours + 'h，7d 成功验证上限 ' + devVerifyLimit + ' 次）');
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
    if (reason === 'device-quota') {
      const quotaAt = new Date().toISOString();
      const quotaDevId = dev.device_id || keyOf(dev);
      const tid = rr.data && (rr.data.task_id || rr.data.id) ? String(rr.data.task_id || rr.data.id) : undefined;
      if (tracker && tracker.enabled) {
        tracker.quota({ deviceId: quotaDevId || undefined, senderDeviceId: quotaDevId || undefined, targetNumber: target.number, scope: 'unknown', reason: 'device_quota', flowType: 'gmail_upleveling', exitIp: rec.exitIp || '', taskId: tid, occurredAt: quotaAt });
      } else {
        appendLocalVerificationEvent(VERIFY_EVENTS_FILE, {
          event_type: 'quota',
          flow_type: 'gmail_upleveling',
          device_id: quotaDevId || undefined,
          sender_device_id: quotaDevId || undefined,
          sms_task_id: tid,
          target_number: target.number,
          scope: 'unknown',
          reason: 'device_quota',
          exit_ip: rec.exitIp || '',
          occurred_at: quotaAt,
        });
      }
    }
    process.exitCode = 6;
  } else {
    log('Gmail upleveling 通过 → ' + landed);
    const verifiedAt = new Date().toISOString();
    const verifiedDevId = dev.device_id || keyOf(dev);
    const tid = rr.data && (rr.data.task_id || rr.data.id) ? String(rr.data.task_id || rr.data.id) : undefined;
    if (tracker && tracker.enabled) {
      tracker.event({ eventType: 'page_advanced', deviceId: verifiedDevId || undefined, senderDeviceId: verifiedDevId || undefined, targetNumber: target.number, scope: 'target', reason: 'verified', flowType: 'gmail_upleveling', exitIp: rec.exitIp || '', taskId: tid, evidenceExcerpt: ('landed: ' + landed).slice(0, 500), occurredAt: verifiedAt });
    } else {
      appendLocalVerificationEvent(VERIFY_EVENTS_FILE, {
        event_type: 'page_advanced',
        flow_type: 'gmail_upleveling',
        device_id: verifiedDevId || undefined,
        sender_device_id: verifiedDevId || undefined,
        sms_task_id: tid,
        target_number: target.number,
        scope: 'target',
        reason: 'verified',
        exit_ip: rec.exitIp || '',
        evidence_excerpt: ('landed: ' + landed).slice(0, 500),
        occurred_at: verifiedAt,
      });
    }
    CRED.persistCredentials({ email: EMAIL, password, totpSecret: totp, exit: exitSn, profileId, via: 'gmail-upleveling-browser-qr' });
    const row = {
      ts: new Date().toISOString(), email: EMAIL, password, exit: exitSn, exitIp: rec.exitIp || '', exitOrg: rec.exitOrg || '', exitCity: rec.exitCity || '', exitRegion: rec.exitRegion || '',
      stage: 'final', gmailOk: true, gmailPending: false, totpSecret: totp, via: 'gmail-upleveling-browser-qr', profileId,
      nativeProfile: profileId, upleveling: { ok: true, via: 'browser-b-qr', phone: target.number, device: keyOf(dev) }, identity: rec.identity || undefined,
    };
    fs.appendFileSync(LEDGER_FILE, JSON.stringify(row) + '\n', { mode: 0o600 });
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
