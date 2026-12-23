// gmail-upleveling.mjs —— Gmail upleveling 的静默扫码闭环。
// 流程：Gmail 选择页 → 点 Verify your phone number/Scan QR code → 解出 QR
//      → 交给本机 YTVerify /sv2（隐藏 WKWebView）→ 等 done
//      → 等 Gmail 落到 /mail/u/。
// 若 /sv2 进入 sms_required，则通过 phone-edge 设备池下发短信后继续等。
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url + '/../../');
const jsQR = require('jsqr');
const { PNG } = require('pngjs');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const DEFAULT_CTRL = process.env.YTV_CTRL || 'http://127.0.0.1:19081';
const DEFAULT_EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18082';
const PLUGIN_QR_TIMEOUT_MS = Number(process.env.GMAIL_QR_TIMEOUT_MS || 900000);
// phone-edge 的 sendable-devices 列表接口偶尔整段 502；此时仍可直接按已知 US 设备 UID 下发。
const FALLBACK_SMS_UIDS = String(process.env.SMS_DEVICE_UIDS || [
  '8f5b793b4c4f980a7ea50566dbcb5b5cc36babc0',
  '301d3747c50a1a3c3c456213139942b418df981a',
  '96593574f5cc7c63842578a7d9ddf5499a2caa10',
  'cc0dfef9c26c5f88b9cba443c3b5b8f73c6a70fc',
  '961e4b3c9b8b01e7ab1207bb017d2b2f94bc792a',
  'd4ec15973612b8f879b14548471087ea02f037d7',
  'd46029250de19ab73e20c42f1b9991d2603631c1',
  'dd11af99d095954d2c4bd821b44c16a6b8d736b5',
].join(',')).split(',').map((s) => s.trim()).filter(Boolean);

async function readJson(url, opts = {}, timeout = 10000) {
  try {
    const r = await fetch(url, { ...opts, signal: AbortSignal.timeout(timeout) });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* edge 可能返回非 JSON */ }
    return { status: r.status, json, text };
  } catch (e) {
    return { status: 0, json: null, text: String((e && e.message) || e) };
  }
}

async function edgeRequest(base, path, { method = 'GET', body = null, budgetMs = 90000 } = {}) {
  const deadline = Date.now() + budgetMs;
  for (;;) {
    const r = await readJson(base + path, {
      method,
      headers: body ? { 'content-type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    }, 25000);
    if (r.json && r.json.kind !== 'edge') return r.json;
    if (Date.now() >= deadline) return null;
    await sleep(5000);
  }
}

async function decodeQrFromPage(page) {
  for (let i = 0; i < 12; i += 1) {
    try {
      const buf = await page.screenshot({ type: 'png' });
      const png = PNG.sync.read(buf);
      const q = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
      if (q && q.data) return q.data;
    } catch { /* retry */ }
    await page.waitForTimeout(1500);
  }
  return '';
}

async function clickFirst(page, patterns) {
  for (const re of patterns) {
    const loc = page.locator('button:visible, div[role="button"]:visible, div[role="link"]:visible, a:visible, li[role="link"]:visible')
      .filter({ hasText: re }).first();
    if (await loc.count().catch(() => 0)) {
      try {
        await loc.click({ timeout: 10000 });
        await page.waitForTimeout(4000);
        return true;
      } catch { /* try next */ }
    }
  }
  return false;
}

async function sendSmsViaPool({ number, body, edgeBase, log, onSms }) {
  if (!number || !body) return false;
  const devRes = await edgeRequest(edgeBase, '/api/v1/sms/sendable-devices?channel=sms&limit=300', { budgetMs: 60000 });
  const all = (devRes && (devRes.devices || devRes.items)) || [];
  const rank = (d) => {
    const c = String(d.country_code || '').toUpperCase();
    if (c === 'US') return 0;
    if (['KH', 'TH', 'JP'].includes(c)) return 1;
    if (c === 'VN') return 2;
    return 3;
  };
  const devices = all
    .filter((d) => d && d.sys_device_uid && d.online !== false && d.frozen !== true)
    .map((d) => ({ ...d, _rank: rank(d) + (d.imessage_account_type === 'phone' || d.sim_phone_number ? 0 : 0.5) }))
    .sort((a, b) => a._rank - b._rank)
    .slice(0, 8);
  for (const uid of FALLBACK_SMS_UIDS) {
    if (!devices.some((d) => d.sys_device_uid === uid)) {
      devices.push({ sys_device_uid: uid, country_code: 'US', device_number: uid.slice(0, 8), _rank: 9 });
    }
  }
  log('SMS 候选设备: ' + devices.map((d) => (d.country_code || '?') + '/' + (d.device_number || d.sys_device_uid.slice(0, 8))).join(', '));
  for (const dev of devices) {
    const j = await edgeRequest(edgeBase, '/api/v1/sms/tasks', {
      method: 'POST',
      body: {
        sys_device_uid: dev.sys_device_uid,
        to_number: number,
        message_text: body,
        service_center: 'SMS',
      },
      budgetMs: 100000,
    });
    const id = j && (j.task_id || j.id);
    if (id) {
      log('SMS 已下发 task=' + id + ' device=' + (dev.country_code || '?') + '/' + (dev.device_number || '?'));
      try {
        if (typeof onSms === 'function') onSms({
          taskId: String(id),
          deviceId: dev.device_id || undefined,
          deviceNumber: dev.device_number || '',
          deviceUid: dev.sys_device_uid || '',
          phoneNumber: number,
          taskStatus: 'pending',
        });
      } catch { /* 追踪失败不影响发信 */ }
      return true;
    }
  }
  return false;
}

/** 把任意 devicephoneverification QR 交给 YTVerify /sv2，并处理 SMS 分支。 */
export async function verifyQrWithPlugin(opts = {}) {
  const { qrUrl, log = () => {}, onSms } = opts;
  const ctrlBase = opts.ctrlBase || DEFAULT_CTRL;
  const edgeBase = opts.edgeBase || DEFAULT_EDGE;
  if (!qrUrl) return { ok: false, reason: 'no-qr' };
  let sv2Url = ctrlBase + '/sv2?url=' + encodeURIComponent(qrUrl);
  if (opts.sv2Query) sv2Url += '&' + opts.sv2Query;
  const ping = await readJson(ctrlBase + '/ping', {}, 5000);
  if (!ping.json || ping.json.ok !== true) {
    log('YTVerify 控制面不可用: ' + (ping.text || '').slice(0, 80));
    return { ok: false, reason: 'plugin_unavailable' };
  }
  const started = await readJson(sv2Url, {}, 15000);
  if (!started.json || started.json.ok !== true) {
    log('sv2 启动失败: ' + (started.text || '').slice(0, 120));
    return { ok: false, reason: 'sv2-start-failed' };
  }
  let sentSms = false;
  let lastState = '';
  const deadline = Date.now() + (opts.timeoutMs || PLUGIN_QR_TIMEOUT_MS);
  while (Date.now() < deadline) {
    await sleep(2500);
    const st = await readJson(ctrlBase + '/sv2/state', {}, 8000);
    const d = st.json || {};
    if (d.state && d.state !== lastState) {
      lastState = d.state;
      log('sv2 → ' + d.state + (d.detail ? ' | ' + String(d.detail).slice(0, 100) : ''));
    }
    if (d.state === 'done') return { ok: true, state: 'done' };
    if (d.state === 'error') return { ok: false, reason: 'sv2-error', detail: d.detail || '' };
    if (d.state === 'sms_required' && !sentSms) {
      sentSms = await sendSmsViaPool({ number: d.phone, body: d.sms_text, edgeBase, log, onSms });
      if (!sentSms) return { ok: false, reason: 'sms-send-failed', phone: d.phone || '' };
    }
  }
  return { ok: false, reason: 'sv2-timeout', detail: lastState };
}

/**
 * 在当前 Gmail 页面完成 upleveling。
 * @param {{page:any, ctrlBase?:string, edgeBase?:string, log?:(...a:any[])=>void, pluginTimeoutMs?:number}} opts
 */
export async function verifyGmailUpleveling(opts = {}) {
  const { page, log = () => {} } = opts;
  const ctrlBase = opts.ctrlBase || DEFAULT_CTRL;
  const edgeBase = opts.edgeBase || DEFAULT_EDGE;
  if (!page) return { ok: false, reason: 'no-page' };

  await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
  let path = '';
  let atSelection = false;
  let atQr = false;
  const enterDeadline = Date.now() + 60000;
  while (Date.now() < enterDeadline) {
    await page.waitForTimeout(3000);
    path = String(await page.evaluate(() => location.pathname).catch(() => ''));
    if (/\/mail\/u\//.test(path)) { log('Gmail 已在收件箱'); return { ok: true, reason: 'already-inbox', path }; }
    if (/uplevelingstep\/selection/.test(path)) { atSelection = true; break; }
    if (/challenge\/iap\/qrcode/.test(path)) { atQr = true; break; }
  }
  if (!atSelection && !atQr) {
    log('Gmail 未到 upleveling 选择/QR 页: ' + path);
    return { ok: false, reason: 'unexpected-path', path };
  }

  const ping = await readJson(ctrlBase + '/ping', {}, 5000);
  if (!ping.json || ping.json.ok !== true) {
    log('YTVerify 控制面不可用: ' + (ping.text || '').slice(0, 80));
    return { ok: false, reason: 'plugin_unavailable' };
  }

  if (atSelection) {
    log('Gmail upleveling selection，点击手机验证入口');
    const clicked = await clickFirst(page, [/Scan QR code/i, /Verify your phone number/i]);
    if (!clicked) return { ok: false, reason: 'no-verify-option', path };
    const qrDeadline = Date.now() + 60000;
    while (Date.now() < qrDeadline) {
      await page.waitForTimeout(3000);
      path = String(await page.evaluate(() => location.pathname).catch(() => ''));
      const text = String(await page.evaluate(() => (document.body ? document.body.innerText : '')).catch(() => ''));
      if (/challenge\/iap\/qrcode/.test(path) || /Scan the QR code with your phone/i.test(text)) { atQr = true; break; }
      if (/Send SMS/i.test(text)) break;
    }
  }
  if (!atQr) {
    return { ok: false, reason: 'not-qr-page', path };
  }

  const qrUrl = await decodeQrFromPage(page);
  if (!qrUrl) return { ok: false, reason: 'qr-decode-failed', path };
  if (!/^https:\/\/accounts\.google\.com\/devicephoneverification\//.test(qrUrl)) {
    log('QR 不是 devicephoneverification: ' + qrUrl.slice(0, 120));
    return { ok: false, reason: 'unexpected-qr', qr: qrUrl.slice(0, 120) };
  }
  log('QR 已解码，交给 YTVerify /sv2');

  const pr = await verifyQrWithPlugin({ qrUrl, ctrlBase, edgeBase, log, timeoutMs: opts.pluginTimeoutMs, sv2Query: opts.sv2Query, onSms: opts.onSms });
  if (!pr.ok) return pr;

  log('sv2 done，等待 Gmail 进入收件箱');
  const inboxDeadline = Date.now() + 180000;
  while (Date.now() < inboxDeadline) {
    await page.waitForTimeout(3000);
    path = String(await page.evaluate(() => location.pathname).catch(() => ''));
    const text = String(await page.evaluate(() => (document.body ? document.body.innerText : '')).catch(() => ''));
    if (/\/mail\/u\//.test(path)) return { ok: true, reason: 'inbox', path, qrVerified: true };
    if (/used too many times for verification|Try using another device to verify/i.test(text)) return { ok: false, reason: 'device-quota', path };
    if (/couldn['’]t verify your info|Something went wrong and we couldn['’]t verify/i.test(text)) return { ok: false, reason: 'verify-failed', path };
    if (/devicephoneverification\/error/i.test(path)) return { ok: false, reason: 'verify-error', path };
  }
  return { ok: false, reason: 'inbox-not-reached', path };
}

export default { verifyQrWithPlugin, verifyGmailUpleveling };
