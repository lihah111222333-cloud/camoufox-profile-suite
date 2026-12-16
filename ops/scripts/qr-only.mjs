// qr-only.mjs —— 只走到「出码」这一步，供手机相机扫码验证插件链路使用。
//
// 与 batch_sms.mjs 的区别：
//   - 不投递 URL 给设备（YT_DIRECT 那条路已证伪：accounts.google.com 无 AASA，YouTube 认领不了）
//   - 不发短信、不建 SMS 任务、不碰 phone-edge 的号池
//   - 拿到二维码后裁剪放大存成 PNG，并保持浏览器存活，等外部扫码
//
// 用法：
//   EXIT_ENTRY='socks5h://scanner+SN:PASS@relay.cnetios.cc:11001' \
//   QR_OUT=/tmp/qr-out HOLD_MIN=12 node ops/scripts/qr-only.mjs
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const require = createRequire(import.meta.url);
const jsQR = require('jsqr');
const { PNG } = require('pngjs');

const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const S = await import(ROOT + '/farm/src/gmail/qr-signup.mjs');
const QRm = await import(ROOT + '/farm/core/qr-verify.mjs');
// ★ 2026-12-14 补：qr-only 原来只走到出码就退出，扫码验证通过后从不执行 finishSignup，
//   导致「设备验证通过但账号从未创建」（实测 Google 回 "Couldn't find this account"）。
//   现在扫码后继续走完：finishSignup → 绑 2FA → 确认 Gmail → 凭据落权威源 → 账本写 final。
const V = await import(ROOT + '/farm/core/gmail-phone-verify.mjs');
const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');
const CRED = await import(ROOT + '/farm/core/credentials.mjs');
const UP = await import(ROOT + '/farm/core/gmail-upleveling.mjs');
const { resolveFarmStateFile } = await import(ROOT + '/farm/core/state-dir.mjs');

const OUT = process.env.QR_OUT || '/tmp/qr-out';
const HOLD_MIN = Number(process.env.HOLD_MIN || 12);
const KEEP_OPEN = process.env.KEEP_OPEN === '1';
const ENTRY = String(process.env.EXIT_ENTRY || '');
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
let tracker = null; // 可选建号追踪；SIGNUP_TRACKING=1 才初始化
let lastSms = null;
let currentFlow = 'qr_outbound_sms';
let trackingExitSn = '';
let trackingExitIp = '';
let trackingScanSn = String(process.env.YTV_SCAN_SN || '').trim();

if (!ENTRY) { console.error('缺 EXIT_ENTRY'); process.exit(2); }
fs.mkdirSync(OUT, { recursive: true });

const PROFILE_OPTS = {
  os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh',
  humanize: false, window: [1360, 900],
  firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
};

/** 用 jsQR 的定位结果把二维码从整页截图里裁出来并放大，避免相机扫不动 */
function cropQr(shotBuf, outPath, scale = 6) {
  const src = PNG.sync.read(shotBuf);
  const found = jsQR(new Uint8ClampedArray(src.data), src.width, src.height);
  if (!found || !found.location) return null;
  const pts = [found.location.topLeftCorner, found.location.topRightCorner,
               found.location.bottomRightCorner, found.location.bottomLeftCorner];
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const p of pts) {
    minX = Math.min(minX, p.x); maxX = Math.max(maxX, p.x);
    minY = Math.min(minY, p.y); maxY = Math.max(maxY, p.y);
  }
  const pad = Math.round(Math.max(maxX - minX, maxY - minY) * 0.12);
  const x0 = Math.max(0, Math.floor(minX) - pad);
  const y0 = Math.max(0, Math.floor(minY) - pad);
  const x1 = Math.min(src.width - 1, Math.ceil(maxX) + pad);
  const y1 = Math.min(src.height - 1, Math.ceil(maxY) + pad);
  const w = x1 - x0 + 1, h = y1 - y0 + 1;
  const dst = new PNG({ width: w * scale, height: h * scale });
  for (let y = 0; y < h * scale; y += 1) {
    for (let x = 0; x < w * scale; x += 1) {
      const sx = x0 + Math.floor(x / scale);
      const sy = y0 + Math.floor(y / scale);
      const si = (src.width * sy + sx) << 2;
      const di = (dst.width * y + x) << 2;
      dst.data[di] = src.data[si];
      dst.data[di + 1] = src.data[si + 1];
      dst.data[di + 2] = src.data[si + 2];
      dst.data[di + 3] = 255;
    }
  }
  const buf = PNG.sync.write(dst);
  fs.writeFileSync(outPath, buf);
  return { width: dst.width, height: dst.height };
}

function resolveQrSpoolFile(env = process.env) {
  const explicit = String(env?.SIGNUP_EVENT_SPOOL || '').trim();
  return explicit ? path.resolve(explicit) : resolveFarmStateFile('verification-events.jsonl', env);
}

/** 验证通过必须写入 page_advanced (reason=verified) 事件（AGENTS.md §8） */
function emitQrPageAdvanced({
  tracker: tr = tracker,
  spoolFile = resolveQrSpoolFile(),
  lastSms: sms = lastSms,
  scanSn = trackingScanSn,
  exitIp = trackingExitIp,
  flowType = currentFlow,
  advancedPath = '',
  occurredAt = new Date().toISOString(),
  env = process.env,
} = {}) {
  const senderId = (sms && (sms.deviceId || sms.deviceNumber || sms.deviceUid)) || undefined;
  const fallbackSn = String(scanSn || env?.YTV_SCAN_SN || '').trim();
  const deviceId = senderId || fallbackSn || undefined;
  const resolvedFlow = String(flowType || 'qr_outbound_sms').slice(0, 32);
  const excerpt = advancedPath ? ('page advanced: ' + advancedPath).slice(0, 500) : undefined;
  if (tr && tr.enabled) {
    return tr.event({
      eventType: 'page_advanced',
      deviceId,
      senderDeviceId: senderId,
      targetNumber: (sms && sms.phoneNumber) || undefined,
      taskId: (sms && sms.taskId) ? String(sms.taskId) : undefined,
      scanSn: fallbackSn || undefined,
      exitIp: exitIp || undefined,
      scope: 'target',
      reason: 'verified',
      flowType: resolvedFlow,
      evidenceExcerpt: excerpt,
      occurredAt,
    });
  }
  try {
    fs.mkdirSync(path.dirname(spoolFile), { recursive: true, mode: 0o700 });
    fs.appendFileSync(spoolFile, JSON.stringify({
      ts: occurredAt,
      kind: 'event',
      run_id: '',
      event_type: 'page_advanced',
      flow_type: resolvedFlow,
      device_id: deviceId,
      sender_device_id: senderId,
      sms_task_id: (sms && sms.taskId) ? String(sms.taskId) : undefined,
      target_number: (sms && sms.phoneNumber) || undefined,
      scope: 'target',
      reason: 'verified',
      exit_ip: exitIp || undefined,
      scan_device_sn: fallbackSn || undefined,
      evidence_excerpt: excerpt,
      occurred_at: occurredAt,
    }) + '\n', { mode: 0o600 });
  } catch { /* 本地审计写失败不改变主流程 */ }
  return '';
}

const stamp = Date.now();
const presetUser = S.randomUsername();
const presetPass = S.randomPassword();
const email = presetUser + '@gmail.com';
log('账号预生成 ' + email);

// 可选追踪：默认关闭；关闭时不探测、不发请求，原脚本行为不变。
if (process.env.SIGNUP_TRACKING === '1') {
  try {
    const ST = await import(ROOT + '/farm/core/signup-tracker.mjs');
    const msn = /scanner\+([A-Z0-9]+):/.exec(ENTRY);
    trackingExitSn = msn ? msn[1] : '';
    trackingExitIp = '';
    try { trackingExitIp = await ST.probeSocksExitIp(ENTRY); } catch { /* best effort */ }
    trackingScanSn = String(process.env.YTV_SCAN_SN || '').trim();
    if (!trackingScanSn) {
      try {
        const ctrl = process.env.YTV_CTRL || 'http://127.0.0.1:19081';
        const pr = await fetch(ctrl + '/ping', { signal: AbortSignal.timeout(5000) });
        const pj = await pr.json();
        trackingScanSn = String((pj && pj.sn) || '').trim();
      } catch { /* ignore */ }
    }
    tracker = ST.createSignupTracker({
      edgeBase: process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18082',
      log,
    });
    if (tracker && tracker.enabled) {
      tracker.start({
        email,
        profileId: AP.profileIdForAccount(email),
        exitSn: trackingExitSn,
        exitIp: trackingExitIp,
        scanSn: trackingScanSn,
        batchId: process.env.SIGNUP_BATCH_ID || '',
      });
    }
  } catch (e) {
    log('建号追踪初始化失败（继续）：' + String((e && e.message) || e).slice(0, 120));
    tracker = null;
  }
}

const { session } = await AP.openAccountBrowser({
  email,
  proxy: ENTRY.replace('socks5h://', 'socks5://'),
  options: PROFILE_OPTS,
  log: (m) => log('  ' + m),
});
const pa = await session.getPage();

// 统一优雅退出：保存登录态后再停浏览器，避免 App 显示“上次异常退出”。
let closing = false;
async function graceful(reason, code = 0) {
  if (closing) return;
  closing = true;
  log('收尾（' + reason + '）：保存登录态并关闭浏览器');
  if (tracker) {
    try {
      const status = reason === 'done' ? 'succeeded' : ((code === 130 || code === 143) ? 'aborted' : 'failed');
      tracker.finish(status, status === 'succeeded' ? {} : { errorCode: reason, errorMessage: reason });
      await tracker.flush(1500);
    } catch { /* 追踪失败不影响收尾 */ }
  }
  try { await AP.saveLoginState(session, { page: pa }); } catch { /* ignore */ }
  if (KEEP_OPEN && code !== 130 && code !== 143) {
    log('KEEP_OPEN=1：登录态已保存，浏览器保持打开，不退出');
    await new Promise(() => {});
  }
  try { await session.stop(); } catch { /* ignore */ }
  log('登录态已保存');
  process.exit(code);
}
process.on('SIGINT', () => graceful('SIGINT', 130));
process.on('SIGTERM', () => graceful('SIGTERM', 143));

await S.assertFingerprintCoherent(pa, { log });

await pa.goto(
  'https://accounts.google.com/signup/v2/createaccount?flowName=GlifWebSignIn&flowEntry=SignUp',
  { waitUntil: 'domcontentloaded', timeout: 60000 },
);
// account chooser 前置处理：同 IP/设备在 Google 侧已有账号时会被拦到选择页
// 2026-12-14 实测：F71Q94LKGRY5 隧道触发该页，脚本卡在找姓名输入框直到超时崩溃
try { await S.handleAccountChooser(pa, { log: (m) => log('  ' + m), pickIndex: 2 }); }
catch (e) { log('chooser 处理异常（继续）: ' + String(e && e.message || e).slice(0, 120)); }
let filled;
try {
  filled = await S.fillSignupForm(pa, { log, username: presetUser, password: presetPass });
} catch (e) {
  try {
    const shotPath2 = path.join(OUT, 'fail-' + stamp + '.png');
    await pa.screenshot({ path: shotPath2 });
    const p = String(await pa.evaluate(() => location.pathname).catch(() => ''));
    const txt = String(await pa.evaluate(() => (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').slice(0, 400)).catch(() => ''));
    const stage = await S.domStage(pa).catch(() => 'unknown');
    log('FAIL_DIAG path=' + p + ' stage=' + stage + ' shot=' + shotPath2);
    log('FAIL_TEXT ' + txt);
    fs.writeFileSync(path.join(OUT, 'fail-' + stamp + '.json'), JSON.stringify({ path: p, stage, text: txt, err: String(e && e.message || e).slice(0, 300) }, null, 2));
  } catch (e2) { log('诊断也失败: ' + String(e2 && e2.message || e2)); }
  throw e;
}
if (filled.email !== email) {
  log('用户名被占用，实际=' + filled.email + '，放弃本单');
  await graceful('username-taken', 3);
}
// 建号落账：填表成功即把凭据写进账本。
// 2026-12-13 上一单的教训：只记了邮箱、丢了 password/identity，号即使建成也拿不回来。
const LEDGER = resolveFarmStateFile('accounts-qr.jsonl');
try {
  fs.appendFileSync(LEDGER, JSON.stringify({
    ts: new Date().toISOString(),
    email: filled.email,
    password: filled.password,
    identity: filled.identity,
    stage: 'form-filled',
    source: 'qr-only',
  }) + String.fromCharCode(10), { mode: 0o600 });
  log('凭据已落账（email / password / identity）');
} catch (e) {
  log('落账失败: ' + String(e && e.message || e));
}

await S.resolveUsernameIfTaken(pa, { log });
await pa.waitForTimeout(3000);

let qr = '';
for (let i = 1; i <= 6 && !qr; i += 1) {
  qr = await QRm.waitForQr(pa, { log });
  if (!qr) { log('第 ' + i + ' 次没解到二维码，5 秒后重试'); await pa.waitForTimeout(5000); }
}
if (!qr) { log('没拿到二维码'); await graceful('no-qr', 4); }

// 只记录域名，不记录 token 本体
let host = '';
try { host = new URL(qr).host; } catch { host = '(unparsable)'; }
log('出码成功 host=' + host + ' len=' + qr.length);
// ★ 把完整二维码 URL 写文件，供外部调插件 /open 投递（跳过相机扫码）
try {
  fs.writeFileSync('/tmp/qr-url.txt', qr);
  log('QR_URL_FILE /tmp/qr-url.txt len=' + qr.length);
} catch (e) { log('写 QR URL 失败: ' + String(e && e.message || e)); }


const shotPath = path.join(OUT, 'page-' + stamp + '.png');
const bigPath = path.join(OUT, 'qr-' + stamp + '.png');
const shot = await pa.screenshot({ type: 'png', path: shotPath });
const dim = cropQr(shot, bigPath, 6);
log('QR_READY ' + bigPath + ' ' + JSON.stringify(dim || {}));
if (tracker) tracker.stage('qr_ready');
fs.writeFileSync(path.join(OUT, 'status.json'), JSON.stringify({
  email, qrHost: host, qrPath: bigPath, shotPath, dim, at: new Date().toISOString(),
}, null, 2));

// 静默扫码：把二维码直接交给手机上的 YTVerify /sv2；插件不可用时保留手动扫码窗口。
let autoQr = null;
if (process.env.NO_AUTO_SV2 === '1') {
  log('NO_AUTO_SV2=1：跳过自动 /sv2，停在二维码页等手动扫码');
} else {
try {
  autoQr = await UP.verifyQrWithPlugin({
    qrUrl: qr,
    ctrlBase: process.env.YTV_CTRL || 'http://127.0.0.1:19081',
    edgeBase: process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18082',
    sv2Query: process.env.SV2_EXP || '',
    timeoutMs: Math.max(60000, HOLD_MIN * 60 * 1000 - 30000),
    log: (m) => log('  ' + m),
    onSms: (m) => {
      lastSms = m;
      if (tracker) tracker.sms({ direction: 'sent', deviceId: m.deviceId, taskId: m.taskId, phoneNumber: m.phoneNumber, taskStatus: m.taskStatus, matchMethod: 'task_id' });
    },
  });
  log('注册 QR 静默验证: ' + JSON.stringify(autoQr));
} catch (e) {
  log('注册 QR 静默验证异常: ' + String((e && e.message) || e).slice(0, 160));
}
}
if (autoQr && autoQr.reason === 'plugin_unavailable') {
  log('手机插件不可用，保留手动扫码窗口');
} else if (autoQr && !autoQr.ok) {
  log('自动扫码未完成，仍保留手动扫码窗口');
}
log('等待验证推进（最多 ' + HOLD_MIN + ' 分钟）；扫码成功后自动走完注册');

// 等页面离开 crossflowverification（扫码成功后 Google 会推进页面）
let advanced = '';
const deadline = Date.now() + HOLD_MIN * 60 * 1000;
while (Date.now() < deadline) {
  await pa.waitForTimeout(4000).catch(() => {});
  const path = String(await pa.evaluate(() => location.pathname).catch(() => ''));
  const text = String(await pa.evaluate(() => (document.body ? document.body.innerText : '')).catch(() => ''));
  if (/used too many times for verification|Try using another device to verify/i.test(text)) {
    log('设备验证次数达到 Google 上限：Try using another device to verify');
    if (tracker) tracker.quota({ deviceId: lastSms && lastSms.deviceId, targetNumber: lastSms && lastSms.phoneNumber, reason: 'device_quota', flowType: currentFlow, evidenceExcerpt: text.slice(0, 500), occurredAt: new Date().toISOString() });
    await graceful('device-quota', 6);
  }
  if (/couldn['’]t verify your info|Something went wrong and we couldn['’]t verify/i.test(text)) {
    log('Google 验证页报错：无法验证身份');
    await graceful('verify-failed', 7);
  }
  if (path && !/crossflowverification/i.test(path)) { advanced = path; break; }
}
if (!advanced) {
  log('超时：页面仍在验证页，未检测到扫码（本次不消耗账号，可重出码）');
  await graceful('scan-timeout', 0);
}
log('页面已推进 → ' + advanced + '，开始走完注册');
emitQrPageAdvanced({ advancedPath: advanced, flowType: currentFlow, occurredAt: new Date().toISOString() });

// 1) 完成注册（这一步才真正创建账号）
let totpSecret = '';
let gmailOk = false;
try {
  const fin = await V.finishSignup(pa, { log: (m) => log('  ' + m) });
  log('finishSignup → ' + JSON.stringify(fin));
} catch (e) {
  log('finishSignup 失败: ' + String(e && e.message || e).slice(0, 160));
}

// 2) 绑 2FA
try {
  const r2 = await F.bindTotp2fa(pa, { email, log: (m) => log('  ' + m) });
  if (r2 && r2.totpSecret) { totpSecret = r2.totpSecret; log('2FA 已绑定'); }
} catch (e) { log('2FA 绑定失败: ' + String(e && e.message || e).slice(0, 160)); }

// 3) 确认 Gmail 可用（含 upleveling 静默扫码）
let gmailMeta = null;
lastSms = null;
currentFlow = 'gmail_upleveling';
try {
  gmailMeta = await UP.verifyGmailUpleveling({
    page: pa,
    ctrlBase: process.env.YTV_CTRL || 'http://127.0.0.1:19081',
    edgeBase: process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18082',
    sv2Query: process.env.SV2_EXP || '',
    log: (m) => log('  ' + m),
    onSms: (m) => {
      lastSms = m;
      if (tracker) tracker.sms({ direction: 'sent', deviceId: m.deviceId, taskId: m.taskId, phoneNumber: m.phoneNumber, taskStatus: m.taskStatus, matchMethod: 'task_id' });
    },
  });
} catch (e) {
  log('Gmail upleveling 异常: ' + String((e && e.message) || e).slice(0, 160));
}
gmailOk = Boolean(gmailMeta && gmailMeta.ok);
if (gmailMeta) {
  log('Gmail 静默验证: ' + JSON.stringify(gmailMeta));
  if (gmailMeta.reason === 'device-quota' && tracker) tracker.quota({ deviceId: lastSms && lastSms.deviceId, targetNumber: lastSms && lastSms.phoneNumber, reason: 'device_quota', flowType: 'gmail_upleveling', evidenceExcerpt: 'Gmail upleveling device quota', occurredAt: new Date().toISOString() });
  if (gmailMeta.ok && gmailMeta.qrVerified) {
    emitQrPageAdvanced({ advancedPath: gmailMeta.path || '/mail/u/0/', flowType: 'gmail_upleveling', occurredAt: new Date().toISOString() });
  }
}
if (!gmailOk) {
  const p2 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
  if (/\/mail\/u\//.test(p2)) gmailOk = true;
}
log('Gmail ' + (gmailOk ? '可用' : '未确认'));

// 4) 凭据落权威源 + 账本 final
// 从 EXIT_ENTRY 里解析建号隧道 SN（socks5h://scanner+SN:PASS@host:port）
let exitSn = '';
try { const mm = /scanner\+([A-Z0-9]+):/.exec(ENTRY); exitSn = mm ? mm[1] : ''; } catch { /* ignore */ }
try {
  CRED.persistCredentials({ email, password: presetPass, totpSecret: totpSecret || '', exit: exitSn, profileId: '' });
} catch (e) { log('凭据落盘失败: ' + String(e && e.message || e).slice(0, 120)); }
try {
  fs.appendFileSync(LEDGER, JSON.stringify({
    ts: new Date().toISOString(), email, password: presetPass, identity: filled.identity,
    totpSecret: totpSecret || '', stage: 'final', gmailOk, via: 'qr-only+finish',
    exit: exitSn, exitIp: '',
  }) + String.fromCharCode(10), { mode: 0o600 });
  log('账本已写 final（gmailOk=' + gmailOk + ', 2FA=' + (totpSecret ? 'yes' : 'no') + '）');
} catch (e) { log('落账失败: ' + String(e && e.message || e)); }

log('走完：' + email + ' | Gmail=' + (gmailOk ? 'OK' : '?') + ' | 2FA=' + (totpSecret ? 'OK' : '-'));
// 优雅退出：保存登录态后再停浏览器，避免 App 显示异常退出。
await graceful('done', 0);
