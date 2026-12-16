// finish-verified.mjs —— 把「已通过设备验证、但没绑 2FA / 没进 Gmail」的号走完
//
// 背景：qr-only.mjs 只走到出码，扫码验证通过后浏览器就停在 HOLD，
// 后续的 finishSignup / 绑 2FA / Gmail / 导出登录态 / 写账本都没做，号会白白浪费。
//
// 用法：
//   V_EMAIL=... V_PASS=... EXIT_SN=... node ops/scripts/finish-verified.mjs
//   HOLD_AFTER=1  跑完不关浏览器，停在收件箱（退出：touch /tmp/hold_quit_<profileId>）
//
// 步骤：复用/新建 profile → 密码登录 → finishSignup → 绑 2FA（取 secret + 备份码）
//       → 开 Gmail 确认可用 → 凭据落权威源 → 登录态落盘并导出 → 账本写 final
import fs from 'node:fs';
import { spawn } from 'node:child_process';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EMAIL = process.env.V_EMAIL;
const PASS = process.env.V_PASS || '';
const EXIT_SN = process.env.EXIT_SN || '';
const HOLD = process.env.HOLD_AFTER === '1';
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const LEDGER = ROOT + '/farm/state/accounts-qr.jsonl';
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });

if (!EMAIL || !PASS) { console.error('缺 V_EMAIL / V_PASS'); process.exit(2); }
if (!EXIT_SN) { console.error('缺 EXIT_SN（建号隧道，一账号一 IP，不允许静默换出口）'); process.exit(2); }

const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');
const V = await import(ROOT + '/farm/core/gmail-phone-verify.mjs');
const CRED = await import(ROOT + '/farm/core/credentials.mjs');

function ledgerRow(email) {
  const row = {};
  try {
    for (const line of fs.readFileSync(LEDGER, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try { const r = JSON.parse(line); if (r.email === email) Object.assign(row, r); } catch { /* skip */ }
    }
  } catch { /* none */ }
  return row;
}
function appendLedger(row) {
  try { fs.appendFileSync(LEDGER, JSON.stringify({ ts: new Date().toISOString(), ...row }) + '\n', { mode: 0o600 }); } catch { /* ignore */ }
}

// 出口：必须用建号那条，先验运营商/城市一致（HARD_IP_GUARD 同款纪律）
let entry = '';
try {
  const raw = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
  const it = (JSON.parse(raw).items || []).find((x) => x.sn === EXIT_SN);
  entry = (it && it.scanner_entry) || '';
} catch { /* ignore */ }
if (!entry) { log('拒绝打开：隧道 ' + EXIT_SN + ' 拿不到 scanner_entry'); process.exit(3); }
const curIp = (await curl(['-s', '--max-time', '15', '-x', entry, 'https://api.ipify.org'])).trim();
log('出口 ' + EXIT_SN + ' → ' + (curIp || 'FAIL'));

const profileId = AP.profileIdForAccount(EMAIL);
const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
const r = await AP.openAccountBrowser({ email: EMAIL, proxy: entry.replace('socks5h://', 'socks5://'), options: P, log });
const b = r.session;
const page = await b.getPage();
log('profile ' + r.profileId + ' | 原生 ' + r.nativeProfileId + ' | ' + (r.reused ? '复用' : '新建'));

let totpSecret = '';
let backupCodes = '';
let gmailOk = false;
let closing = false;
async function graceful(reason) {
  if (closing) return; closing = true;
  log('收尾（' + reason + '）：保存登录态再关浏览器');
  try { await AP.saveLoginState(b, { page }).catch(() => null); await b.stop(); } catch { /* ignore */ }
  process.exit(0);
}
process.on('SIGINT', () => graceful('SIGINT'));
process.on('SIGTERM', () => graceful('SIGTERM'));

try {
  // 1) 登录（新号没绑 2FA，secret 传空；遇到 2FA 页说明账里已有 2FA，从账本补）
  const row = ledgerRow(EMAIL);
  const secret0 = row.totpSecret || '';
  const path0 = await F.loginWithTotp(page, { email: EMAIL, password: PASS, secret: secret0, log });
  log('登录后 path=' + path0);

  // 2) 推进注册（欢迎页/自助验证页都算完成）
  try {
    const fin = await V.finishSignup(page, { log: (m) => log('  ' + m) });
    log('finishSignup → ' + JSON.stringify(fin));
  } catch (e) { log('finishSignup 跳过: ' + String(e && e.message || e).slice(0, 100)); }

  // 3) 绑 2FA（已绑过就跳过）
  if (!secret0) {
    try {
      const res = await F.bindTotp2fa(page, { email: EMAIL, log: (m) => log('  ' + m) });
      if (res && res.totpSecret) { totpSecret = res.totpSecret; log('2FA 已绑定'); }
    } catch (e) { log('2FA 绑定失败: ' + String(e && e.message || e).slice(0, 120)); }
  } else { totpSecret = secret0; log('账本已有 2FA，跳过绑定'); }

  // 4) 备份码
  if (totpSecret) {
    try { const bc = await F.fetchBackupCodes(page, { secret: totpSecret, log: (m) => log('  ' + m) }); backupCodes = (bc && (bc.codes || bc.text)) || ''; }
    catch (e) { log('备份码失败: ' + String(e && e.message || e).slice(0, 100)); }
  }

  // 5) 确认 Gmail 可用
  await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
  for (let i = 0; i < 20; i += 1) {
    await page.waitForTimeout(3000);
    const p = String(await page.evaluate(() => location.pathname).catch(() => ''));
    if (/\/mail\/u\//.test(p)) { gmailOk = true; break; }
    if (/verification|signin|challenge/i.test(p)) { log('Gmail 停在: ' + p); break; }
  }
  log('Gmail ' + (gmailOk ? '可用' : '未确认'));

  // 6) 凭据落权威源 + 账本写 final
  try { CRED.persistCredentials({ email: EMAIL, password: PASS, totpSecret, exit: EXIT_SN, profileId: r.nativeProfileId || r.profileId }); }
  catch (e) { log('凭据落盘失败: ' + String(e && e.message || e).slice(0, 100)); }
  appendLedger({ email: EMAIL, password: PASS, totpSecret: totpSecret || '', backupCodes,
    exit: EXIT_SN, exitIp: curIp, stage: 'final', gmailOk, via: 'qr-only+finish-verified',
    profileId: r.profileId, nativeProfile: r.nativeProfileId });
  log('账本已写 final（gmailOk=' + gmailOk + ', 2FA=' + (totpSecret ? 'yes' : 'no') + '）');

  // 7) 登录态落盘 + 导出
  try { await AP.saveLoginState(b, { page }); } catch { /* ignore */ }
  log('登录态已保存');
} catch (e) {
  log('失败: ' + String(e && e.message || e).slice(0, 200));
  appendLedger({ email: EMAIL, stage: 'finish-failed', error: String(e && e.message || e).slice(0, 200), exit: EXIT_SN, exitIp: curIp });
}

if (HOLD) {
  log('HOLD 中（停在当前页），退出请 touch /tmp/hold_quit_' + r.profileId);
  const quitFile = '/tmp/hold_quit_' + r.profileId;
  const iv = setInterval(() => {
    if (fs.existsSync(quitFile)) { clearInterval(iv); try { fs.unlinkSync(quitFile); } catch { /* ignore */ } graceful('hold_quit'); }
  }, 2000);
  setInterval(async () => { try { await AP.saveLoginState(b, { page }); } catch { /* ignore */ } }, 120000);
  await new Promise(() => {});
} else {
  await graceful('done');
}
