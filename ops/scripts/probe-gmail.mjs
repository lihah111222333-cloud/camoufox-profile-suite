// probe-gmail.mjs —— 探针：登录 dwkt 账号，看 Gmail upleveling 是二维码还是短信
// 只读：不提交任何表单、不发短信、不点 Send SMS。
import fs from 'node:fs';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EMAIL = process.env.V_EMAIL;
const PASS = process.env.V_PASS || '';
const SECRET = process.env.V_SECRET || '';
const EXIT_SN = process.env.EXIT_SN || '';
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const OUT = process.env.QR_OUT || '/tmp/gmail-probe';
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });
if (!EMAIL || !PASS) { console.error('缺 V_EMAIL / V_PASS'); process.exit(2); }
fs.mkdirSync(OUT, { recursive: true });

const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');

let entry = '';
if (EXIT_SN) {
  try {
    const raw = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
    const it = (JSON.parse(raw).items || []).find((x) => x.sn === EXIT_SN);
    entry = (it && it.scanner_entry) || '';
  } catch { /* ignore */ }
}
if (!entry) { log('拿不到隧道 entry（EXIT_SN=' + EXIT_SN + '）'); process.exit(3); }

const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
const r = await AP.openAccountBrowser({ email: EMAIL, proxy: entry.replace('socks5h://', 'socks5://'), options: P, log });
const b = r.session;
const page = await b.getPage();
log('profile ' + r.profileId + ' | ' + (r.reused ? '复用' : '新建'));

// 登录（有 2FA 会自动填 TOTP）
const p0 = await F.loginWithTotp(page, { email: EMAIL, password: PASS, secret: SECRET, log: (m) => log('  ' + m) });
log('登录后 path=' + p0);

// 打开 Gmail，等它落稳
await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
let last = '';
for (let i = 0; i < 25; i += 1) {
  await page.waitForTimeout(3000);
  const p = String(await page.evaluate(() => location.pathname).catch(() => ''));
  const t = String(await page.evaluate(() => (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').slice(0, 400)).catch(() => ''));
  if (p !== last) { log('path=' + p + ' | ' + t.slice(0, 200)); last = p; }
  if (/\/mail\/u\//.test(p)) { log('已进收件箱 ✅'); break; }
  if (/verification|challenge|signin\/v2\/challenge/i.test(p) && i > 4) {
    log('停在验证页: ' + p);
    const shot = OUT + '/gmail-' + Date.now() + '.png';
    await page.screenshot({ path: shot }).catch(() => {});
    log('截图: ' + shot);
    log('页面文本: ' + t);
    break;
  }
}
const finalPath = String(await page.evaluate(() => location.pathname).catch(() => ''));
const finalText = String(await page.evaluate(() => (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').slice(0, 600)).catch(() => ''));
log('FINAL path=' + finalPath);
log('FINAL text=' + finalText);
const shot2 = OUT + '/gmail-final.png';
await page.screenshot({ path: shot2 }).catch(() => {});
log('最终截图: ' + shot2);
log('浏览器保持 120 秒后关闭');
await page.waitForTimeout(120000).catch(() => {});
try { await b.stop(); } catch { /* ignore */ }
process.exit(0);
