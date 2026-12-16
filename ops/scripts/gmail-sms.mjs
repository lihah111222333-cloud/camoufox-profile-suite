// gmail-sms.mjs —— Gmail upleveling 走「短信」路径：
// 打开 → 若在 phone 页则点 Send SMS → 抓 {目标号码, 短信正文} → 停住不关
// 只读 + 一次点击；不发短信（发码由 phone-edge 侧单独做）。
import fs from 'node:fs';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EMAIL = process.env.V_EMAIL;
const PASS = process.env.V_PASS || '';
const SECRET = process.env.V_SECRET || '';
const EXIT_SN = process.env.EXIT_SN || '';
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const OUT = process.env.QR_OUT || '/tmp/gmail-sms';
const HOLD_MIN = Number(process.env.HOLD_MIN || 30);
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });
if (!EMAIL) { console.error('缺 V_EMAIL'); process.exit(2); }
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
const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
const r = await AP.openAccountBrowser({ email: EMAIL, proxy: entry.replace('socks5h://', 'socks5://'), options: P, log });
const b = r.session;
const page = await b.getPage();
log('profile ' + r.profileId + ' | ' + (r.reused ? '复用' : '新建'));

// 网络层双保险：抓 RPC 响应里的号码/正文
const netHits = [];
page.on('response', async (resp) => {
  try {
    const u = resp.url();
    if (!/googleapis|google\.com/i.test(u)) return;
    const ct = String(resp.headers()['content-type'] || '');
    if (!/json|text/i.test(ct)) return;
    const body = await resp.text().catch(() => '');
    if (!body) return;
    if (/\+84\d{8,10}|G-\d{6}|verification code/i.test(body)) {
      netHits.push({ url: u.slice(0, 120), body: body.slice(0, 800) });
      log('NET 命中: ' + u.slice(0, 90));
    }
  } catch { /* ignore */ }
});

let closing = false;
async function graceful(reason) {
  if (closing) return; closing = true;
  log('收尾（' + reason + '）：保存登录态再关浏览器');
  try { await AP.saveLoginState(b, { page }).catch(() => null); await b.stop(); } catch { /* ignore */ }
  process.exit(0);
}
process.on('SIGINT', () => graceful('SIGINT'));
process.on('SIGTERM', () => graceful('SIGTERM'));

await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
await page.waitForTimeout(7000);
let p = String(await page.evaluate(() => location.pathname).catch(() => ''));
let t = String(await page.evaluate(() => (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').slice(0, 400)).catch(() => ''));
log('落点: ' + p);
log('文本: ' + t.slice(0, 300));

if (/\/mail\/u\//.test(p)) { log('✅ 已在收件箱，无需验证'); await graceful('inbox'); }

// 未登录 → 登录
if (!/uplevelingstep|challenge|signin/i.test(p)) {
  log('未登录，走登录');
  const p0 = await F.loginWithTotp(page, { email: EMAIL, password: PASS, secret: SECRET, log: (m) => log('  ' + m) });
  log('登录后 path=' + p0);
  await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
  await page.waitForTimeout(7000);
  p = String(await page.evaluate(() => location.pathname).catch(() => ''));
  t = String(await page.evaluate(() => (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').slice(0, 400)).catch(() => ''));
  log('落点: ' + p);
}

// 还在选择页 → 点 Scan QR code 之外，直接找 Send SMS / phone 选项
async function tryClick(patterns, label) {
  for (const re of patterns) {
    const el = page.locator('div[role="link"], li[role="link"], div[role="button"], button, span')
      .filter({ hasText: re }).first();
    if (await el.count().catch(() => 0)) {
      try { await el.click({ timeout: 10000 }); log('点了 ' + label + ' (' + re + ')'); await page.waitForTimeout(4000); return true; }
      catch { /* next */ }
    }
  }
  return false;
}

// 如果在选择页，先进 phone 分支
if (/uplevelingstep\/selection/i.test(p)) {
  await tryClick([/Verify your phone number/i, /phone number/i], 'Verify your phone number');
}

// 找 Send SMS
let clickedSend = false;
for (let i = 0; i < 12 && !clickedSend; i += 1) {
  clickedSend = await tryClick([/^Send SMS$/i, /Send SMS/i, /Send text/i], 'Send SMS');
  if (!clickedSend) {
    await page.waitForTimeout(3000);
    p = String(await page.evaluate(() => location.pathname).catch(() => ''));
    t = String(await page.evaluate(() => (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').slice(0, 500)).catch(() => ''));
    if (/\/mail\/u\//.test(p)) { log('✅ 已进收件箱'); await graceful('inbox'); }
    log('等待 Send SMS… path=' + p);
  }
}

// 抓取号码 + 正文
async function grab() {
  const text = String(await page.evaluate(() => (document.body ? document.body.innerText : '')).catch(() => ''));
  const flat = text.replace(/\s+/g, ' ');
  const num = (flat.match(/\+?84[\s\-]?(\d[\s\-]?){8,10}/) || [])[0] || '';
  const code = (flat.match(/G-[A-Z0-9]{4,8}/i) || [])[0] || '';
  const body = (flat.match(/Your Google verification code is[^.]{0,40}/i) || [])[0] || '';
  return { num, code, body, snippet: flat.slice(0, 500) };
}
const g = await grab();
log('=== 抓取结果 ===');
log('目标号码: ' + (g.num || '(未匹配)'));
log('验证码: ' + (g.code || '(未匹配)'));
log('正文: ' + (g.body || '(未匹配)'));
log('页面片段: ' + g.snippet);
fs.writeFileSync(OUT + '/sms-target.json', JSON.stringify({ at: new Date().toISOString(), ...g, netHits }, null, 2));
log('已写入 ' + OUT + '/sms-target.json');
if (netHits.length) log('网络层命中 ' + netHits.length + ' 条（可能含号码/正文）');

const shot = OUT + '/after-send-' + Date.now() + '.png';
await page.screenshot({ path: shot }).catch(() => {});
log('截图: ' + shot);

log('=== 停住 ' + HOLD_MIN + ' 分钟不关闭，等待发码与页面推进 ===');
const deadline = Date.now() + HOLD_MIN * 60 * 1000;
let last = p;
while (Date.now() < deadline) {
  await page.waitForTimeout(5000);
  const pp = String(await page.evaluate(() => location.pathname).catch(() => ''));
  if (pp !== last) { log('path → ' + pp); last = pp; }
  if (/\/mail\/u\//.test(pp)) { log('✅ 验证通过，已进收件箱'); break; }
}
const fp = String(await page.evaluate(() => location.pathname).catch(() => ''));
log('FINAL path=' + fp);
const g2 = await grab();
log('最终抓取: num=' + (g2.num || '-') + ' code=' + (g2.code || '-'));
fs.writeFileSync(OUT + '/sms-target.json', JSON.stringify({ at: new Date().toISOString(), ...g2, netHits, finalPath: fp }, null, 2));
try { await AP.saveLoginState(b, { page }); log('登录态已保存'); } catch { /* ignore */ }
await page.waitForTimeout(20000).catch(() => {});
await graceful('done');
