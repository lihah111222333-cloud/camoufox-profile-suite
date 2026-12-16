// gmail-scan.mjs —— Gmail upleveling 走「扫码」路径：
// 登录 → 开 Gmail → 在 /uplevelingstep/selection 点 "Scan QR code" → 停住等手机扫屏幕
// 页面推进后记录结果；不点 Send SMS、不发短信。
import fs from 'node:fs';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EMAIL = process.env.V_EMAIL;
const PASS = process.env.V_PASS || '';
const SECRET = process.env.V_SECRET || '';
const EXIT_SN = process.env.EXIT_SN || '';
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const OUT = process.env.QR_OUT || '/tmp/gmail-scan';
const HOLD_MIN = Number(process.env.HOLD_MIN || 10);
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });
if (!EMAIL || !PASS) { console.error('缺 V_EMAIL / V_PASS'); process.exit(2); }
fs.mkdirSync(OUT, { recursive: true });

const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');
const QRm = await import(ROOT + '/farm/core/qr-verify.mjs');

let entry = '';
if (EXIT_SN) {
  try {
    const raw = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
    const it = (JSON.parse(raw).items || []).find((x) => x.sn === EXIT_SN);
    entry = (it && it.scanner_entry) || '';
  } catch { /* ignore */ }
}
if (!entry) { log('拿不到隧道 entry'); process.exit(3); }

const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
const r = await AP.openAccountBrowser({ email: EMAIL, proxy: entry.replace('socks5h://', 'socks5://'), options: P, log });
const b = r.session;
const page = await b.getPage();
log('profile ' + r.profileId + ' | ' + (r.reused ? '复用' : '新建'));

let closing = false;
async function graceful(reason) {
  if (closing) return; closing = true;
  log('收尾（' + reason + '）：保存登录态再关浏览器');
  try { await AP.saveLoginState(b, { page }).catch(() => null); await b.stop(); } catch { /* ignore */ }
  process.exit(0);
}
process.on('SIGINT', () => graceful('SIGINT'));
process.on('SIGTERM', () => graceful('SIGTERM'));

// 先判断是否已登录：profile 正常关闭会写回登录态，已登录时直接 signin 会跳转、找不到 identifier 输入框
await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
await page.waitForTimeout(7000);
let pNow = String(await page.evaluate(() => location.pathname).catch(() => ''));
let tNow = String(await page.evaluate(() => (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').slice(0, 200)).catch(() => ''));
log('打开 Gmail 落点: ' + pNow + ' | ' + tNow.slice(0, 120));
if (!/\/mail\/u\//.test(pNow) && !/uplevelingstep/i.test(pNow)) {
    log('未登录，走登录流程');
    await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
} else {
    log('已登录（或已在验证页），跳过登录');
}

// 等到 upleveling 选择页
let atSelection = false;
for (let i = 0; i < 20; i += 1) {
  await page.waitForTimeout(3000);
  const p = String(await page.evaluate(() => location.pathname).catch(() => ''));
  if (/uplevelingstep\/selection/i.test(p)) { atSelection = true; break; }
  if (/\/mail\/u\//.test(p)) { log('已直接进收件箱（无需验证）✅'); await graceful('inbox'); }
}
if (!atSelection) {
  log('没到选择页，当前: ' + String(await page.evaluate(() => location.pathname).catch(() => '')));
  await page.waitForTimeout(60000).catch(() => {});
  await graceful('no-selection');
}

// 点 "Scan QR code"
const scanBtn = page.locator('div[role="link"], li[role="link"], div[role="button"], button')
  .filter({ hasText: /Scan QR code|扫描二维码/i }).first();
if (!(await scanBtn.count().catch(() => 0))) {
  log('找不到 Scan QR code 选项');
  await page.waitForTimeout(60000).catch(() => {});
  await graceful('no-scan-option');
}
await scanBtn.click({ timeout: 10000 }).catch(() => {});
await page.waitForTimeout(5000);
const afterClick = String(await page.evaluate(() => location.pathname).catch(() => ''));
log('点完 Scan QR code → ' + afterClick);
const shot = OUT + '/gmail-qr-' + Date.now() + '.png';
await page.screenshot({ path: shot }).catch(() => {});
log('截图: ' + shot);
log('=== 现在用 iPhone 相机扫电脑屏幕上的二维码 ===');
// 点击后等 3 秒，直接解码一次二维码（不重试，避免阻塞后续流程）
try {
  await pa.waitForTimeout(3000);
  const { decodeQrFromPage } = QRm;
  const qrUrl = await decodeQrFromPage(pa);
  if (qrUrl) {
    fs.writeFileSync('/tmp/qr-url.txt', qrUrl);
    log('QR_URL_FILE /tmp/qr-url.txt len=' + qrUrl.length);
  } else {
    log('未解到二维码（可能需要多等一会）');
  }
} catch (e) { log('取 QR URL 失败: ' + String(e && e.message || e).slice(0, 100)); }

const deadline = Date.now() + HOLD_MIN * 60 * 1000;
let lastPath = afterClick;
while (Date.now() < deadline) {
  await page.waitForTimeout(4000);
  const p = String(await page.evaluate(() => location.pathname).catch(() => ''));
  const t = String(await page.evaluate(() => (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').slice(0, 200)).catch(() => ''));
  if (p !== lastPath) { log('path → ' + p + ' | ' + t.slice(0, 120)); lastPath = p; }
  if (/\/mail\/u\//.test(p)) { log('✅ 验证通过，已进收件箱'); break; }
  if (/phone|sms/i.test(p) && i > 0) { log('转到短信验证页: ' + p); break; }
}
const fp = String(await page.evaluate(() => location.pathname).catch(() => ''));
log('FINAL path=' + fp);
try { await AP.saveLoginState(b, { page }); log('登录态已保存'); } catch { /* ignore */ }
await page.waitForTimeout(30000).catch(() => {});
await graceful('done');
