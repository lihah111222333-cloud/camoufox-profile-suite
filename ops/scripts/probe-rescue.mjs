// probe-rescue.mjs —— 探针：用原 profile 打开，看 Google 是否还保留未完成的注册会话
// 只读探查，不提交任何表单，不改任何状态。
// 用法：V_EMAIL=... EXIT_SN=... node ops/scripts/probe-rescue.mjs
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EMAIL = process.env.V_EMAIL;
const EXIT_SN = process.env.EXIT_SN || '';
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });
if (!EMAIL || !EXIT_SN) { console.error('缺 V_EMAIL / EXIT_SN'); process.exit(2); }

const AP = await import(ROOT + '/farm/core/account-profile.mjs');

let entry = '';
try {
  const raw = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
  const it = (JSON.parse(raw).items || []).find((x) => x.sn === EXIT_SN);
  entry = (it && it.scanner_entry) || '';
} catch { /* ignore */ }
if (!entry) { log('拿不到隧道 entry'); process.exit(3); }

const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
const r = await AP.openAccountBrowser({ email: EMAIL, proxy: entry.replace('socks5h://', 'socks5://'), options: P, log });
const b = r.session;
const page = await b.getPage();
log('profile ' + r.profileId + ' | 原生 ' + r.nativeProfileId + ' | ' + (r.reused ? '复用' : '新建'));

async function probe(url, label) {
  await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
  await page.waitForTimeout(6000);
  const p = String(await page.evaluate(() => location.pathname).catch(() => ''));
  const t = String(await page.evaluate(() => (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').slice(0, 300)).catch(() => ''));
  log('[' + label + '] path=' + p);
  log('   text=' + t);
  return p;
}

// 1) 账号中心：看是否已登录
await probe('https://myaccount.google.com/', 'myaccount');
// 2) 注册页：看是否回到未完成的注册流程
await probe('https://accounts.google.com/signup/v2/createaccount?flowName=GlifWebSignIn&flowEntry=SignUp', 'signup');
// 3) Gmail
await probe('https://mail.google.com/', 'gmail');

log('探查完成，浏览器保持 60 秒后关闭');
await page.waitForTimeout(60000).catch(() => {});
try { await b.stop(); } catch { /* ignore */ }
process.exit(0);
