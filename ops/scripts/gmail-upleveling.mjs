// gmail-upleveling.mjs —— 对已注册账号执行 Gmail upleveling 静默验证。
//
// 用法:
//   V_EMAIL=fdys550439@gmail.com node ops/scripts/gmail-upleveling.mjs
// 环境:
//   PHONE_EDGE_BASE=127.0.0.1:18082  YTV_CTRL=http://127.0.0.1:19081
//   V_SN / EXIT_SN 可覆盖账本里的建号隧道；FARM_HEADLESS=1 可无头运行。
import fs from 'node:fs';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');
const UP = await import(ROOT + '/farm/core/gmail-upleveling.mjs');
const { resolveDefaultHeadless } = await import(ROOT + '/farm/core/env-matrix.js');
const EMAIL = process.env.V_EMAIL || '';
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18082';
const CTRL = process.env.YTV_CTRL || 'http://127.0.0.1:19081';
const LEDGER = ROOT + '/farm/state/accounts-qr.jsonl';
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
if (!EMAIL) { console.error('缺 V_EMAIL'); process.exit(2); }

const acct = {};
for (const line of fs.readFileSync(LEDGER, 'utf8').split('\n')) {
  if (!line.trim()) continue;
  try { const j = JSON.parse(line); if (j.email === EMAIL) Object.assign(acct, j); } catch {}
}
const PASS = process.env.V_PASS || acct.password || '';
const SECRET = process.env.V_SECRET || acct.totpSecret || '';

async function getJson(url) {
  // phone-edge 的 502 窗口实测可持续 55~90 秒；不要 5 次太快放弃。
  for (let i = 0; i < 18; i += 1) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(25000) });
      const text = await r.text();
      const j = JSON.parse(text);
      if (j && j.kind !== 'edge') return j;
    } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 7000));
  }
  return null;
}

let entry = process.env.EXIT_ENTRY || '';
const sn = process.env.V_SN || process.env.EXIT_SN || acct.exit || '';
if (!entry && sn) {
  const j = await getJson(EDGE + '/api/v1/frontend/tunnels?limit=400');
  const t = ((j && j.items) || []).find((x) => x.sn === sn);
  entry = (t && t.scanner_entry) || '';
}
if (!entry) { log('拿不到出口 entry（SN=' + sn + '）'); process.exit(3); }
log('profile ' + AP.profileIdForAccount(EMAIL) + ' | 出口 ' + sn);

const options = {
  os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh',
  humanize: false, headless: resolveDefaultHeadless(), window: [1360, 900],
  firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
};
let session = null;
let closing = false;
async function graceful(reason, code = 0) {
  if (closing) return;
  closing = true;
  log('收尾（' + reason + '）：保存登录态并关闭浏览器');
  try { if (session) await AP.saveLoginState(session, { page: await session.getPage().catch(() => null) }); } catch {}
  try { if (session) await session.stop(); } catch {}
  process.exit(code);
}
process.on('SIGINT', () => graceful('SIGINT', 130));
process.on('SIGTERM', () => graceful('SIGTERM', 143));

let code = 1;
try {
  const r = await AP.openAccountBrowser({ email: EMAIL, proxy: entry.replace('socks5h://', 'socks5://'), options, log });
  session = r.session;
  log('浏览器已打开 | ' + r.profileId + ' | ' + (r.reused ? '复用 profile' : '新建 profile'));
  const page = await session.getPage();
  await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
  await page.waitForTimeout(10000);
  let path = String(await page.evaluate(() => location.pathname).catch(() => ''));
  const body = String(await page.evaluate(() => (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').slice(0, 300)).catch(() => ''));
  log('Gmail 落点: ' + path + ' | ' + body.slice(0, 120));

  if (!/\/mail\/u\//.test(path) && !/uplevelingstep/i.test(path) && !/challenge\/iap\/qrcode/i.test(path)) {
    if (PASS && SECRET) {
      try {
        await F.loginWithTotp(page, { email: EMAIL, password: PASS, secret: SECRET, log: (m) => log('  ' + m) });
      } catch (e) { log('登录跳过: ' + String((e && e.message) || e).slice(0, 140)); }
    }
  }

  const result = await UP.verifyGmailUpleveling({
    page,
    ctrlBase: CTRL,
    edgeBase: EDGE,
    log: (m) => log('  ' + m),
  });
  log('Gmail upleveling: ' + JSON.stringify(result));
  if (result.ok) {
    fs.appendFileSync(LEDGER, JSON.stringify({
      ts: new Date().toISOString(), email: EMAIL, stage: 'final',
      event: 'gmail-upleveling-verified', gmailOk: true,
      nativeProfile: AP.profileIdForAccount(EMAIL), path: result.path || '/mail/u/0/',
      via: 'gmail-upleveling-silent',
    }) + '\n', { mode: 0o600 });
    code = 0;
  }
} catch (e) {
  log('ERR ' + String((e && e.message) || e).slice(0, 300));
} finally {
  await graceful(code === 0 ? 'done' : 'failed', code);
}
