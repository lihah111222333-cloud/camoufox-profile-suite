// keepalive.mjs —— 养号：定期打开账号确认登录态仍在，并刷新会话
//
// 为什么需要：登录态（SID 家族）本地有效期约 400 天，但真正让它提前失效的是：
//   1) 出口 IP 漂移（换隧道 = SID 立即作废）
//   2) 长期不登录被服务端清会话
//   3) 短时间反复重登触发风控
// 所以养号的核心不是"刷 cookie"，而是"用同一条隧道、以真人节奏访问一次"。
//
// 用法：
//   单个号： V_EMAIL=xxx EXIT_SN=xxx EXIT_IP=xxx node ops/scripts/keepalive.mjs
//   批量  ： node ops/scripts/keepalive.mjs --all
//   试跑  ： node ops/scripts/keepalive.mjs --all --dry-run
//   定时  ： launchd/cron 每天跑一次（错峰，别所有号同一分钟）
//
// 行为（每个号）：
//   1) 解析建号隧道 → 探活确认出口 IP 与建号一致，不一致就跳过并告警
//   2) 打开该账号 profile（不新建、不换名）→ 注入已存 cookie
//   3) 访问 mail.google.com → 停留 60~120 秒
//   4) 判定：/mail/u/ = 健康；signin/accountchooser = 需重登；recaptcha = 立即停止
//   5) 保存 cookie、写结果日志、优雅关闭（绝不强杀）
//
// 硬约束：一账号一隧道一 profile；绝不换 IP 打开；串行执行，不并行多号。
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改
const LEDGER = ROOT + '/farm/state/accounts-qr.jsonl';
const LOG = ROOT + '/farm/state/keepalive.log';
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const STAY_MS = Number(process.env.STAY_MS || 90000);
const DRY = process.argv.includes('--dry-run');
const NL = String.fromCharCode(10);
const log = (...a) => {
  const line = new Date().toISOString() + ' ' + a.join(' ');
  console.log(line);
  try { fs.appendFileSync(LOG, line + NL, { mode: 0o600 }); } catch { /* ignore */ }
};
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });

function loadAccounts() {
  const byEmail = new Map();
  for (const line of fs.readFileSync(LEDGER, 'utf8').split(NL)) {
    if (!line.trim()) continue;
    let r; try { r = JSON.parse(line); } catch { continue; }
    const cur = byEmail.get(r.email) || {};
    byEmail.set(r.email, { ...cur, ...r });
  }
  return [...byEmail.values()].filter((r) => r.gmailOk === true && r.email);
}

async function tunnelsWithRetry() {
  for (let i = 1; i <= 5; i += 1) {
    const raw = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
    if (raw && raw.includes('"items"')) { try { return JSON.parse(raw).items || []; } catch { /* ignore */ } }
    await new Promise((r) => setTimeout(r, 3000));
  }
  return [];
}

async function keepOne(acct, items) {
  const email = acct.email;
  const wantSn = acct.exit || '';
  const wantIp = acct.exitIp || '';
  const t = items.find((x) => x.sn === wantSn);
  if (!t || !t.scanner_entry) { log(email + ' | SKIP | 建号隧道不可用（' + (wantSn || '未记录') + '）'); return 'skip'; }
  const ip = (await curl(['-s', '--max-time', '12', '-x', t.scanner_entry, 'https://api.ipify.org'])).trim();
  // PROBE_REQUIRED：探活拿不到出口 IP = 这条隧道此刻不通（设备离线/租约失效），
  // 绝不能当成"与建号一致"就往下开浏览器 —— 那会变成用别的出口登录，等于把号废掉。
  if (!ip) { log(email + ' | SKIP | 隧道探活失败（' + wantSn + ' 此刻不通，设备可能离线），不打开浏览器'); return 'skip'; }
  if (wantIp && ip !== wantIp) { log(email + ' | SKIP | 出口 IP 变了：建号 ' + wantIp + ' → 现在 ' + ip); return 'skip'; }
  log(email + ' | 出口 ' + wantSn + ' → ' + ip + '（与建号一致）');
  if (DRY) { log(email + ' | DRY-RUN 到此为止'); return 'dry'; }

  const AP = await import(ROOT + '/farm/core/account-profile.mjs');
  const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');
  const profileId = AP.profileIdForAccount(email);
  const statePath = path.join(process.env.HOME, '.local/state/gmail-account-creator/profiles', profileId, 'storage-state.json');
  const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
  const A = await createAndStartProfile(profileId, t.scanner_entry.replace('socks5h://', 'socks5://'), P);
  let verdict = 'unknown';
  try {
    const pa = await A.getPage();
    if (fs.existsSync(statePath)) {
      try { const st = JSON.parse(fs.readFileSync(statePath, 'utf8')); await pa.context().addCookies(st.cookies || []); } catch { /* ignore */ }
    }
    await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
    await pa.waitForTimeout(9000);
    const p1 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
    if (/recaptcha/i.test(p1)) { log(email + ' | RISK | 撞到 recaptcha，立即停止并冷却'); verdict = 'risk'; }
    else if (/mail\/u\//.test(p1)) {
      log(email + ' | OK | 已登录，停留 ' + Math.round(STAY_MS / 1000) + ' 秒');
      await pa.waitForTimeout(STAY_MS);
      verdict = 'ok';
    } else {
      log(email + ' | RELOGIN | 落在 ' + p1 + '（需要重新登录，不在养号流程里做）');
      verdict = 'relogin';
    }
    try {
      const st = await pa.context().storageState();
      fs.mkdirSync(path.dirname(statePath), { recursive: true });
      fs.writeFileSync(statePath, JSON.stringify(st, null, 2), { mode: 0o600 });
      const bk = path.join(process.env.HOME, 'pojia-backups/sessions', profileId + '.json');
      fs.mkdirSync(path.dirname(bk), { recursive: true });
      fs.writeFileSync(bk, JSON.stringify(st, null, 2), { mode: 0o600 });
    } catch (e) { log(email + ' | 存 cookie 失败: ' + String(e.message).slice(0, 60)); }
  } catch (e) {
    log(email + ' | ERR | ' + String((e && e.message) || e).slice(0, 120));
    verdict = 'error';
  } finally {
    try { await A.stop(); } catch { /* ignore */ }
  }
  return verdict;
}

const all = process.argv.includes('--all');
const accounts = all ? loadAccounts() : (process.env.V_EMAIL ? [{ email: process.env.V_EMAIL, exit: process.env.EXIT_SN || '', exitIp: process.env.EXIT_IP || '' }] : []);
if (!accounts.length) { log('没有要养号的账号（用 --all 或 V_EMAIL）'); process.exit(1); }
log('=== 养号开始，共 ' + accounts.length + ' 个，DRY=' + DRY + ' ===');
const items = await tunnelsWithRetry();
if (!items.length) { log('隧道列表取不到，终止'); process.exit(1); }
const summary = { ok: 0, relogin: 0, risk: 0, skip: 0, error: 0, dry: 0 };
for (const acct of accounts) {
  const v = await keepOne(acct, items);
  if (v in summary) summary[v] += 1;
  if (!DRY) await new Promise((r) => setTimeout(r, 15000));
}
log('=== 养号结束：' + JSON.stringify(summary) + ' ===');
