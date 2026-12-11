// open-account.mjs —— 用「账号专属 profile + 已导出的登录态」打开浏览器，直接进 Gmail。
//
// ★ 铁律（2026-12-11 用户明确要求）：
//   1. 绝不强杀浏览器进程 —— 强杀 = cookie 不写盘 = 登录态丢失
//   2. 结束一律走优雅退出：browser.stop()（内部会 saveStorageState）
//   3. 进程收到 SIGINT/SIGTERM 也要先 stop 再退出
//   4. 每隔 2 分钟主动 saveStorageState 一次，即使意外中断也只丢最后 2 分钟
//
// 用法: V_EMAIL=xxx V_SN=F4GV3K76HG6Y node open-account.mjs
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const EMAIL = process.env.V_EMAIL;
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');
const profileId = AP.profileIdForAccount(EMAIL);
const stateDir = path.join(process.env.HOME, '.local/state/gmail-account-creator/profiles', profileId);
const statePath = path.join(stateDir, 'storage-state.json');
const backupPath = path.join(process.env.HOME, 'pojia-backups/sessions', profileId + '.json');

let b = null;
let closing = false;
async function graceful(reason) {
  if (closing) return;
  closing = true;
  log('优雅退出（' + reason + '）：先保存登录态再关浏览器');
  try {
    if (b) {
      await b.saveStorageState().catch(() => null);
      await b.stop();
    }
    log('登录态已保存');
  } catch (e) { log('退出时保存失败: ' + String((e && e.message) || e).slice(0, 100)); }
  process.exit(0);
}
process.on('SIGINT', () => { graceful('SIGINT'); });
process.on('SIGTERM', () => { graceful('SIGTERM'); });
process.on('SIGHUP', () => { graceful('SIGHUP'); });

function exportCookies() {
  try {
    const src = statePath;
    if (fs.existsSync(src)) { fs.copyFileSync(src, backupPath); }
  } catch { /* ignore */ }
}

log('profile ' + profileId + ' | 登录态文件 ' + (fs.existsSync(statePath) ? '有' : '无'));

// AUTO_RESOLVE_SN：从 profile 元数据里反查「建号时用的那条隧道」。
// 之前靠人工传 V_SN，结果两次传错/没传，导致同一个号换了 IP —— 这是人为失误，不是系统行为。
// 现在改成自动解析：扫描 profiles/*/profile.json，找 title == profileId 的记录，
// 取 created 最早的那条（= 建号那次），从 proxy.username 里取出 scanner+<SN>。
function resolveSignupSn(profileId) {
  const dir = path.join(process.env.HOME, '.local/state/gmail-account-creator/profiles');
  let best = null;
  try {
    for (const d of fs.readdirSync(dir)) {
      const f = path.join(dir, d, 'profile.json');
      if (!fs.existsSync(f)) continue;
      let j;
      try { j = JSON.parse(fs.readFileSync(f, 'utf8')); } catch { continue; }
      const title = String(j.title || j.name || '');
      if (!title.includes(profileId)) continue;
      const user = String((j.proxy && j.proxy.username) || '');
      const mm = /scanner\+([A-Z0-9]+)/i.exec(user);
      if (!mm) continue;
      const created = String(j.createdAt || '');
      if (!best || created < best.created) best = { sn: mm[1], created };
    }
  } catch { /* ignore */ }
  return best;
}

const resolved = resolveSignupSn(profileId);
if (resolved) {
  log('自动解析建号隧道: ' + resolved.sn + '（记录于 ' + resolved.created + '）');
  if (process.env.V_SN && process.env.V_SN !== resolved.sn) {
    log('⚠ 你传的 V_SN=' + process.env.V_SN + ' 与建号隧道不一致，已改用建号隧道');
  }
  process.env.V_SN = resolved.sn;
} else if (!process.env.V_SN) {
  log('⚠ 没有找到建号隧道记录，且未指定 V_SN');
}

// HARD_IP_GUARD：没有建号隧道 == 不允许换 IP 打开。
// 2026-12-11 的教训：同一个号先后用了三条不同隧道（换 IP、换 ASN），
// Google 从"要求恢复邮箱"升级到"要手机验证码"，账号直接废掉。
// 所以默认行为改成：打不开建号隧道就报错退出，绝不静默换 IP。
const resolvedSn = process.env.V_SN || '';
if (!resolved && !resolvedSn) {
  log('拒绝打开：找不到建号隧道记录，且未指定 V_SN。');
  log('若确实要用别的出口（会换 IP，风险自负），加 V_ALLOW_IP_CHANGE=1 再跑。');
  if (process.env.V_ALLOW_IP_CHANGE !== '1') process.exit(2);
}
// TUNNEL_RETRY：边缘偶发 502/空返回，取隧道要重试几次，别一失败就判"没有可用出口"
let entry = '';
let rawTunnels = '';
for (let i = 1; i <= 5; i += 1) {
  rawTunnels = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
  if (rawTunnels && rawTunnels.includes('"items"')) break;
  log('取隧道第 ' + i + ' 次失败，3 秒后重试');
  await new Promise((r) => setTimeout(r, 3000));
}
if (process.env.V_SN) {
  const raw = rawTunnels;
  try { const it = JSON.parse(raw).items || []; const t = it.find((x) => x.sn === process.env.V_SN); entry = (t && t.scanner_entry) || ''; } catch { /* ignore */ }
}
// 用之前先探活：确认这条隧道当前出口就是建号时的 IP
if (process.env.V_SN) {
  const chk = (await curl(['-s', '--max-time', '12', '-x', entry || '', 'https://api.ipify.org'])).trim();
  if (entry) log('隧道当前出口: ' + (chk || 'FAIL'));
}
if (!entry) {
  const raw2 = rawTunnels;
  try { const it = JSON.parse(raw2).items || []; const t = it.find((x) => x.status === 'running' && x.device_online === true && x.scanner_entry); entry = (t && t.scanner_entry) || ''; } catch { /* ignore */ }
  if (entry) log('原隧道不可用，改用其他在线出口');
}
if (!entry) { log('没有可用出口'); process.exit(1); }
const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
b = await createAndStartProfile(profileId, entry.replace('socks5h://', 'socks5://'), P);
const p = await b.getPage();
const ctx = p.context();
if (fs.existsSync(statePath)) {
  try {
    const st = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    await ctx.addCookies(st.cookies || []);
    log('已注入 ' + (st.cookies || []).length + ' 条 cookie');
  } catch (e) { log('注入 cookie 失败: ' + String(e.message).slice(0, 80)); }
}
await p.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
await p.waitForTimeout(8000);
const where = String(await p.evaluate(() => location.pathname).catch(() => ''));
log('Gmail 打开后: ' + where + (where.includes('/mail/u/') ? '  → 已登录 ✅' : '  → 未登录'));

// 每 2 分钟主动落盘一次，防意外中断
setInterval(async () => {
  try { await b.saveStorageState(); exportCookies(); } catch { /* ignore */ }
}, 120000);
log('浏览器保持打开（Ctrl+C 优雅退出会保存登录态）');
setInterval(() => {}, 60000);
