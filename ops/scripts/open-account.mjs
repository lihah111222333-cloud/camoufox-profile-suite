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
const ROOT = '/Users/rich/Desktop/develop/work/camoufox-profile-suite';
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
let entry = '';
if (process.env.V_SN) {
  const raw = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
  try { const it = JSON.parse(raw).items || []; const t = it.find((x) => x.sn === process.env.V_SN); entry = (t && t.scanner_entry) || ''; } catch { /* ignore */ }
}
if (!entry) {
  const raw2 = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=40']);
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
