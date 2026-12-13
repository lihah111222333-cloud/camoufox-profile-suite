// open-account.mjs —— 用「账号专属 profile + 已导出的登录态」打开浏览器，直接进 Gmail。
//
// ★ 铁律（2026-12-11 用户明确要求）：
//   1. 绝不强杀浏览器进程 —— 强杀 = cookie 不写盘 = 登录态丢失
//   2. 结束一律走优雅退出：browser.stop()（内部会 saveStorageState）
//   3. 进程收到 SIGINT/SIGTERM 也要先 stop 再退出
//   4. 每隔 2 分钟主动 saveStorageState 一次，即使意外中断也只丢最后 2 分钟
//
// 用法: V_EMAIL=xxx node open-account.mjs        （建号隧道默认从账本取；V_SN 可覆盖）
// 退出: touch /tmp/hold_quit_<profileId> 或 Ctrl+C —— 由本进程自己保存登录态再关浏览器
//       NATIVE_PROFILE_ID=<原生 profile id> 可指定要认领的那个原生 profile
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改
const PROCESS_START_MS = Date.now();
const LEASE_GUARD_FILE = String(process.env.CAMOUFOX_VAULT_LEASE_GUARD_FILE || '').trim();
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const EMAIL = process.env.V_EMAIL;
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');
const profileId = AP.profileIdForAccount(EMAIL);
const LEDGER = ROOT + '/farm/state/accounts-qr.jsonl';

let b = null;
let p = null;  // 当前页面；保存登录态时从它读 localStorage，不开新标签页
let nativeIdForGood = '';  // 用来维护「最后一份好的」登录态
let closing = false;
async function graceful(reason) {
  if (closing) return;
  closing = true;
  log('优雅退出（' + reason + '）：先保存登录态再关浏览器');
  try {
    if (b) {
      await AP.saveLoginState(b, { page: p }).catch(() => null);
      if (nativeIdForGood) AP.trackGoodStorageState(nativeIdForGood);
      await b.stop();
    }
    log('登录态已保存');
  } catch (e) { log('退出时保存失败: ' + String((e && e.message) || e).slice(0, 100)); }
  process.exit(0);
}
process.on('SIGINT', () => { graceful('SIGINT'); });
process.on('SIGTERM', () => { graceful('SIGTERM'); });
process.on('SIGHUP', () => { graceful('SIGHUP'); });

function appendLedgerRow(row) {
  try { fs.appendFileSync(LEDGER, JSON.stringify({ ts: new Date().toISOString(), ...row }) + '\n'); fs.chmodSync(LEDGER, 0o600); } catch { /* ignore */ }
}

/** 账本里这个号的记录（后写的覆盖先写的）：建号隧道、建号 IP 都以账本为准 */
function ledgerRow(email) {
  const row = {};
  try {
    for (const line of fs.readFileSync(LEDGER, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try { const r = JSON.parse(line); if (r.email === email) Object.assign(row, r); } catch { /* 坏行跳过 */ }
    }
  } catch { /* 账本不存在 */ }
  return row;
}

log('profile ' + profileId + ' | 名下已有原生 profile ' + AP.listNativeProfiles(profileId).length + ' 个');
// 出口来源优先级：人工显式传的 V_SN > 账本里最新的出口（含换绑记录）> profile 元数据里的注册隧道
const userSn = process.env.V_SN || '';
const ledger = ledgerRow(EMAIL);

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
if (resolved) log('注册时的隧道（来自 profile 元数据）: ' + resolved.sn + '（记录于 ' + resolved.created + '）');
const wantSn = userSn || ledger.exit || (resolved ? resolved.sn : '');
if (!wantSn) log('⚠ 没有找到建号隧道记录，且未指定 V_SN');
if (userSn && ledger.exit && userSn !== ledger.exit) log('⚠ 你传的 V_SN=' + userSn + ' 和账本里的出口（' + ledger.exit + '）不一致，按你传的走');
else if (!ledger.exit && resolved) log('账本里没有出口记录，用 profile 元数据里的注册隧道 ' + resolved.sn);
else if (resolved && ledger.exit !== resolved.sn) log('账本里的出口 ' + ledger.exit + ' 和注册时的隧道 ' + resolved.sn + ' 不同（换绑过），按账本走');
process.env.V_SN = wantSn;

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
// 用之前先判出口：隧道必须一致；地址可以漂，但运营商和城市必须和建号时一致（一致就放行，并把新地址记回账本）
let curIp = '';
if (process.env.V_SN) {
  curIp = (await curl(['-s', '--max-time', '12', '-x', entry || '', 'https://api.ipify.org'])).trim();
  if (entry) log('隧道当前出口: ' + (curIp || 'FAIL'));
}
const verdict = await AP.judgeExit(ledger, { sn: process.env.V_SN || '', ip: curIp }, log);
if (verdict.verdict === 'same') log('出口判定：与建号一致');
else if (verdict.verdict === 'drift') appendLedgerRow({ email: EMAIL, event: 'exit-drift', exit: process.env.V_SN, exitIp: curIp, exitOrg: verdict.org, exitCity: verdict.city, exitRegion: verdict.region, prevIp: verdict.prevIp });
else {
  if (process.env.V_ALLOW_IP_CHANGE !== '1') { log('拒绝打开：' + verdict.reason + '（确认要换出口就加 V_ALLOW_IP_CHANGE=1）'); process.exit(3); }
  log('⚠ ' + verdict.reason + '，按 V_ALLOW_IP_CHANGE=1 放行');
  appendLedgerRow({ email: EMAIL, event: 'exit-override', exit: process.env.V_SN, exitIp: curIp, exitOrg: verdict.org || '', exitCity: verdict.city || '', reason: verdict.reason });
}
if (!entry) {
  const raw2 = rawTunnels;
  try { const it = JSON.parse(raw2).items || []; const t = it.find((x) => x.status === 'running' && x.device_online === true && x.scanner_entry); entry = (t && t.scanner_entry) || ''; } catch { /* ignore */ }
  if (entry) log('原隧道不可用，改用其他在线出口');
}
if (!entry) { log('没有可用出口'); process.exit(1); }
const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
// 同一个账号永远是同一台设备、同一份登录态：名下已有原生 profile 就复用，没有才按稳定 id 新建。
// 登录态由框架按 profile 自动加载，这里不再手工注入导出的 cookie。
const r = await AP.openAccountBrowser({ email: EMAIL, proxy: entry.replace('socks5h://', 'socks5://'), options: P, log, nativeProfileId: process.env.NATIVE_PROFILE_ID || null });
b = r.session;
nativeIdForGood = r.nativeProfileId;
log('profile ' + r.profileId + ' | 原生 ' + r.nativeProfileId + ' | ' + (r.reused ? '复用（指纹与登录态都保留）' : '新建'));
p = await b.getPage();
await p.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
// 等路径落稳：Gmail 打开后实测 18 秒左右才跳到验证页，固定等 8 秒会误判
let last = '', stable = 0, where = '';
for (let i = 0; i < 30; i += 1) {
  await p.waitForTimeout(3000);
  where = String(await p.evaluate(() => location.pathname).catch(() => ''));
  if (where === last && where && where !== '/') stable += 1; else stable = 0;
  last = where;
  if (stable >= 2) break;
}
log('Gmail 打开后: ' + where + (where.includes('/mail/u/') ? '  → 已登录 ✅' : '  → 未登录'));

// 每 2 分钟主动落盘一次，防意外中断
setInterval(async () => { try { await AP.saveLoginState(b, { page: p }); } catch { /* ignore */ } if (nativeIdForGood) AP.trackGoodStorageState(nativeIdForGood); }, 120000);
// 退出由本进程自己执行：出现退出指令文件时走同一条收尾路径（外部信号触发保存不可靠）
const QUIT = '/tmp/hold_quit_' + r.profileId;
// 只清理启动前残留的旧退出指令文件；如果启动期间刚写入了新的退出文件则立刻触发优雅退出
try {
  if (fs.existsSync(QUIT)) {
    const st = fs.statSync(QUIT);
    if (st.mtimeMs < PROCESS_START_MS) {
      fs.rmSync(QUIT, { force: true });
    } else {
      await graceful('启动期间收到退出指令文件 ' + QUIT);
    }
  }
} catch { /* ignore */ }
setInterval(() => { if (fs.existsSync(QUIT)) graceful('退出指令文件 ' + QUIT); }, 1000);
if (LEASE_GUARD_FILE) {
  let sawKeeperPid = false;
  const checkLeaseGuard = () => {
    try {
      if (!fs.existsSync(LEASE_GUARD_FILE)) {
        if (sawKeeperPid || (Date.now() - PROCESS_START_MS > 15_000)) {
          graceful('Vault 租约守卫文件已移除，主动关闭浏览器防跨机双开');
        }
        return;
      }
      const guard = JSON.parse(fs.readFileSync(LEASE_GUARD_FILE, 'utf8'));
      if (guard?.status === 'revoked' || guard?.status === 'expired') {
        graceful(`Vault 租约状态异常 (${guard.status})，主动关闭浏览器`);
        return;
      }
      const kp = Number(guard?.keeperPid || 0);
      if (Number.isInteger(kp) && kp > 0) {
        sawKeeperPid = true;
        try {
          process.kill(kp, 0);
        } catch (err) {
          if (err?.code !== 'EPERM') {
            graceful(`Vault 保活进程 PID=${kp} 已退出，主动关闭浏览器防跨机双开`);
            return;
          }
        }
      } else if (Date.now() - PROCESS_START_MS > 15_000) {
        graceful('Vault 保活进程未在限定时间内就绪，主动关闭浏览器防跨机双开');
        return;
      }
      const expMs = Number(guard?.expiresAtMs || 0);
      if (Number.isFinite(expMs) && expMs > 0 && Date.now() >= expMs) {
        graceful('Vault 租约已过本地 TTL 上限，主动关闭浏览器防跨机双开');
      }
    } catch {
      // Transient atomic rename read race; recheck next tick
    }
  };
  setInterval(checkLeaseGuard, 2000);
}
log('浏览器保持打开；退出：touch ' + QUIT + '（或 Ctrl+C），会先保存登录态再关');
setInterval(() => {}, 60000);
