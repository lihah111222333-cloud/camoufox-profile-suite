// uplevel-receive2.mjs —— B 方案固化版：让 Google 把验证码下发到我们独占的号，再收码过闸
//
// 与旧版 uplevel-receive.mjs 的差别（都是今晚踩出来的）：
//   1) 号码输入必须「点进去 + 逐字敲」：Google 的自定义输入框不认 fill()，只认真实键盘事件
//   2) 国家不用手动切：直接敲 +84… 国际格式，Google 自动识别成越南（+84）
//   3) 收码只认「近 N 分钟 + 发件人/正文含 google」的 6 位码：历史短信（银行/公安）里也有 6 位数字，会误判
//   4) 出码/取号失败允许重试，不要一次失败就判死
//   5) 单浏览器跑完全程，DPV 只是可选的兜底（本方案不需要 DPV）
//
// 用法：
//   V_EMAIL=... V_PASS=... V_SECRET=... EXIT_SN=... node ops/scripts/uplevel-receive2.mjs
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const EMAIL = process.env.V_EMAIL;
const PASS = process.env.V_PASS || '';
const SECRET = process.env.V_SECRET || '';
let EXIT_SN = process.env.EXIT_SN || '';
const COUNTRY = process.env.POOL_COUNTRY || 'VN';
const LEDGER = ROOT + '/farm/state/accounts-qr.jsonl';
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });
const S = await import(ROOT + '/ops/scripts/sms-status.mjs');
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const profileId = AP.profileIdForAccount(EMAIL);
// LEDGER_EXIT：建号隧道没传时从账本取；账本也没有就拒绝打开（绝不随便挑一条隧道）
let wantIp = '';
if (!EXIT_SN) {
  try {
    for (const line of fs.readFileSync(LEDGER, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try { const r = JSON.parse(line); if (r.email === EMAIL) { if (r.exit) EXIT_SN = r.exit; if (r.exitIp) wantIp = r.exitIp; } } catch { /* 坏行跳过 */ }
    }
  } catch { /* ignore */ }
}
if (!EXIT_SN) { log('拒绝打开：没有传建号隧道，账本里也没有记录'); process.exit(2); }

// 出口：优先建号那条（一账号一 IP），没有才告警回退
let raw = '';
for (let i = 1; i <= 5; i += 1) {
  raw = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
  if (raw.includes('"items"')) break;
  await new Promise((r) => setTimeout(r, 3000));
}
let entry = '', sn = '';
try {
  const it = JSON.parse(raw).items || [];
  const t = (EXIT_SN && it.find((x) => x.sn === EXIT_SN)) || null;
  if (t && t.scanner_entry) { entry = t.scanner_entry; sn = t.sn; }
} catch { /* ignore */ }
if (!entry) { log('没有可用出口（EXIT_SN=' + (EXIT_SN || '未指定') + '）'); process.exit(1); }
const ip = (await curl(['-s', '--max-time', '12', '-x', entry, 'https://api.ipify.org'])).trim();
log('出口: ' + sn + ' → ' + (ip || 'FAIL'));
if (!ip || (wantIp && ip !== wantIp)) { log('拒绝继续：出口不通或与建号 IP 不一致' + (wantIp ? '（建号 ' + wantIp + '，现在 ' + (ip || '不通') + '）' : '')); process.exit(3); }

// 独占取号
log('① 独占取号（' + COUNTRY + '）');
let lease = null;
for (let i = 0; i < Number(process.env.RECEIVE_ALLOC_TRIES || 20) && !lease; i += 1) {
  const cand = await S.allocateNumber(COUNTRY, 900);
  if (!cand || !cand.phone) continue;
  const msgs = await S.receivedMessages(cand.phone, { limit: 100 }).catch(() => []);
  const newestTs = msgs.reduce((mx, m) => Math.max(mx, Date.parse(String(m.message_date || m.created_at || '')) || 0), 0);
  const fresh = newestTs && Date.now() - newestTs <= 48 * 3600 * 1000;
  if (!fresh) { await S.releaseNumber(cand); continue; }
  lease = cand;
}
if (!lease || !lease.phone) { log('取号失败：没有找到未验证 Google 的可用号'); process.exit(1); }
log('   号码 ' + lease.phone + '（device_id=' + lease.device_id + '）');
const NATIONAL = String(lease.phone).replace(/^\+84/, '');  // 越南：去掉 +84 前缀（备用，当前直接用完整国际号）

const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
// 同设备同登录态：复用账号名下已有的原生 profile，登录态由框架按 profile 自动加载
const A = (await AP.openAccountBrowser({ email: EMAIL, proxy: entry.replace('socks5h://', 'socks5://'), options: P, log })).session;
let ok = false;
const typeInto = async (page, sel, value) => {
  const el = page.locator(sel).first();
  if (!(await el.count().catch(() => 0))) return false;
  await el.click().catch(() => {});
  await page.waitForTimeout(400);
  await el.fill('').catch(() => {});
  await page.keyboard.type(value, { delay: 70 }).catch(() => {});
  return true;
};
const clickButton = async (page, name, wait = 8000) => {
  const el = page.getByRole('button', { name: new RegExp(name, 'i') }).first();
  if (!(await el.count().catch(() => 0))) return false;
  await el.click().catch(() => {});
  await page.waitForTimeout(wait);
  return true;
};
try {
  const pa = await A.getPage();
  await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
  // 等路径落稳：Gmail 打开后实测 18 秒左右才跳到验证页，固定等 8 秒会误判成「没找到验证选项」
  let p1 = '', lastP = '', stable = 0;
  for (let i = 0; i < 30; i += 1) {
    await pa.waitForTimeout(3000);
    p1 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
    if (p1 === lastP && p1 && p1 !== '/') stable += 1; else stable = 0;
    lastP = p1;
    if (stable >= 2) break;
  }
  log('② Gmail 首次: ' + p1);
  // 登录（cookie 只到选择账号页时）
  if (/accountchooser|signin/.test(p1) && PASS) {
    const chip = pa.getByText(EMAIL, { exact: false }).first();
    if (await chip.count().catch(() => 0)) { await chip.click().catch(() => {}); await pa.waitForTimeout(6000); }
    const pw = pa.locator('input[type="password"]').first();
    if (await pw.count().catch(() => 0)) { await pw.fill(PASS).catch(() => {}); await clickButton(pa, '^Next$', 9000); }
    const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');
    for (let i = 0; i < 8; i += 1) {
      const ti = pa.locator('input#totpPin').first();
      if (await ti.count().catch(() => 0)) { await ti.fill(F.generateTotp(SECRET)).catch(() => {}); await clickButton(pa, '^Next$', 14000); break; }
      await pa.waitForTimeout(4000);
    }
    await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
    await pa.waitForTimeout(9000);
    p1 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
    log('   登录后: ' + p1);
  }
  if (/mail\/u\//.test(p1)) { log('已经是收件箱，无需验证'); ok = true; }
  else {
    // 选「Verify your phone number」
    const opt = pa.getByText('Verify your phone number', { exact: false }).first();
    if (!(await opt.count().catch(() => 0))) { log('没找到「Verify your phone number」选项'); }
    else {
      await opt.click().catch(() => {});
      await pa.waitForTimeout(7000);
      log('③ 已选手机验证，填号（逐字敲）');
      let phoneReady = false;
      for (let i = 0; i < 10; i += 1) { if (await pa.locator('input[type="tel"]').count().catch(() => 0)) { phoneReady = true; break; } await pa.waitForTimeout(3000); }
      log('   手机输入框 ' + (phoneReady ? '已出现' : '未出现'));
      let filled = await typeInto(pa, 'input[type="tel"]', lease.phone);
      if (!filled) filled = await typeInto(pa, 'input[type="text"]', lease.phone);
      log('   填号 ' + (filled ? '成功' : '失败'));
      const sent = await clickButton(pa, 'Next', 12000);
      log('   点 Next ' + (sent ? '成功' : '失败'));
      // 轮询来件（只认近 10 分钟 + google）
      log('④ 轮询来件（最多 4 分钟）');
      const since = Date.now() - 10 * 60 * 1000;
      let code = '';
      const t0 = Date.now();
      while (Date.now() - t0 < 240000 && !code) {
        const msgs = await S.receivedMessages(lease.phone, { limit: 10 });
        for (const m of msgs) {
          if (Date.parse(m.message_date || '') < since) continue;
          const txt = String(m.message_text || '');
          const from = String(m.contact_number || '');
          if (/google/i.test(txt) || /google/i.test(from)) {
            const mm = /(\d{6})/.exec(txt);
            if (mm) { code = mm[1]; break; }
          }
        }
        if (!code) await pa.waitForTimeout(10000);
      }
      if (!code) log('   4 分钟内没收到 Google 验证码');
      else {
        log('   收到验证码 ' + code);
        await typeInto(pa, 'input[type="tel"]', code);
        await clickButton(pa, '^Next$', 15000);
        for (let i = 0; i < 12; i += 1) {
          const p2 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
          if (!/uplevelingstep|challenge\/iap|signin/.test(p2)) break;
          await pa.waitForTimeout(5000);
        }
        await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
        await pa.waitForTimeout(9000);
        const p3 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
        log('⑤ 落地: ' + p3 + ' → ' + (/mail\/u\//.test(p3) ? 'Gmail 可用 ✅' : '未进'));
        ok = /mail\/u\//.test(p3);
      }
    }
  }
} catch (e) { log('ERR ' + String((e && e.message) || e).slice(0, 140)); }
finally {
  const rel = await S.releaseNumber(lease);
  log('⑥ 释放号码: ' + JSON.stringify(rel).slice(0, 100));
  if (ok) {
    fs.appendFileSync(LEDGER, JSON.stringify({ ts: new Date().toISOString(), email: EMAIL, password: PASS, stage: 'final', gmailOk: true, totpSecret: SECRET, exit: sn, exitIp: ip, profileId, via: 'pool-receive-code' }) + String.fromCharCode(10), { mode: 0o600 });
    log('已落账 final/gmailOk=true');
  }
  try { await AP.saveLoginState(A).catch(() => null); } catch { /* ignore */ }
  try { await A.stop(); } catch { /* ignore */ }
  log('done ok=' + ok);
}
