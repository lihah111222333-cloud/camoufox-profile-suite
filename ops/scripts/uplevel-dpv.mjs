// uplevel-dpv.mjs —— 全自动：打开账号 → 进 Gmail → 出二维码 → DPV 取号 → 发信 → 盯页面推进
// 设计要点：所有页面操作都在持有 page 句柄的进程里做，不靠屏幕截屏/鼠标点击/窗口几何。
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const EMAIL = process.env.V_EMAIL;
const PREF = process.env.PREFERRED_DEV || 'C38STQ80HG00';
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s=''; p.stdout.on('data',d=>s+=d); p.on('exit',()=>res(s)); p.on('error',()=>res('')); });
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const QR = await import(ROOT + '/farm/core/qr-verify.mjs');
const D = await import(ROOT + '/farm/core/dpv-sms.mjs');
const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');
const profileId = AP.profileIdForAccount(EMAIL);
const statePath = path.join(process.env.HOME, '.local/state/gmail-account-creator/profiles', profileId, 'storage-state.json');
const raw = await curl(['-s','--max-time','25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
let entry = '', sn = '';
// HONOR_EXIT_SN：优先用「建号那条隧道」（一账号一 IP 的规则），没有才随便挑
const wantSn = process.env.EXIT_SN || '';
try {
  const it = JSON.parse(raw).items || [];
  let t = wantSn ? it.find((x) => x.sn === wantSn) : null;
  if (!t) t = it.find((x) => x.status === 'running' && x.device_online === true && x.scanner_entry);
  if (t) { entry = t.scanner_entry; sn = t.sn; }
} catch { /* ignore */ }
if (!entry) { log('没有可用出口'); process.exit(1); }
log('出口: ' + sn);
const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1280, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
const proxy = entry.replace('socks5h://','socks5://');

const A = await createAndStartProfile(profileId, proxy, P);
let ok = false;
try {
  const pa = await A.getPage();
  if (fs.existsSync(statePath)) {
    try { const st = JSON.parse(fs.readFileSync(statePath, 'utf8')); await pa.context().addCookies(st.cookies || []); log('注入 ' + (st.cookies||[]).length + ' 条 cookie'); } catch { /* ignore */ }
  }
  // LOGIN_FIRST：cookie 只能到「选择账号」，还需要一次密码 + TOTP。
  // 用 gmail-2fa 的 loginWithTotp（它内部有风控熔断：撞到风控会直接抛）。
  const EMAIL_PASS = process.env.V_PASS || '';
  const EMAIL_TOTP = process.env.V_SECRET || '';
  let p1 = '';
  await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
  await pa.waitForTimeout(7000);
  p1 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
  log('Gmail 首次: ' + p1);
  // CHOOSER_FLOW：cookie 只到「Choose an account」，此时不能直接去 /signin，
  // 必须先点账号 → 输密码 → 输 TOTP。之前用 loginWithTotp 会等 identifier 输入框而超时。
  if (/accountchooser|signin/.test(p1) && EMAIL_PASS) {
    log('需要登录：先点账号 → 密码 → TOTP');
    try {
      const chip = pa.getByText(EMAIL, { exact: false }).first();
      if (await chip.count().catch(() => 0)) { await chip.click().catch(() => {}); log('已点账号'); await pa.waitForTimeout(6000); }
      let pwOk = false;
      for (let i = 0; i < 3 && !pwOk; i += 1) {
        const pw = pa.locator('input[type="password"]').first();
        if (await pw.count().catch(() => 0)) {
          await pw.fill(EMAIL_PASS).catch(() => {});
          await pa.getByRole('button', { name: /Next|下一步/i }).first().click().catch(() => {});
          pwOk = true;
          log('已填密码并提交');
        } else { await pa.waitForTimeout(4000); }
      }
      await pa.waitForTimeout(6000);
      // TOTP
      const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');
      for (let i = 0; i < 6; i += 1) {
        const totpInput = pa.locator('input[type="tel"], input[name="totpPin"], input#totpPin').first();
        if (await totpInput.count().catch(() => 0)) {
          const code = F.generateTotp(EMAIL_TOTP);
          await totpInput.fill(code).catch(() => {});
          await pa.getByRole('button', { name: /Next|Verify|下一步|验证/i }).first().click().catch(() => {});
          log('已填 TOTP ' + code);
          break;
        }
        const tx = String(await pa.evaluate(() => (document.body && document.body.innerText || '').slice(0, 120))).replace(/\s+/g, ' ');
        log('  等 TOTP 输入框… 当前页面: ' + tx.slice(0, 70));
        await pa.waitForTimeout(5000);
      }
      await pa.waitForTimeout(6000);
    } catch (e) { log('登录失败: ' + String(e.message).slice(0, 100)); }
    await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
    await pa.waitForTimeout(9000);
    p1 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
    log('Gmail 二次: ' + p1);
  }
  if (/mail\/u\//.test(p1)) { log('已经在收件箱，无需验证'); process.exit(0); }
  // 若在 choose-a-way 页，点 Scan QR code
  const opt = pa.getByText('Scan QR code', { exact: false }).first();
  if (await opt.count().catch(() => 0)) { await opt.click().catch(() => {}); log('已点 Scan QR code'); await pa.waitForTimeout(5000); }
  // DPV_RETRY_LOOP：出码/取号偶发失败时，重出一次码再试，最多 3 轮
  let url = '';
  for (let round = 1; round <= 3 && !url; round += 1) {
    const opt2 = pa.getByText('Scan QR code', { exact: false }).first();
    if (await opt2.count().catch(() => 0)) { await opt2.click().catch(() => {}); await pa.waitForTimeout(4000); }
    for (let i = 1; i <= 8 && !url; i += 1) { url = await QR.waitForQr(pa, { log, tries: 5, gapMs: 2000 }); if (!url) await pa.waitForTimeout(2000); }
    if (!url) log('第 ' + round + ' 轮没解出二维码');
  }
  if (!url) { log('没解出二维码'); }
  else {
    log('二维码 URL 长度 ' + url.length);
    let target = null;
    for (let k = 1; k <= 2 && !target; k += 1) {
      const B = await createAndStartProfile('dpvx' + Date.now() + k, proxy, P);
      try { const pb = await B.getPage(); target = await D.captureSmsTarget(pb, url, { log }); }
      catch (e) { log('DPV 第 ' + k + ' 次异常: ' + String(e.message).slice(0, 70)); }
      finally { try { await B.stop(); } catch { /* ignore */ } }
      if (!target) log('DPV 第 ' + k + ' 次没拿到号码');
    }
    if (!target) log('DPV 没拿到号码');
    else {
      log('号码=' + target.number + ' | 正文=' + target.body.slice(0, 46));
      const devRaw = await curl(['-s','--max-time','25', EDGE + '/api/v1/sms/sendable-devices?limit=300']);
      let list = [];
      try { list = JSON.parse(devRaw).devices || []; } catch { /* ignore */ }
      const key = (x) => x.device_number || x.sys_device_uid;
      const pref = list.find((x) => key(x) === PREF);
      log('首选 ' + PREF + (pref ? ' 在线' : ' 离线→随机 VN'));
      // 同国家优先：目标号码 +27（南非）就该用 ZA 卡；没有 ZA 再退回 VN
      const prefixToCountry = { '+27': 'ZA', '+84': 'VN', '+63': 'PH', '+234': 'NG', '+60': 'MY', '+855': 'KH', '+52': 'MX' };
      const want = Object.entries(prefixToCountry).find(([p]) => String(target.number).startsWith(p));
      const wantCC = want ? want[1] : 'VN';
      let pool = list.filter((x) => x.online !== false && String(x.country_code).toUpperCase() === wantCC);
      log('  目标号码国家: ' + wantCC + ' | 该国家可发设备 ' + pool.length + ' 台');
      if (!pool.length) {
        pool = list.filter((x) => x.online !== false && String(x.country_code).toUpperCase() === 'VN');
        log('  没有 ' + wantCC + ' 卡，退回 VN（' + pool.length + ' 台）');
      }
      for (let i = pool.length - 1; i > 0; i -= 1) { const j = Math.floor(Math.random() * (i + 1)); const t = pool[i]; pool[i] = pool[j]; pool[j] = t; }
      const order = (pref ? [key(pref)] : []).concat(pool.map(key));
      // FAST_SWITCH：按上游说明的判据换卡，不再傻等。
      //   failed/cancelled → 立刻下一台（记 result_message 原因）
      //   sent/delivered   → 停止换卡，进入盯页面阶段
      //   25 秒仍 pending  → 也换下一台（token 只活 1~2 分钟）
      const S = await import(ROOT + '/ops/scripts/sms-status.mjs');
      let deliveredBy = '';
      for (const s of order.slice(0, 8)) {
        const r = await D.sendSmsViaEdge(EDGE, { sn: s, number: target.number, body: target.body });
        if (!r.ok) { log('  发信 ' + s + ' http=' + r.status + '（建单失败，换下一台）'); continue; }
        const taskId = r.data && (r.data.task_id || r.data.id);
        // TERMINAL_JUDGE：必须等到终态；sent 之后再复核一次，防止它 10 秒后翻成 failed
        let w = await S.waitTask(s, taskId, { timeoutMs: 30000, gapMs: 3000 });
        if (w.status === 'sent') {
          await new Promise((rr) => setTimeout(rr, 6000));
          const again = await S.waitTask(s, taskId, { timeoutMs: 12000, gapMs: 3000 });
          const msg0 = again.task ? String(again.task.result_message || '').slice(0, 80) : '';
          log('  ' + s + ' 复核 → ' + again.status + (msg0 ? ' | ' + msg0 : ''));
          w = again;
        }
        const msg = w.task ? String(w.task.result_message || '').slice(0, 80) : '';
        log('  ' + s + ' → ' + w.status + (msg ? ' | ' + msg : ''));
        if (w.status === 'delivered') { deliveredBy = s; break; }
        if (w.status === 'sent') { deliveredBy = s + '(仅sent,未确认送达)'; break; }
        if (w.status === 'failed' || w.status === 'cancelled') continue;
      }
      log('  发信结果: ' + (deliveredBy ? ('已发出 by ' + deliveredBy) : '全部失败/超时'));
      // 盯页面 180 秒
      // KEEP_OPEN_WATCH：把等待从 180 秒拉长到 10 分钟，且结束后不关浏览器。
      // 教训（2026-12-11）：180 秒就收工并 stop()，很可能错过"刚送达"的那一刻。
      for (let i = 1; i <= 120; i += 1) {
        await pa.waitForTimeout(5000);
        const p2 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
        if (!/uplevelingstep|challenge\/iap|qrcode/.test(p2)) { log('✅ 页面推进: ' + p2); ok = true; break; }
        if (i % 6 === 0) log('  第 ' + i + ' 次: ' + p2);
      }
      if (ok) {
        await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
        await pa.waitForTimeout(8000);
        const p3 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
        log('二次进 Gmail: ' + p3 + ' → ' + (/mail\/u\//.test(p3) ? '可用 ✅' : '未进'));
      }
    }
  }
} catch (e) { log('ERR ' + String((e && e.message) || e).slice(0, 120)); }
finally {
  // 不再自动 stop：把窗口留给你观察；收到 SIGINT/SIGTERM 才优雅退出并保存 cookie
  if (process.env.KEEP_OPEN === '1') {
    log('浏览器保持打开（配置 KEEP_OPEN=1）。Ctrl+C 优雅退出。ok=' + ok);
    const stopAll = async (sig) => { log('收到 ' + sig + '，优雅退出'); try { await A.stop(); } catch { /* ignore */ } process.exit(0); };
    process.on('SIGINT', () => { stopAll('SIGINT'); });
    process.on('SIGTERM', () => { stopAll('SIGTERM'); });
    setInterval(() => {}, 60000);
  } else {
    try { await A.stop(); } catch { /* ignore */ } log('done ok=' + ok);
  }
}
