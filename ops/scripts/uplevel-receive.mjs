// uplevel-receive.mjs —— B 方案：独占一个 VN 号，让 Google 把验证码发到我们号上，再收码填入
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const EMAIL = process.env.V_EMAIL, PASS = process.env.V_PASS, SECRET = process.env.V_SECRET;
const EXIT_SN = process.env.EXIT_SN || '';
const COUNTRY = process.env.POOL_COUNTRY || 'VN';
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s=''; p.stdout.on('data',d=>s+=d); p.on('exit',()=>res(s)); p.on('error',()=>res('')); });
const S = await import(ROOT + '/ops/scripts/sms-status.mjs');
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');
const { resolveDefaultHeadless } = await import(ROOT + '/farm/core/env-matrix.js');
const profileId = AP.profileIdForAccount(EMAIL);
const statePath = path.join(process.env.HOME, '.local/state/gmail-account-creator/profiles', profileId, 'storage-state.json');

const raw = await curl(['-s','--max-time','25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
let entry = '';
try { const it = JSON.parse(raw).items || []; const t = (EXIT_SN && it.find((x) => x.sn === EXIT_SN)) || it.find((x) => x.status === 'running' && x.device_online === true && x.scanner_entry); if (t) entry = t.scanner_entry || ''; } catch { /* ignore */ }
if (!entry) { log('没有可用出口'); process.exit(1); }

log('① 独占取号（' + COUNTRY + '）');
const lease = await S.allocateNumber(COUNTRY, 900);
if (!lease || !lease.phone) { log('取号失败: ' + JSON.stringify(lease).slice(0, 120)); process.exit(1); }
log('   拿到号码 ' + lease.phone + '（device_id=' + lease.device_id + '，到期 ' + lease.expires_at + '）');

const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, headless: resolveDefaultHeadless(), window: [1280, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
const A = await createAndStartProfile(profileId, entry.replace('socks5h://','socks5://'), P);
let ok = false;
try {
  const pa = await A.getPage();
  if (fs.existsSync(statePath)) { try { const st = JSON.parse(fs.readFileSync(statePath, 'utf8')); await pa.context().addCookies(st.cookies || []); } catch { /* ignore */ } }
  await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
  await pa.waitForTimeout(7000);
  let p1 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
  log('② Gmail 首次: ' + p1);
  if (/accountchooser|signin/.test(p1) && PASS) {
    const chip = pa.getByText(EMAIL, { exact: false }).first();
    if (await chip.count().catch(() => 0)) { await chip.click().catch(() => {}); await pa.waitForTimeout(6000); }
    const pw = pa.locator('input[type="password"]').first();
    if (await pw.count().catch(() => 0)) { await pw.fill(PASS).catch(() => {}); await pa.getByRole('button', { name: /Next|下一步/i }).first().click().catch(() => {}); }
    await pa.waitForTimeout(6000);
    const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');
    for (let i = 0; i < 6; i += 1) {
      const ti = pa.locator('input[type="tel"], input[name="totpPin"], input#totpPin').first();
      if (await ti.count().catch(() => 0)) { await ti.fill(F.generateTotp(SECRET)).catch(() => {}); await pa.getByRole('button', { name: /Next|Verify|下一步|验证/i }).first().click().catch(() => {}); break; }
      await pa.waitForTimeout(4000);
    }
    await pa.waitForTimeout(6000);
    await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
    await pa.waitForTimeout(8000);
    p1 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
    log('   登录后: ' + p1);
  }
  if (/mail\/u\//.test(p1)) { log('已是收件箱，无需验证'); ok = true; }
  else {
    log('③ 选择「Verify your phone number」');
    const opt = pa.getByText('Verify your phone number', { exact: false }).first();
    if (await opt.count().catch(() => 0)) { await opt.click().catch(() => {}); await pa.waitForTimeout(6000); }
    else log('   没找到该选项，页面可能已变');
    // 填号码：优先整体填 +84 号
    let filled = false;
    for (const sel of ['input[type="tel"]', 'input[name="phoneNumber"]', 'input#phoneNumberId']) {
      const inp = pa.locator(sel).first();
      if (await inp.count().catch(() => 0)) {
        await inp.fill(lease.phone).catch(() => {});
        filled = true;
        log('   已填号码到 ' + sel);
        break;
      }
    }
    if (!filled) {
      // DOM_DUMP：没找到输入框时，把页面里真实的 input/button 结构打出来，别猜
      try {
        const dump = await pa.evaluate(() => {
          const ins = Array.from(document.querySelectorAll('input')).map((i) => ({ type: i.type, name: i.name, id: i.id, aria: i.getAttribute('aria-label') || '', ph: i.placeholder || '' }));
          const btns = Array.from(document.querySelectorAll('button, [role=button]')).map((b) => (b.innerText || '').trim()).filter(Boolean).slice(0, 12);
          const txt = (document.body.innerText || '').replace(/\s+/g, ' ').slice(0, 200);
          return { ins, btns, txt };
        });
        log('   DOM: inputs=' + JSON.stringify(dump.ins).slice(0, 300));
        log('   DOM: buttons=' + JSON.stringify(dump.btns).slice(0, 200));
        log('   DOM: text=' + dump.txt.slice(0, 160));
      } catch (e) { log('   dump 失败: ' + String(e.message).slice(0, 60)); }
    }
    await pa.waitForTimeout(1500);
    // BTN_NEXT：这一页的按钮是 Next（不是 Send），两种都试
    let clicked = false;
    for (const re of [/^Next$/i, /Next|下一步/i, /Send|发送/i]) {
      const btn = pa.getByRole('button', { name: re }).first();
      if (await btn.count().catch(() => 0)) { await btn.click().catch(() => {}); log('   已点按钮 ' + re); clicked = true; break; }
    }
    if (!clicked) log('   没找到 Next/Send 按钮');
    await pa.waitForTimeout(8000);
    // 轮询来件
    log('④ 轮询该号来件（最多 3 分钟）');
    let code = '';
    const t0 = Date.now();
    while (Date.now() - t0 < 180000 && !code) {
      const msgs = await S.receivedMessages(lease.phone, { limit: 5 });
      for (const m of msgs) {
        const txt = String(m.message_text || '');
        const mm = /(?:G-)?(\d{6})/.exec(txt);
        if (mm && /google/i.test(txt + String(m.contact_number || ''))) { code = mm[1]; log('   收到验证码 ' + code + '（来自 ' + (m.contact_number||'') + '）'); break; }
      }
      if (!code) { log('   还没到，等 10 秒'); await pa.waitForTimeout(10000); }
    }
    if (!code) log('   3 分钟内没收到验证码');
    else {
      const codeInput = pa.locator('input[type="tel"], input[name="code"], input#code').first();
      if (await codeInput.count().catch(() => 0)) { await codeInput.fill(code).catch(() => {}); await pa.getByRole('button', { name: /Next|Verify|下一步|验证/i }).first().click().catch(() => {}); log('   已提交验证码'); }
      await pa.waitForTimeout(10000);
      const p2 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
      log('⑤ 提交后页面: ' + p2);
      if (!/uplevelingstep|challenge\/iap|signin/.test(p2)) {
        await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
        await pa.waitForTimeout(8000);
        const p3 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
        log('   二次进 Gmail: ' + p3 + ' → ' + (/mail\/u\//.test(p3) ? '可用 ✅' : '未进'));
        ok = /mail\/u\//.test(p3);
      }
    }
  }
} catch (e) { log('ERR ' + String((e && e.message) || e).slice(0, 120)); }
finally {
  log('⑥ 释放号码');
  const rel = await S.releaseNumber(lease);
  log('   release: ' + JSON.stringify(rel).slice(0, 120));
  if (process.env.KEEP_OPEN === '1') {
    log('浏览器保持打开。Ctrl+C 退出。ok=' + ok);
    const stopAll = async (sig) => { try { await A.stop(); } catch { /* ignore */ } process.exit(0); };
    process.on('SIGINT', () => { stopAll('SIGINT'); }); process.on('SIGTERM', () => { stopAll('SIGTERM'); });
    setInterval(() => {}, 60000);
  } else { try { await A.stop(); } catch { /* ignore */ } log('done ok=' + ok); }
}
