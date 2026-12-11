// drive-account.mjs —— 单浏览器、按指令逐步驱动的账号窗口
// 设计：启动一次浏览器，之后从 /tmp/acct_cmd.json 读指令逐条执行，结果写 /tmp/acct_out.json。
// 这样全程只有一个窗口，我可以一步一报告，不再反复开关浏览器。
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const EMAIL = process.env.V_EMAIL;
const PASS = process.env.V_PASS || '';
const SECRET = process.env.V_SECRET || '';
const EXIT_SN = process.env.EXIT_SN || '';
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const CMD = '/tmp/acct_cmd.json';
const OUT = '/tmp/acct_out.json';
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s=''; p.stdout.on('data',d=>s+=d); p.on('exit',()=>res(s)); p.on('error',()=>res('')); });
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');
const profileId = AP.profileIdForAccount(EMAIL);
const statePath = path.join(process.env.HOME, '.local/state/gmail-account-creator/profiles', profileId, 'storage-state.json');
// TUNNEL_RETRY：边缘偶发 502，取隧道要重试，别一失败就退出
let raw = { out: '' };
for (let i = 1; i <= 5; i += 1) {
  raw = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
  if (raw.out && raw.out.includes('"items"')) break;
  log('取隧道第 ' + i + ' 次失败，3 秒后重试');
  await new Promise((r) => setTimeout(r, 3000));
}
let entry = '';
try { const it = JSON.parse(raw).items || []; const t = (EXIT_SN && it.find((x) => x.sn === EXIT_SN)) || it.find((x) => x.status === 'running' && x.device_online === true && x.scanner_entry); if (t) entry = t.scanner_entry || ''; } catch { /* ignore */ }
if (!entry) { log('没有可用出口'); process.exit(1); }
const ip = (await curl(['-s','--max-time','10','-x',entry,'https://api.ipify.org'])).trim();
log('出口: ' + (EXIT_SN || '(auto)') + ' → ' + (ip || 'FAIL'));
const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
const A = await createAndStartProfile(profileId, entry.replace('socks5h://','socks5://'), P);
const pa = await A.getPage();
// NETLOG：记录失败请求与控制台错误 —— 验证页卡在 Loading 时要靠这个定性
const failed = [];
const consoleErrs = [];
pa.on('requestfailed', (r) => { if (failed.length < 40) failed.push({ url: String(r.url()).slice(0, 120), err: (r.failure() && r.failure().errorText) || '' }); });
pa.on('console', (m) => { if (m.type() === 'error' && consoleErrs.length < 30) consoleErrs.push(String(m.text()).slice(0, 160)); });
if (fs.existsSync(statePath)) { try { const st = JSON.parse(fs.readFileSync(statePath, 'utf8')); await pa.context().addCookies(st.cookies || []); log('注入 cookie ' + (st.cookies||[]).length + ' 条'); } catch { /* ignore */ } }
log('浏览器已启动（单实例），等待指令 /tmp/acct_cmd.json');
fs.writeFileSync(OUT, JSON.stringify({ ready: true, profileId, exitIp: ip, url: pa.url() }));

const writeOut = (o) => fs.writeFileSync(OUT, JSON.stringify(o, null, 1));
const state = async () => ({ url: cur.url(), path: String(await cur.evaluate(() => location.pathname).catch(() => '')), title: String(await cur.title().catch(() => '')) });

// MULTI_PAGE：Playwright 打开的浏览器可能有多个标签页，必须确认操作的是哪一个
let cur = pa;
let lastId = '';
setInterval(async () => {
  if (!fs.existsSync(CMD)) return;
  let c;
  try { c = JSON.parse(fs.readFileSync(CMD, 'utf8')); } catch { return; }
  if (!c || !c.id || c.id === lastId) return;
  lastId = c.id;
  try {
    if (c.cmd === 'pages') {
      const ctx = cur.context();
      const list = [];
      for (let i = 0; i < ctx.pages().length; i += 1) {
        const pg = ctx.pages()[i];
        list.push({ i, url: String(pg.url()).slice(0, 100), title: String(await pg.title().catch(() => '')).slice(0, 60) });
      }
      writeOut({ done: 'pages', pages: list, current: String(cur.url()).slice(0, 100) }); return;
    }
    else if (c.cmd === 'usee') {
      const ctx = cur.context();
      const arr = ctx.pages();
      if (arr[c.index]) { cur = arr[c.index]; await cur.bringToFront().catch(() => {}); }
      writeOut({ done: 'usee', index: c.index, url: String(cur.url()).slice(0, 100), title: String(await cur.title().catch(() => '')).slice(0, 60) }); return;
    }
    else if (c.cmd === 'goto') { await cur.goto(c.url, { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {}); await cur.waitForTimeout(c.wait || 8000); }
    else if (c.cmd === 'clickText') { const el = cur.getByText(c.text, { exact: false }).first(); const n = await el.count().catch(() => 0); if (n) { await el.click().catch(() => {}); await cur.waitForTimeout(c.wait || 5000); } writeOut({ done: 'clickText', found: n > 0, ...(await state()) }); return; }
    else if (c.cmd === 'fill') { const el = cur.locator(c.sel).first(); const n = await el.count().catch(() => 0); if (n) { await el.fill(c.value).catch(() => {}); } writeOut({ done: 'fill', found: n > 0, ...(await state()) }); return; }
    else if (c.cmd === 'fillAny') {
      // FILL_ANY_INPUT：Shadow DOM 下要靠 Playwright locator 穿透，按顺序找第一个可见输入框
      const sels = ['input[type="tel"]', 'input[name="phoneNumber"]', 'input#phoneNumberId', 'input[type="text"]', 'input'];
      let done = false, used = '';
      for (const sel of sels) {
        const el = cur.locator(sel).first();
        const n = await el.count().catch(() => 0);
        if (n) {
          const vis = await el.isVisible().catch(() => false);
          if (!vis) continue;
          await el.fill(c.value).catch(() => {});
          done = true; used = sel; break;
        }
      }
      writeOut({ done: 'fillAny', ok: done, used, ...(await state()) }); return;
    }
    else if (c.cmd === 'count') {
      // COUNT：用 locator 统计可见元素（能穿 Shadow DOM）
      const out = {};
      for (const sel of ['input', 'button', '[role=button]', 'input[type="tel"]']) {
        out[sel] = await cur.locator(sel).count().catch(() => -1);
      }
      writeOut({ done: 'count', out, ...(await state()) }); return;
    }
    else if (c.cmd === 'typeInto') {
      // TYPE_INTO：Google 这类自定义输入框，fill() 不触发框架的 input 事件；
      // 必须「点进去 → 逐字敲」，框架才会认。
      const el = cur.locator(c.sel).first();
      const n = await el.count().catch(() => 0);
      if (n) {
        await el.click().catch(() => {});
        await cur.waitForTimeout(400);
        await el.fill('').catch(() => {});
        await cur.keyboard.type(c.value, { delay: 70 }).catch(() => {});
      }
      writeOut({ done: 'typeInto', found: n > 0, ...(await state()) }); return;
    }
    else if (c.cmd === 'clickRole') { const el = cur.getByRole('button', { name: new RegExp(c.name, 'i') }).first(); const n = await el.count().catch(() => 0); if (n) { await el.click().catch(() => {}); await cur.waitForTimeout(c.wait || 6000); } writeOut({ done: 'clickRole', found: n > 0, ...(await state()) }); return; }
    else if (c.cmd === 'totp') { const F = await import(ROOT + '/farm/core/gmail-2fa.mjs'); const code = F.generateTotp(SECRET); writeOut({ done: 'totp', code, ...(await state()) }); return; }
    else if (c.cmd === 'password') { const el = cur.locator('input[type="password"]').first(); const n = await el.count().catch(() => 0); if (n) await el.fill(PASS).catch(() => {}); writeOut({ done: 'password', found: n > 0, ...(await state()) }); return; }
    else if (c.cmd === 'dump') {
      const d = await cur.evaluate(() => {
        const ins = Array.from(document.querySelectorAll('input')).map((i) => ({ type: i.type, name: i.name, id: i.id, ph: i.placeholder || '' }));
        const btns = Array.from(document.querySelectorAll('button,[role=button]')).map((b) => (b.innerText || '').trim()).filter(Boolean).slice(0, 10);
        return { ins, btns, txt: (document.body.innerText || '').replace(/\s+/g, ' ').slice(0, 260) };
      });
      writeOut({ done: 'dump', ...d, ...(await state()) }); return;
    }
    else if (c.cmd === 'frames') {
      // FRAMES_DUMP：有些页面的可点元素在子 frame 里，主 frame 只看到 Loading
      const out = [];
      for (const f of cur.frames()) {
        try {
          const info = await f.evaluate(() => ({ txt: (document.body && document.body.innerText || '').replace(/\s+/g, ' ').slice(0, 160), ins: document.querySelectorAll('input').length, btns: Array.from(document.querySelectorAll('button,[role=button]')).map((b) => (b.innerText || '').trim()).filter(Boolean).slice(0, 6) }));
          out.push({ url: String(f.url()).slice(0, 90), ...info });
        } catch { /* ignore */ }
      }
      writeOut({ done: 'frames', frames: out, ...(await state()) }); return;
    }
    else if (c.cmd === 'netlog') { writeOut({ done: 'netlog', failed, consoleErrs, ...(await state()) }); return; }
    else if (c.cmd === 'quit') { await A.stop(); writeOut({ done: 'quit' }); process.exit(0); }
    writeOut({ done: c.cmd, ...(await state()) });
  } catch (e) { writeOut({ error: String((e && e.message) || e).slice(0, 120), ...(await state()) }); }
}, 1200);
