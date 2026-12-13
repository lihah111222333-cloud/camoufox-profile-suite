// relogin-account.mjs —— 登录态丢了之后，在账号自己的设备 profile 上做一次密码 + 2FA 登录（只试一次，出验证页即停）
//
// 用法:
//   V_EMAIL=xxx node ops/scripts/relogin-account.mjs            密码和 2FA 密钥从账本读，不进日志
//   V_EMAIL=xxx HOLD=1 node ops/scripts/relogin-account.mjs     成功后不关浏览器；退出写 /tmp/hold_quit_<原生profile>
//   加 HOLD_ANY=1：停在验证页时也不关浏览器，方便人看现场
//
// 规则:
//   1) 出口先过判定：隧道必须和账本一致，地址可在同运营商同城市内漂移；不过就拒绝（V_ALLOW_IP_CHANGE=1 才放行）
//   2) 打开前先用「最后一份好的」登录态恢复：能直接进收件箱就不登录，不产生新的登录事件
//   3) 必须登录时只做一次：点账号 → 密码 → TOTP
//   4) 一旦出现 recaptcha / 恢复邮箱 / 手机验证 / couldn't verify，立即停止并记账，冷却 24 小时，不重试
import fs from 'node:fs';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const LEDGER = ROOT + '/farm/state/accounts-qr.jsonl';
const EMAIL = process.env.V_EMAIL || '';
const HOLD = process.env.HOLD === '1';
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
if (!EMAIL) { log('用法: V_EMAIL=xxx [HOLD=1] node ops/scripts/relogin-account.mjs'); process.exit(2); }
function appendLedgerRow(row) { try { fs.appendFileSync(LEDGER, JSON.stringify({ ts: new Date().toISOString(), ...row }) + '\n'); fs.chmodSync(LEDGER, 0o600); } catch { /* ignore */ } }

const acct = {};
for (const line of fs.readFileSync(LEDGER, 'utf8').split('\n')) {
  if (!line.trim()) continue;
  try { const r = JSON.parse(line); if (r.email === EMAIL) Object.assign(acct, r); } catch { /* 坏行跳过 */ }
}
const PASS = process.env.V_PASS || acct.password || '';
const SECRET = process.env.V_SECRET || acct.totpSecret || '';
if (!acct.exit || !acct.exitIp) { log('账本里没有这个号的建号出口'); process.exit(2); }
const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');

const out = { email: EMAIL, result: 'unknown' };
let session = null;
try {
  let items = [];
  for (let i = 0; i < 8 && !items.length; i += 1) {
    try { items = JSON.parse(await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400'])).items || []; } catch { /* retry */ }
    if (!items.length) await sleep(8000);
  }
  const t = items.find((x) => x.sn === acct.exit);
  const ip = t && t.scanner_entry ? (await curl(['-s', '--max-time', '12', '-x', t.scanner_entry, 'https://api.ipify.org'])).trim() : '';
  const v = await AP.judgeExit(acct, { sn: acct.exit, ip }, log);
  if (!(v.verdict === 'same' || v.verdict === 'drift' || process.env.V_ALLOW_IP_CHANGE === '1')) { log('拒绝：' + v.reason); out.result = 'refused-exit'; process.exitCode = 3; }
  else {
    if (v.verdict === 'drift') appendLedgerRow({ email: EMAIL, event: 'exit-drift', exit: acct.exit, exitIp: ip, exitOrg: v.org, exitCity: v.city, exitRegion: v.region, prevIp: v.prevIp });
    const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
    const r = await AP.openAccountBrowser({ email: EMAIL, proxy: t.scanner_entry.replace('socks5h://', 'socks5://'), options: P, log, nativeProfileId: process.env.NATIVE_PROFILE_ID || null });
    session = r.session; out.native = r.nativeProfileId;
    const page = await session.getPage();
    const path = async () => String(await page.evaluate(() => location.pathname).catch(() => ''));
    const body = async () => String(await page.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 600)).catch(() => ''));
    const settle = async () => { let last = '', stable = 0, p = ''; for (let i = 0; i < 30; i += 1) { await page.waitForTimeout(3000); p = await path(); if (p === last && p && p !== '/') stable += 1; else stable = 0; last = p; if (stable >= 2) break; } return p; };
    // 风控信号：出现任何一种就停手
    const RISK = /recaptcha|couldn.?t verify|verify your phone|recovery email|uplevelingstep|challenge\/iap|challenge\/bpp|signin\/rejected|disabled/i;
    const riskNow = async () => { const p = await path(); const b = await body(); const hit = p.match(RISK) || b.match(RISK); return hit ? (hit[0] + ' @ ' + p) : ''; };

    await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
    let p1 = await settle();
    log('打开后: ' + p1);
    if (/mail\/u\//.test(p1)) { out.result = 'inbox-by-cookies'; }
    else {
      const risk = await riskNow();
      if (risk) { out.result = 'stopped-before-login'; out.risk = risk; }
      else if (!PASS || !SECRET) { out.result = 'need-login-no-creds'; }
      else {
        // 只登录这一次，按页面一步步走：账号选择页点账号 → 「确认账号」页点 Next → 密码 → 2FA。
        // 人机验证页出现即停（不碰验证码），其余验证页（手机号 / 恢复邮箱 / 扫码）也停。每一步打一行日志。
        let acted = 0, stale = 0;
        for (let step = 0; step < 12 && acted < 5 && stale < 3; step += 1) {
          const p = await path();
          if (/mail\/u\//.test(p)) break;
          const risk = await riskNow();
          if (risk) { out.result = /recaptcha/i.test(risk) ? 'stopped-recaptcha' : 'stopped-risk'; out.risk = risk; break; }
          let did = '';
          const chip = page.getByText(EMAIL, { exact: false }).first();
          if (/accountchooser/.test(p) && await chip.count().catch(() => 0)) { await chip.click().catch(() => {}); did = 'account'; }
          const idInput = page.locator('input[type="email"]').first();
          if (!did && await idInput.count().catch(() => 0)) { await idInput.fill(EMAIL).catch(() => {}); await page.getByRole('button', { name: /^Next$/ }).first().click().catch(() => {}); did = 'email'; }
          const pw = page.locator('input[type="password"]').first();
          if (!did && await pw.count().catch(() => 0)) { await pw.fill(PASS).catch(() => {}); await page.getByRole('button', { name: /^Next$/ }).first().click().catch(() => {}); did = 'password'; }
          const ti = page.locator('input#totpPin, input[name="totpPin"], input[inputmode="numeric"]').first();
          if (!did && await ti.count().catch(() => 0)) { await ti.fill(F.generateTotp(SECRET)).catch(() => {}); await page.getByRole('button', { name: /^(Next|Verify)$/ }).first().click().catch(() => {}); did = 'totp'; }
          const nextBtn = page.getByRole('button', { name: /^Next$/ }).first();
          if (!did && /confirmidentifier/.test(p) && await nextBtn.count().catch(() => 0)) { await nextBtn.click().catch(() => {}); did = 'next'; }
          log('登录步骤 ' + (step + 1) + ' | ' + p + ' → ' + (did || '没有可操作项') + ' | ' + (await body()).slice(0, 90));
          if (did) { acted += 1; stale = 0; await page.waitForTimeout(7000); } else { stale += 1; await page.waitForTimeout(4000); }
        }
        const pEnd = await settle();
        const riskEnd = await riskNow();
        log('登录后: ' + pEnd + (riskEnd ? ' | ' + riskEnd : ''));
        if (/mail\/u\//.test(pEnd)) { out.result = 'inbox-by-login'; out.risk = ''; }
        else if (!out.result || out.result === 'unknown') { out.result = 'blocked'; out.risk = riskEnd || ('@ ' + pEnd); }
      }
    }
    out.path = await path(); out.title = String(await page.title().catch(() => ''));
    if (out.result !== 'inbox-by-cookies' && out.result !== 'inbox-by-login') { try { await page.screenshot({ path: '/tmp/relogin-' + EMAIL.replace(/[^a-zA-Z0-9]/g, '_') + '.png' }); } catch { /* ignore */ } }
    if (HOLD && (out.result === 'inbox-by-cookies' || out.result === 'inbox-by-login' || process.env.HOLD_ANY === '1')) {
      try { await AP.saveLoginState(session, { page }).catch(() => null); } catch { /* ignore */ }
      AP.trackGoodStorageState(r.nativeProfileId);
      const QUIT = '/tmp/hold_quit_' + r.nativeProfileId;
      try { fs.rmSync(QUIT, { force: true }); } catch { /* ignore */ }
      setInterval(async () => { try { await AP.saveLoginState(session, { page }); } catch { /* ignore */ } AP.trackGoodStorageState(r.nativeProfileId); }, 120000);
      setInterval(() => { if (fs.existsSync(QUIT)) { (async () => { try { await AP.saveLoginState(session, { page }).catch(() => null); } catch { /* ignore */ } AP.trackGoodStorageState(r.nativeProfileId); await session.stop().catch(() => null); log('已优雅退出'); process.exit(0); })(); } }, 1000);
      log('浏览器保持打开；退出：touch ' + QUIT);
      await new Promise(() => {});
    }
  }
} catch (e) {
  out.result = 'error'; out.error = String((e && e.message) || e).slice(0, 160);
  log('ERR ' + out.error);
} finally {
  if (session) { try { await AP.saveLoginState(session).catch(() => null); AP.trackGoodStorageState(session.profileId); await session.stop(); } catch { /* ignore */ } }
  appendLedgerRow({ email: EMAIL, event: 'relogin-check', result: out.result, risk: out.risk || '', path: out.path || '', nativeProfile: out.native || '' });
  log('RESULT ' + JSON.stringify(out));
  process.exit(out.result.startsWith('inbox') ? 0 : 1);
}
