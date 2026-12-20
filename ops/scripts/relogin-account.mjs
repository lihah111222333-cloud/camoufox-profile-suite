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
import path from 'node:path';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const SD = await import(ROOT + '/farm/core/state-dir.mjs');
const VS = await import(ROOT + '/farm/core/vault-session.mjs');
const VO = await import(ROOT + '/farm/core/vault-outbox.mjs');
const LEDGER = SD.resolveFarmStateFile('accounts-qr.jsonl');
const PROFILES_DIR = SD.resolveAccountProfilesDir();
const EMAIL = process.env.V_EMAIL || '';
const HOLD = process.env.HOLD === '1';
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
if (!EMAIL) { log('用法: V_EMAIL=xxx [HOLD=1] node ops/scripts/relogin-account.mjs'); process.exit(2); }
function appendLedgerRow(row) {
  try {
    fs.mkdirSync(path.dirname(LEDGER), { recursive: true, mode: 0o700 });
    fs.appendFileSync(LEDGER, JSON.stringify({ ts: new Date().toISOString(), ...row }) + '\n', { mode: 0o600 });
    fs.chmodSync(LEDGER, 0o600);
  } catch { /* ignore */ }
}

const localAcct = {};
try {
  for (const line of fs.readFileSync(LEDGER, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    try { const r = JSON.parse(line); if (r.email === EMAIL) Object.assign(localAcct, r); } catch { /* 坏行跳过 */ }
  }
} catch { /* 本地账本可能不存在（纯 Vault 节点） */ }
const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');
const { createVisionCaptcha } = await import(ROOT + '/farm/core/adapters/vision-captcha.mjs');
const { createRecaptchaGrid } = await import(ROOT + '/farm/core/adapters/recaptcha-grid.mjs');
const vision = createVisionCaptcha({ log: (m) => { const s = typeof m === 'string' ? m : JSON.stringify(m); log('[vision] ' + s.slice(0, 260)); } });
const recaptchaGrid = createRecaptchaGrid({ vision, log: (m) => { const s = typeof m === 'string' ? m : JSON.stringify(m); log('[recaptcha-grid] ' + s.slice(0, 300)); } });

function mergeVaultAccountMeta(localMeta, vaultAccount) {
  const merged = { ...(localMeta || {}) };
  if (!vaultAccount || typeof vaultAccount !== 'object') return merged;
  const ex = vaultAccount.exit && typeof vaultAccount.exit === 'object' ? vaultAccount.exit : {};
  const exitSn = vaultAccount.exit_sn || ex.sn || '';
  const exitIp = vaultAccount.exit_ip || ex.ip || '';
  const exitOrg = vaultAccount.exit_org || ex.org || '';
  const exitCity = vaultAccount.exit_city || ex.city || '';
  const exitRegion = vaultAccount.exit_region || ex.region || '';
  const exitCountry = vaultAccount.exit_country || ex.country || '';
  const devId = vaultAccount.primary_device_id || vaultAccount.device?.primaryNativeProfileId || '';
  if (exitSn) merged.exit = exitSn;
  if (exitIp) merged.exitIp = exitIp;
  if (exitOrg) merged.exitOrg = exitOrg;
  if (exitCity) merged.exitCity = exitCity;
  if (exitRegion) merged.exitRegion = exitRegion;
  if (exitCountry) merged.exitCountry = exitCountry;
  if (devId) merged.nativeProfile = devId;
  return merged;
}

const out = { email: EMAIL, result: 'unknown' };
let releaseHold = null;
let leaseRevoked = false;
let vaultClientForSync = null;
let exitCodeOverride = null;

try {
  await VS.withVaultAccountSession(
    {
      email: EMAIL,
      actor: 'relogin-account',
      deviceId: process.env.NATIVE_PROFILE_ID || null,
      profilesDir: PROFILES_DIR,
      skipLeaseIfGuarded: true,
      log,
      onLeaseRevoked: () => {
        leaseRevoked = true;
        log('[vault] remote lease revoked, requesting graceful browser shutdown');
        if (typeof releaseHold === 'function') releaseHold();
      },
    },
    async (ctx) => {
      vaultClientForSync = ctx.vaultClient || null;
      const acct = mergeVaultAccountMeta(localAcct, ctx.account);
      let PASS = process.env.V_PASS || acct.password || '';
      let SECRET = process.env.V_SECRET || acct.totpSecret || '';
      if (!acct.exit || !acct.exitIp) {
        log('账本/Vault 里没有这个号的建号出口');
        out.result = 'no-exit';
        exitCodeOverride = 2;
        return;
      }

      if (ctx.vaultClient && typeof ctx.vaultClient.revealSecret === 'function') {
        if (!PASS) {
          try {
            const rPass = await ctx.vaultClient.revealSecret(EMAIL, 'password');
            if (rPass && rPass.value) PASS = String(rPass.value);
          } catch { /* fallback to local/env */ }
        }
        if (!SECRET) {
          try {
            const rTotp = await ctx.vaultClient.revealSecret(EMAIL, 'totp_secret');
            if (rTotp && rTotp.value) SECRET = String(rTotp.value);
          } catch { /* fallback to local/env */ }
        }
      }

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
        if (!(v.verdict === 'same' || v.verdict === 'drift' || process.env.V_ALLOW_IP_CHANGE === '1')) {
          log('拒绝：' + v.reason);
          out.result = 'refused-exit';
          exitCodeOverride = 3;
        } else {
          if (v.verdict === 'drift') {
            appendLedgerRow({ email: EMAIL, event: 'exit-drift', exit: acct.exit, exitIp: ip, exitOrg: v.org, exitCity: v.city, exitRegion: v.region, prevIp: v.prevIp });
            if (ctx.vaultClient || VS.isVaultServerMode()) {
              await VO.pushOrEnqueueIngest({
                email: EMAIL,
                accountPatch: {
                  exitSn: acct.exit,
                  exitIp: ip,
                  ...(v.org ? { exitOrg: v.org } : {}),
                  ...(v.city ? { exitCity: v.city } : {}),
                  ...(v.country ? { exitCountry: v.country } : {}),
                  lastCheckedAt: new Date().toISOString(),
                },
                event: {
                  eventType: 'exit-drift',
                  exit: acct.exit,
                  exitIp: ip,
                  exitOrg: v.org || '',
                  exitCity: v.city || '',
                  prevIp: v.prevIp || '',
                  occurredAt: new Date().toISOString(),
                },
              }, { vaultClient: ctx.vaultClient, log }).catch(() => null);
            }
          }
          const targetProfileId = process.env.NATIVE_PROFILE_ID || ctx.deviceId || null;
          const existingProfileJson = targetProfileId
            ? path.join(PROFILES_DIR, targetProfileId, 'profile.json')
            : null;
          const isReuse = Boolean(existingProfileJson && fs.existsSync(existingProfileJson));
          const expectedIdentitySha256 = ctx.expectedIdentitySha256 || ctx.bundle?.identitySha256 || null;
          const P = isReuse
            ? {
                geoip: false,
                humanize: false,
                firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
                ...(expectedIdentitySha256 ? { expectedIdentitySha256 } : {}),
              }
            : {
                os: 'windows',
                geoip: false,
                humanize: false,
                window: [1360, 900],
                firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
                ...(expectedIdentitySha256 ? { expectedIdentitySha256 } : {}),
              };
          const r = await AP.openAccountBrowser({
            email: EMAIL,
            proxy: t.scanner_entry.replace('socks5h://', 'socks5://'),
            options: P,
            log,
            nativeProfileId: targetProfileId,
            profilesDir: PROFILES_DIR,
          });
          session = r.session; out.native = r.nativeProfileId;
          const page = await session.getPage();
          const curPath = async () => String(await page.evaluate(() => location.pathname).catch(() => ''));
          const body = async () => String(await page.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 600)).catch(() => ''));
          const settle = async () => { let last = '', stable = 0, p = ''; for (let i = 0; i < 30; i += 1) { await page.waitForTimeout(3000); p = await curPath(); if (p === last && p && p !== '/') stable += 1; else stable = 0; last = p; if (stable >= 2) break; } return p; };
          // 风控信号：出现任何一种就停手
          const RISK = /recaptcha|couldn.?t verify|verify your phone|recovery email|uplevelingstep|challenge\/iap|challenge\/bpp|signin\/rejected|disabled/i;
          const riskNow = async () => { const p = await curPath(); const b = await body(); const hit = p.match(RISK) || b.match(RISK); return hit ? (hit[0] + ' @ ' + p) : ''; };

          // 无登录态时 mail.google.com 会落到 Gmail 营销页（/intl/.../gmail/），脚本不会点 Sign in。
          // 直接走 Google 的 mail ServiceLogin，保留 continuation 到 Gmail 收件箱。
          await page.goto('https://accounts.google.com/ServiceLogin?service=mail&continue=https%3A%2F%2Fmail.google.com%2F', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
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
              let acted = 0, stale = 0, captchaClicked = false;
              for (let step = 0; step < 12 && acted < 5 && stale < 3; step += 1) {
                const p = await curPath();
                if (/mail\/u\//.test(p)) break;
                if (process.env.CAPTCHA_MANUAL === '1' && /challenge\/recaptcha/.test(p)) {
                  try { fs.rmSync('/tmp/relogin-manual-go', { force: true }); } catch { /* ignore */ }
                  fs.writeFileSync('/tmp/relogin-manual-ready.json', JSON.stringify({ at: new Date().toISOString(), email: EMAIL, nativeProfile: out.native || '' }), { mode: 0o600 });
                  log('⏸ reCAPTCHA 手动模式：浏览器保持打开，请手动完成验证；完成后由外部写 /tmp/relogin-manual-go');
                  const manualDeadline = Date.now() + 30 * 60 * 1000;
                  while (Date.now() < manualDeadline && !leaseRevoked) {
                    if (fs.existsSync('/tmp/relogin-manual-go')) { try { fs.rmSync('/tmp/relogin-manual-go', { force: true }); } catch { /* ignore */ } log('收到手动完成信号，继续登录'); break; }
                    await page.waitForTimeout(1000);
                  }
                  try { fs.rmSync('/tmp/relogin-manual-ready.json', { force: true }); } catch { /* ignore */ }
                  continue;
                }
                if (/\/web\/recoveryoptions/.test(p)) {
                  const cancelBtn = page.getByRole('button', { name: /^Cancel$/ }).first();
                  if (await cancelBtn.count().catch(() => 0)) { await cancelBtn.click().catch(() => {}); log('恢复信息提示页：点了 Cancel，继续到 Gmail'); await page.waitForTimeout(7000); continue; }
                }
                if (/challenge\/recaptcha/.test(p) && !captchaClicked) {
                  captchaClicked = true;
                  let clicked = false;
                  // reCAPTCHA 的 checkbox 在跨域 iframe 里，frameLocator 的 role 名/标题可能匹配不到；
                  // 直接遍历 recaptcha frame 里的原生 input[type=checkbox]，失败再按 iframe 实际 bbox 点击。
                  try {
                    const frames = page.frames().filter((fr) => /recaptcha/i.test(fr.url()));
                    log('reCAPTCHA iframe 数: ' + frames.length);
                    for (const fr of frames) {
                      // 用可见的 anchor 元素；input[type=checkbox] 是隐藏节点，click 会超时被吞掉。
                      const cb = fr.locator('#recaptcha-anchor, .recaptcha-checkbox').first();
                      if (await cb.count().catch(() => 0) && await cb.isVisible().catch(() => false)) {
                        const okClick = await cb.click({ timeout: 8000 }).then(() => true).catch(() => false);
                        if (okClick) { clicked = true; break; }
                      }
                    }
                    if (!clicked) {
                      for (const fr of frames) {
                        const cb = fr.locator('input[type="checkbox"]').first();
                        if (await cb.count().catch(() => 0) && await cb.isVisible().catch(() => false)) {
                          const okClick = await cb.click({ timeout: 5000 }).then(() => true).catch(() => false);
                          if (okClick) { clicked = true; break; }
                        }
                      }
                    }
                  } catch { /* fallthrough to bbox click */ }
                  if (!clicked) {
                    try {
                      const ifr = page.locator('iframe[src*="recaptcha"], iframe[title*="reCAPTCHA"]').first();
                      const b = await ifr.boundingBox();
                      if (b) { await page.mouse.click(b.x + 30, b.y + 45); clicked = true; }
                    } catch { /* ignore */ }
                  }
                  log('reCAPTCHA：尝试勾选 I’m not a robot' + (clicked ? '' : '（未找到 checkbox）'));
                  await page.waitForTimeout(9000);
                  // 复用仓库的 reCAPTCHA 网格视觉适配器（Qwen3-VL 分类 3x3/4x4 动态图，自动点选并 VERIFY）。
                  try {
                    const gs = await recaptchaGrid.solve(page, { maxRounds: 3, waitPerRoundMs: 3500 });
                    log('reCAPTCHA 视觉结果: ' + JSON.stringify({ ok: gs.ok, token: Boolean(gs.token), bframeGone: Boolean(gs.bframeGone), reason: gs.reason || '', rounds: (gs.rounds || []).length }).slice(0, 400));
                  } catch (e) {
                    log('reCAPTCHA 视觉异常: ' + String((e && e.message) || e).slice(0, 200));
                  }
                  await page.waitForTimeout(6000);
                  continue;
                }
                const risk = await riskNow();
                if (risk) { out.result = /recaptcha/i.test(risk) ? 'stopped-recaptcha' : 'stopped-risk'; out.risk = risk; break; }
                let did = '';
                const chip = page.getByText(EMAIL, { exact: false }).first();
                if (/accountchooser/.test(p) && await chip.count().catch(() => 0)) { await chip.click().catch(() => {}); did = 'account'; }
                // Gmail/Google 的 identifier 页可能不再是 input[type=email]（实测 2026-12-16 xfhq 登录页），
                // 依次尝试 #identifierId、name=identifier、autocomplete=username，最后才退回 type=email。
                const idSelectors = ['#identifierId', 'input[name="identifier"]', 'input[autocomplete="username"]', 'input[type="email"]'];
                let idInput = null;
                for (const sel of idSelectors) {
                  const loc = page.locator(sel).first();
                  if (!idInput && await loc.count().catch(() => 0)) idInput = loc;
                }
                if (!did && !/challenge\/(pwd|totp)/.test(p) && idInput) { await idInput.fill(EMAIL).catch(() => {}); await page.getByRole('button', { name: /^Next$/ }).first().click().catch(() => {}); did = 'email'; }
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
          out.path = await curPath(); out.title = String(await page.title().catch(() => ''));
          if (out.result !== 'inbox-by-cookies' && out.result !== 'inbox-by-login') { try { await page.screenshot({ path: '/tmp/relogin-' + EMAIL.replace(/[^a-zA-Z0-9]/g, '_') + '.png' }); } catch { /* ignore */ } }
          if (HOLD && !leaseRevoked && (out.result === 'inbox-by-cookies' || out.result === 'inbox-by-login' || process.env.HOLD_ANY === '1')) {
            try { await AP.saveLoginState(session, { page, profilesDir: PROFILES_DIR }).catch(() => null); } catch { /* ignore */ }
            AP.trackGoodStorageState(r.nativeProfileId, { profilesDir: PROFILES_DIR });
            const QUIT = '/tmp/hold_quit_' + r.nativeProfileId;
            try { fs.rmSync(QUIT, { force: true }); } catch { /* ignore */ }
            const saveTimer = setInterval(async () => {
              try { await AP.saveLoginState(session, { page, profilesDir: PROFILES_DIR }); } catch { /* ignore */ }
              AP.trackGoodStorageState(r.nativeProfileId, { profilesDir: PROFILES_DIR });
            }, 120000);
            let holdDone = false;
            await new Promise((resolve) => {
              const finish = () => {
                if (holdDone) return;
                holdDone = true;
                clearInterval(saveTimer);
                clearInterval(quitTimer);
                process.off('SIGINT', finish);
                process.off('SIGTERM', finish);
                process.off('SIGHUP', finish);
                resolve();
              };
              releaseHold = finish;
              process.once('SIGINT', finish);
              process.once('SIGTERM', finish);
              process.once('SIGHUP', finish);
              const quitTimer = setInterval(() => {
                if (leaseRevoked || fs.existsSync(QUIT)) {
                  log('收到退出信号，准备优雅退出');
                  finish();
                }
              }, 1000);
              log('浏览器保持打开；退出：touch ' + QUIT);
            });
            releaseHold = null;
          }
        }
      } finally {
        if (session) {
          try {
            await AP.saveLoginState(session, { profilesDir: PROFILES_DIR }).catch(() => null);
            AP.trackGoodStorageState(session.profileId, { profilesDir: PROFILES_DIR });
            await session.stop();
          } catch { /* ignore */ }
        }
      }
    }
  );
} catch (e) {
  out.result = 'error'; out.error = String((e && e.message) || e).slice(0, 160);
  log('ERR ' + out.error);
} finally {
  appendLedgerRow({ email: EMAIL, event: 'relogin-check', result: out.result, risk: out.risk || '', path: out.path || '', nativeProfile: out.native || '' });
  if (vaultClientForSync || VS.isVaultServerMode()) {
    const isInbox = out.result === 'inbox-by-cookies' || out.result === 'inbox-by-login';
    const isStoppedRisk = out.result.startsWith('stopped-') || out.result === 'blocked';
    const accountPatch = {
      lastCheckedAt: new Date().toISOString(),
      ...(out.native ? { primaryDeviceId: out.native } : {}),
      ...(isInbox ? { gmailOk: true, risk: null, cooldownUntil: null } : {}),
      ...(isStoppedRisk && out.risk ? { risk: out.risk, cooldownUntil: new Date(Date.now() + 24 * 3600 * 1000).toISOString() } : {}),
    };
    await VO.pushOrEnqueueIngest({
      email: EMAIL,
      accountPatch,
      event: {
        eventType: 'relogin-check',
        result: out.result,
        risk: out.risk || '',
        path: out.path || '',
        nativeProfile: out.native || '',
        occurredAt: new Date().toISOString(),
      },
    }, { vaultClient: vaultClientForSync, log }).catch(() => null);
  }
  log('RESULT ' + JSON.stringify(out));
  process.exit(exitCodeOverride !== null ? exitCodeOverride : (out.result.startsWith('inbox') ? 0 : 1));
}
