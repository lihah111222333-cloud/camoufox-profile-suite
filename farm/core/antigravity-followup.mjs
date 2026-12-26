// antigravity-followup.mjs — 在已打开的账号浏览器 page/session 内连续完成 OAuth 与资格验证。
// 目的：Gmail 成功后不要关浏览器、不要重新开 profile，直接同会话拿 RT，再同会话做资格验证。
import fs from 'node:fs';
import path from 'node:path';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const AO = await import(ROOT + '/farm/core/antigravity-oauth.mjs');
const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');
const QR = await import(ROOT + '/farm/core/qr-verify.mjs');
const D = await import(ROOT + '/farm/core/dpv-sms.mjs');
const PD = await import(ROOT + '/farm/core/phone-dedupe.mjs');
const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');
const { resolveDefaultHeadless } = await import(ROOT + '/farm/core/env-matrix.js');
const SD = await import(ROOT + '/farm/core/state-dir.mjs');
const VO = await import(ROOT + '/farm/core/vault-outbox.mjs');
const L = await import(ROOT + '/farm/core/resource-lock.mjs');

const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083'; // 2026-12-23: 默认端口对齐 batch_sms（18085 没人监听，导致 AF 没有可用发信设备）
const VERIFY_EVENTS_FILE = String(process.env.SIGNUP_EVENT_SPOOL || '').trim()
  ? path.resolve(String(process.env.SIGNUP_EVENT_SPOOL).trim())
  : SD.resolveFarmStateFile('verification-events.jsonl');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pathOf = (page) => page.evaluate(() => String(location.pathname)).catch(() => '');
const textOf = (page) => page.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 1600)).catch(() => '');

async function jsonFetch(url) {
  // phone-edge 对带 gzip 的请求会返回 502（body 是 gzip 片段）；强制 identity 才能拿到 JSON。
  try { const r = await fetch(url, { headers: { 'accept-encoding': 'identity' } }); if (!r.ok) { if (process.env.AF_DEBUG_FETCH === '1') console.error('[jsonFetch non-ok]', r.status, url); return null; } return await r.json(); } catch (e) { if (process.env.AF_DEBUG_FETCH === '1') console.error('[jsonFetch err]', String(e && e.message || e).slice(0,160), url); return null; }
}

function appendLedger(email, extra) {
  try {
    const file = process.env.ACCOUNT_LEDGER || path.join(ROOT, 'farm/state/accounts-qr.jsonl');
    fs.appendFileSync(file, JSON.stringify({ ts: new Date().toISOString(), email, ...extra }) + '\n', { mode: 0o600 });
  } catch { /* ignore */ }
}

async function syncVaultOAuth({ email, acctId = '', token, nativeProfile = '', exitSn = '', log = () => {} }) {
  try {
    if (!token || !token.refresh_token) return;
    const oauthToken = {
      provider: 'antigravity',
      refresh_token: token.refresh_token,
      access_token: token.access_token || '',
      id_token: token.id_token || '',
      scope: token.scope || '',
      tier_id: token.tier_id || null,
      project_id: token.project_id || null,
      eligibility: token.eligibility || null,
      validation_required: Boolean(token.validation_required),
      models_count: Number(token.models_count || 0),
      expires_at: token.expires_at || null,
    };
    const now = new Date().toISOString();
    await VO.pushOrEnqueueIngest({
      email: String(email || '').trim().toLowerCase(),
      acctId: acctId || nativeProfile || '',
      rotate: true,
      oauthToken,
      accountPatch: {
        lastEvent: 'antigravity-oauth',
        ...(nativeProfile ? { primaryDeviceId: nativeProfile } : {}),
        ...(exitSn ? { exitSn } : {}),
        ...(token.eligibility ? { eligibility: token.eligibility } : {}),
        validationRequired: Boolean(token.validation_required),
        ...(token.project_id ? { projectId: token.project_id } : {}),
        ...(Number(token.models_count || 0) > 0 ? { modelsCount: Number(token.models_count) } : {}),
        lastCheckedAt: now,
      },
      events: [{
        eventType: 'antigravity-oauth',
        occurredAt: now,
        payload: {
          ok: token.eligibility === 'ready', stage: 'done', hasToken: true,
          eligibility: token.eligibility || '', projectId: token.project_id || '',
          validationRequired: Boolean(token.validation_required), modelsCount: Number(token.models_count || 0),
        },
      }],
    }, { log });
  } catch (e) {
    log('AF Vault OAuth 同步失败: ' + String((e && e.message) || e).slice(0, 140));
  }
}

async function syncVaultDeviceAttempt({ email, acctId = '', deviceId = '', flowType = 'antigravity_validation', reason = 'not-verified', targetNumber = '', taskId = '', exitIp = '', occurredAt = new Date().toISOString(), log = () => {} }) {
  try {
    await VO.pushOrEnqueueIngest({
      email: String(email || '').trim().toLowerCase(),
      acctId: acctId || '',
      events: [{
        eventType: 'device_attempt',
        occurredAt,
        payload: {
          device_id: deviceId || undefined,
          sender_device_id: deviceId || undefined,
          target_number: targetNumber || undefined,
          reason, flow_type: flowType, exit_ip: exitIp || undefined,
          task_id: taskId || undefined,
        },
      }],
    }, { log });
  } catch (e) {
    log('AF Vault device_attempt 同步失败: ' + String((e && e.message) || e).slice(0, 120));
  }
}

function appendLocalVerificationEvent(body) {
  try {
    const occurredAt = body.occurred_at || new Date().toISOString();
    fs.mkdirSync(path.dirname(VERIFY_EVENTS_FILE), { recursive: true, mode: 0o700 });
    fs.appendFileSync(VERIFY_EVENTS_FILE, JSON.stringify({ ts: occurredAt, kind: 'event', run_id: '', ...body, occurred_at: occurredAt }) + '\n', { mode: 0o600 });
  } catch { /* ignore */ }
}

/** 在同一个 page 内打开 OAuth，拿 RT/项目/validationUrl。 */
export async function runRtInPage({ page, session, email, exitSn, proxy, version, nativeProfile, password = '', totpSecret = '', log = () => {} }) {
  const state = AO.newState();
  const cb = await AO.startCallbackServer({ state });
  let localProxy = null;
  let fromBrowser = null;
  let serverRes = null;
  const onRequest = (req) => {
    try {
      const u = String(req.url());
      if (u.startsWith(cb.redirectUri)) {
        const j = cb.acceptFromBrowser(u);
        if (j.ok) fromBrowser = j;
      }
    } catch { /* ignore */ }
  };
  try {
    let dynamicPortAllowed = false;
    if (session?.securityGuards && typeof session.securityGuards.allowLocalPort === 'function') {
      try {
        session.securityGuards.allowLocalPort(cb.port);
        dynamicPortAllowed = true;
      } catch {
        // managed-proxy 模式不允许本地端口白名单，回退请求层截获
      }
    }
    session._afRevokeCbPort = dynamicPortAllowed
      ? () => { try { session.securityGuards.revokeLocalPort?.(cb.port); } catch { /* ignore */ } }
      : null;

    const netdPort = Number(session?.networkEngine?.port);
    const netdKind = String(session?.networkEngine?.kind || 'socks5').toLowerCase();
    const hasSessionNetd = Number.isInteger(netdPort) && netdPort > 0 && netdPort <= 65535;
    if (!hasSessionNetd && (!proxy || !String(proxy).trim())) {
      throw new Error('AF OAuth 缺少账号绑定代理，已阻断物理出口直连');
    }
    let apiProxy = '';
    if (hasSessionNetd) {
      apiProxy = netdKind === 'http'
        ? `http://127.0.0.1:${netdPort}`
        : `socks5h://127.0.0.1:${netdPort}`;
      log(`AF API 出站复用同会话 netd 引擎 (${apiProxy})`);
    } else {
      apiProxy = AO.normalizeCurlProxy(String(proxy), { requireProxy: true, targetUrl: 'https://oauth2.googleapis.com/token' });
      if (/^socks5h?:\/\//i.test(apiProxy)) {
        try {
          localProxy = await AO.startLocalProxy(apiProxy, { log });
          apiProxy = localProxy.url;
          log('AF API 出站走本地代理');
        } catch (e) {
          log('AF 本地代理启动失败，改用远程 SOCKS5h 代理（严禁直连物理出口）: ' + String((e && e.message) || e).slice(0, 120));
        }
      }
    }
    cb.waitForCode().then((x) => { serverRes = x; });
    session.context.on('request', onRequest);
    const authUrl = AO.buildAuthUrl({ redirectUri: cb.redirectUri, state, loginHint: email });
    log('AF OAuth 打开授权页（回调 ' + cb.redirectUri + '）');
    await page.goto(authUrl, { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
    const t0 = Date.now();
    let nativeNotice = false, consent = false, chooser = false;
    let lastLog = 0;
    let humanSince = 0, humanPausedMs = 0;
    let ippCodeSince = 0, ippSends = 0;
    while (Date.now() - t0 - humanPausedMs < 180000 && !fromBrowser && !serverRes) {
      const p = await pathOf(page);
      const b = await textOf(page);
      if (password && (/challenge\/pwd/i.test(p) || /Enter your password|输入密码/i.test(b))) {
        const pwIn = page.locator('input[type="password"]').first();
        if (await pwIn.count().catch(() => 0)) {
          await pwIn.fill(password).catch(() => {});
          const btn = page.getByRole('button', { name: /^(Next|下一步|Sign in|Continue|继续)$/i }).first();
          if (await btn.count().catch(() => 0)) await btn.click().catch(() => {});
          log('AF OAuth 已填入密码并提交');
          await sleep(6000);
          continue;
        }
      }
      // ipp/consent：Verify it's you → Get a verification code（SMS 发到手机池 SIM）
      if (/challenge\/ipp\/consent/i.test(p) && /Get a verification code/i.test(b)) {
        const codeInput = page.locator('input[name="code"], #code, input[autocomplete="one-time-code"], input[type="tel"]').first();
        const hasCodeInput = (await codeInput.count().catch(() => 0)) && (await codeInput.isVisible().catch(() => false));
        if (hasCodeInput) {
          const code = await F.readGoogleCodeFromPool({ sinceMs: ippCodeSince, log: (m) => log('AF ' + String(m).slice(0, 160)) });
          if (code) {
            await codeInput.fill('').catch(() => {});
            await codeInput.fill(code).catch(() => {});
            log('AF OAuth ipp/consent：已填手机池里的 Google 验证码');
            const btn = page.getByRole('button', { name: /^(Next|Verify)$/i }).first();
            if (await btn.count().catch(() => 0)) await btn.click().catch(() => {});
            await sleep(4000);
            continue;
          }
          log('AF OAuth ipp/consent：已有验证码输入框，等手机池短信…');
          await page.waitForTimeout(3000).catch(() => {});
          continue;
        }
        if (ippSends < 3) {
          const send = page.getByRole('button', { name: /^Send$/i }).first();
          if (await send.count().catch(() => 0) && await send.isVisible().catch(() => false)) {
            await send.click().catch(() => {});
            if (!ippCodeSince) ippCodeSince = Date.now() - 60000;
            ippSends += 1;
            log('AF OAuth ipp/consent：已点 Send，等手机池短信里的 Google 验证码');
            await sleep(4000);
            continue;
          }
        }
      }
      // ipp 短信验证码输入页（Send 之后，文案：A text message with a 6-digit verification code was just sent to ...）
      if (/just sent to|6-digit verification code/i.test(b)) {
        if (/Too many attempts/i.test(b)) throw new Error('AF OAuth 短信验证码 Too many attempts');
        const smsIn = page.locator('input[name="code"], #code, input[autocomplete="one-time-code"], input[type="tel"]').first();
        if (await smsIn.count().catch(() => 0) && await smsIn.isVisible().catch(() => false)) {
          const smsCode = await F.readGoogleCodeFromPool({ sinceMs: ippCodeSince, log: (m) => log('AF ' + String(m).slice(0, 160)) });
          if (smsCode) {
            await smsIn.fill('').catch(() => {});
            await smsIn.fill(smsCode).catch(() => {});
            const sb = page.getByRole('button', { name: /^(Next|Verify)$/i }).first();
            if (await sb.count().catch(() => 0)) await sb.click().catch(() => {});
            log('AF OAuth 已填报 SMS 验证码');
            await sleep(4000);
            continue;
          }
          log('AF OAuth 等手机池短信验证码…');
          await page.waitForTimeout(3000).catch(() => {});
          continue;
        }
      }
      if (/Too many attempts/i.test(b)) throw new Error('AF OAuth Too many attempts');
      if (totpSecret && (/challenge\/totp/i.test(p) || (await page.locator('input[name="totpPin"], input#totpPin').count().catch(() => 0)) > 0)) {
        const otpIn = page.locator('input[name="totpPin"], input[id="totpPin"], input[inputmode="numeric"]').first();
        if (await otpIn.count().catch(() => 0)) {
          const code = F.generateTotp(totpSecret);
          await otpIn.fill(code).catch(() => {});
          const btn = page.getByRole('button', { name: /^(Next|下一步|Verify|Continue|继续)$/i }).first();
          if (await btn.count().catch(() => 0)) await btn.click().catch(() => {});
          log('AF OAuth 已填入 TOTP 验证码并提交');
          await sleep(6000);
          continue;
        }
      }
      if (/challenge\/(recaptcha|pwd|totp|iap|ipp)/i.test(p) || /verify it['’]s you|not a robot|couldn.t verify/i.test(b)) {
        if (!humanSince) { humanSince = Date.now(); log('AF OAuth 等待人工处理: ' + p); }
        else if (Date.now() - humanSince > 600000) throw new Error('AF OAuth 人工验证超时: ' + p);
        await page.waitForTimeout(2000).catch(() => {});
        continue;
      }
      if (humanSince) { humanPausedMs += Date.now() - humanSince; humanSince = 0; log('AF OAuth 人工验证已通过，继续'); }
      if (/downloaded this app from Google/i.test(b) || /\/signin\/oauth\/[^/]+\/(nativeapp|firstparty)/i.test(p)) {
        if (!nativeNotice) { nativeNotice = true; const btn = page.getByRole('button', { name: /^Sign in$/i }).first(); if (await btn.count().catch(() => 0)) await btn.click().catch(() => {}); await sleep(5000); }
      } else if (/accountchooser/i.test(p) || /Choose an account/i.test(b)) {
        if (!chooser) { chooser = true; const row = page.getByText(email, { exact: false }).first(); if (await row.count().catch(() => 0)) await row.click().catch(() => {}); await sleep(5000); }
      } else if (/Antigravity/i.test(b) && /wants access|access to your Google Account|wants to|Allow|Select/i.test(b)) {
        if (!consent) { consent = true; const btn = page.getByRole('button', { name: /^(Allow|Continue|Allow all|允许|继续)$/i }).first(); if (await btn.count().catch(() => 0)) await btn.click().catch(() => {}); await sleep(5000); }
      } else if (Date.now() - lastLog > 15000) {
        lastLog = Date.now();
        log('AF OAuth 页面 ' + p);
      }
      if (Date.now() - t0 > 15000 && !fromBrowser && !serverRes) await page.waitForTimeout(2000);
    }
    const codeRes = fromBrowser || serverRes || await Promise.race([cb.waitForCode(), sleep(15000).then(() => ({ ok: false, error: 'AF OAuth 回调没来' }))]);
    if (!codeRes || !codeRes.ok) throw new Error('AF OAuth 没拿到授权码: ' + ((codeRes && codeRes.error) || ''));
    log('AF OAuth 拿到授权码，换令牌');
    const tokens = await AO.exchangeCode({ code: codeRes.code, redirectUri: cb.redirectUri, proxy: apiProxy, requireProxy: true });
    if (!tokens.refresh_token) throw new Error('AF OAuth 没有 refresh_token');
    const user = await AO.getUserInfo({ accessToken: tokens.access_token, proxy: apiProxy, requireProxy: true });
    if (String(user.email || '').toLowerCase() !== String(email).toLowerCase()) throw new Error('AF OAuth 身份不一致');
    const v = version || (await AO.fetchHubVersion({ proxy: apiProxy, requireProxy: true, log: () => {} })) || '1.5.31';
    const pr = await AO.ensureProject({ accessToken: tokens.access_token, version: v, proxy: apiProxy, requireProxy: true, log: (m) => log('AF ' + m) });
    const now = Math.floor(Date.now() / 1000);
    const tok = {
      email, refresh_token: tokens.refresh_token, access_token: tokens.access_token,
      id_token: tokens.id_token || '', token_type: tokens.token_type || '', scope: tokens.scope || '',
      expires_at: now + Number(tokens.expires_in || 3600),
      eligibility: pr.eligibility || '', project_id: pr.projectId || '', is_gcp_tos: Boolean(pr.isGcpTos),
      tier_id: pr.tierId || '', validation_required: Boolean(pr.validationUrl), reasons: pr.reasons || [],
      models_count: 0, hub_version: v, exit: exitSn || '', native_profile: nativeProfile || '', via: 'antigravity-oauth-same-session',
    };
    AO.saveTokens(tok);
    await syncVaultOAuth({ email, acctId: nativeProfile, token: tok, nativeProfile, exitSn, log });
    appendLedger(email, { event: 'antigravity-oauth', ok: pr.eligibility === 'ready', eligibility: pr.eligibility || '', projectId: pr.projectId || '', validationRequired: Boolean(pr.validationUrl), via: 'same-session' });
    log('AF RT 完成 | eligibility=' + (pr.eligibility || '') + ' | project=' + (pr.projectId || '') + ' | 需要验证=' + Boolean(pr.validationUrl));
    return { ok: true, token: tok, eligibility: pr.eligibility || '', projectId: pr.projectId || '', validationUrl: pr.validationUrl || '', version: v };
  } finally {
    try { if (typeof session?._afRevokeCbPort === 'function') { session._afRevokeCbPort(); session._afRevokeCbPort = null; } } catch { /* ignore */ }
    try { session.context.off('request', onRequest); } catch { /* ignore */ }
    try { cb.close(); } catch { /* ignore */ }
    try { if (localProxy) localProxy.stop(); } catch { /* ignore */ }
  }
}

function keyOf(x) { return String(x.device_number || x.sys_device_uid || x.sn || x.device_id || ''); }
function keysOf(x) { return [...new Set([x.device_number, x.sys_device_uid, x.sn, x.device_id].map((v) => String(v || '').trim()).filter(Boolean))]; }

/** 在同一个 page 内做 QR 资格验证：解 QR -> B 打开 -> 取 target -> 发 SMS -> 等推进 -> finalize。 */
export async function runValidationInPage({ page, email, exitSn, exitIp = '', proxy, token, validationUrl, version, tracker = null, log = () => {}, nativeProfile = '' }) {
  try {
    if (!nativeProfile) nativeProfile = token?.native_profile || '';
    await page.goto(validationUrl, { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
    await page.waitForTimeout(9000);
    let info = { path: await pathOf(page), text: await textOf(page) };
    log('AF 验证页 ' + info.path + ' | ' + info.text.slice(0, 160));
    if (/sessionexpired|You.re not signed in/i.test(info.path + ' ' + info.text)) throw new Error('AF 验证会话已过期（sessionexpired）');
    if (/used too many times|Try using another device/i.test(info.text)) throw new Error('AF 资格验证：设备配额页');
    const scan = page.getByText('Scan QR code', { exact: false }).first();
    if (await scan.count().catch(() => 0)) { await scan.click().catch(() => {}); log('AF 已点 Scan QR code'); await sleep(7000); }
    const qrUrl = await QR.waitForQr(page, { log });
    if (!qrUrl) {
      const t2 = { path: await pathOf(page), text: await textOf(page) };
      if (/sessionexpired|You.re not signed in/i.test(t2.path + ' ' + t2.text)) throw new Error('AF 验证会话已过期（sessionexpired）');
      throw new Error('AF 没有解出资格验证二维码');
    }
    log('AF 二维码已解出，准备 B 打开');
    let B = null;
    try {
      if (!proxy || !String(proxy).trim()) {
        throw new Error('AF 资格验证缺少绑定代理，已阻断物理出口直连');
      }
      B = await createAndStartProfile('afvB' + Date.now() + '-' + process.pid, proxy, {
        os: 'windows',
        geoip: false,
        humanize: false,
        window: [1360, 900],
        firefox_user_prefs: {
          'network.proxy.socks_remote_dns': true,
          'network.proxy.failover_direct': false,
          'network.trr.mode': 5,
        },
        headless: resolveDefaultHeadless(),
      });
      const pb = await B.getPage();
      const target = await D.captureSmsTarget(pb, qrUrl, { log: (m) => log('AF [B] ' + m) });
      if (!target) throw new Error('AF B 没有抓到目标号码/正文');
      log('AF 抓到目标号码 ' + target.number + ' | 正文长度 ' + target.body.length);
      // 收码/发信设备筛选：在线、有 SIM、排除 SIM 历史 blocked、排除服务端配额/7d 成功>=2。
      let sj = null;
      for (let a = 1; a <= 5; a += 1) {
        sj = await jsonFetch(EDGE + '/api/v1/sms/sendable-devices?channel=sms&limit=2000').catch(() => null);
        if (sj && ((sj.devices && sj.devices.length) || (sj.items && sj.items.length))) break;
        log('AF 设备列表为空（edge 502/抖动），3 秒后重试 ' + a + '/5');
        await sleep(3000);
      }
      const [du, recent] = await Promise.all([
        jsonFetch(EDGE + '/api/v1/frontend/device-usage?hours=24&limit=1000'),
        jsonFetch(EDGE + '/api/v1/sms/tasks?limit=300'),
      ]);
      const devs = (sj && sj.devices) || (sj && sj.items) || [];
      const phoneRows = PD.readPhoneUsage();
      // 全流程发送使用计数（crossflow / upleveling / antigravity_validation 都计入）
      const sendUseCount = new Map();
      for (const r of (Array.isArray(phoneRows) ? phoneRows : [])) {
        if (String(r.kind || '') !== 'send') continue;
        for (const k of [r.device, r.device_id, r.deviceId, r.sys_device_uid]) if (k) sendUseCount.set(String(k), (sendUseCount.get(String(k)) || 0) + 1);
      }
      const maxUsesAll = Math.max(1, Number(process.env.SMS_MAX_USES || 3) || 3);
      // phone-usage 里 result=device-quota / used-too-many 的设备整体排除（与 validate-qr 的 selectAntigravitySmsDevices 对齐）。
      const quotaCooldownH = Math.max(1, Number(process.env.SMS_QUOTA_COOLDOWN_H || 72) || 72);
      const successWindowMs = Math.max(1, Number(process.env.SMS_DEVICE_WINDOW_HOURS || 24) || 24) * 3600 * 1000;
      const quotaCooldownMs = quotaCooldownH * 3600 * 1000;
      const phoneSuccessCount = new Map();
      for (const r of (Array.isArray(phoneRows) ? phoneRows : [])) {
        if (String(r.result || '').toLowerCase() !== 'page-advanced') continue;
        const tsS = Date.parse(r.ts || '');
        if (Number.isFinite(tsS) && Date.now() - tsS >= successWindowMs) continue;
        for (const k of [r.device, r.device_id, r.deviceId, r.sys_device_uid]) if (k) phoneSuccessCount.set(String(k), (phoneSuccessCount.get(String(k)) || 0) + 1);
      }
      const usageBlockedKeys = new Set();
      for (const r of (Array.isArray(phoneRows) ? phoneRows : [])) {
        const resStr = String(r.result || r.status || '').toLowerCase();
        const quotaHit = /device-quota|device_quota|used-too-many|too-many|too many/.test(resStr);
        const otherHit = /rejected|blocked|delivered-not-advanced/.test(resStr);
        if (quotaHit) {
          const tsQ = Date.parse(r.ts || '');
          if (!Number.isFinite(tsQ) || Date.now() - tsQ < quotaCooldownMs) {
            for (const k of [r.device, r.device_id, r.deviceId, r.sys_device_uid]) if (k) usageBlockedKeys.add(String(k));
          }
        } else if (otherHit) {
          for (const k of [r.device, r.device_id, r.deviceId, r.sys_device_uid]) if (k) usageBlockedKeys.add(String(k));
        }
        if (/smc_unreachable|device_no_sim|not_transmitted/i.test(resStr)) {
          const tsS = Date.parse(r.ts || ''); const cdH = Number(process.env.SMS_SMC_COOLDOWN_H || 72) || 72;
          if (!Number.isFinite(tsS) || Date.now() - tsS < cdH * 3600 * 1000) {
            for (const k of [r.device, r.device_id, r.deviceId, r.sys_device_uid, r.sim]) if (k) usageBlockedKeys.add(String(k));
          }
        }
      }
      const quotaKeys = new Set(), verifiedKeys = new Set(), badKeys = new Set();
      for (const item of ((du && du.items) || [])) {
        for (const k of [item.device_number, item.sys_device_uid, item.device_id, item.sn].map((v) => String(v || '')).filter(Boolean)) {
          const lqRaw = Date.parse(String(item.last_quota_at || ''));
          if (Number(item.quota || 0) > 0 && (!Number.isFinite(lqRaw) || Date.now() - lqRaw < quotaCooldownMs)) quotaKeys.add(k);
          if (Number(item.verified || item.page_advanced || 0) >= 2) verifiedKeys.add(k);
        }
      }
      // 配额冷却 72h：额外拉 72h 窗口的 device-usage，补上 24h 窗口看不到的旧 quota
      try {
        const duQ = await jsonFetch(EDGE + '/api/v1/frontend/device-usage?hours=' + quotaCooldownH + '&limit=1000');
        for (const item of ((duQ && duQ.items) || [])) {
          for (const k of [item.device_number, item.sys_device_uid, item.device_id, item.sn].map((v) => String(v || '')).filter(Boolean)) {
            const lqRaw = Date.parse(String(item.last_quota_at || ''));
            if (Number(item.quota || 0) > 0 && (!Number.isFinite(lqRaw) || Date.now() - lqRaw < quotaCooldownMs)) quotaKeys.add(k);
          }
        }
      } catch { /* ignore */ }
      for (const x of ((recent && (recent.items || recent.tasks)) || [])) {
        if (/smc_unreachable|not_transmitted|device_no_sim/i.test(String(x.result_message || ''))) badKeys.add(String(x.device_number || x.sys_device_uid || ''));
      }
      // 同会话验证成功后也会写本地 page_advanced；这里在服务端用量之外再读本地事件，
      // 避免追踪开关关闭时重复使用已经成功两次的设备。
      const localVerifiedCounts = new Map();
      // 设备尝试封锁窗口（默认 168h=7 天，2026-12-23 从 3 天试验恢复；可用 AF_ATTEMPT_BLOCK_HOURS 调整）
      const attemptBlockHours = Math.max(1, Number(process.env.AF_ATTEMPT_BLOCK_HOURS || 168) || 168);
      const localBlockedKeys = new Set();
      try {
        const cutoff = Date.now() - attemptBlockHours * 3600 * 1000;
        const seenEv = new Set();
        for (const line of fs.readFileSync(VERIFY_EVENTS_FILE, 'utf8').split('\n')) {
          if (!line.trim()) continue;
          try {
            const ev = JSON.parse(line);
            const evType = String(ev.event_type || ev.eventType || '');
            const ts0 = Date.parse(String(ev.occurred_at || ev.occurredAt || ev.ts || ''));
            if (Number.isFinite(ts0) && ts0 < Date.now() - attemptBlockHours * 3600 * 1000) continue;
            const keys0 = [...new Set([ev.device_id, ev.deviceId, ev.sender_device_id, ev.senderDeviceId, ev.scan_device_sn, ev.scanDeviceSn].map((v) => String(v || '').trim()).filter(Boolean))];
            if (evType === 'quota' || evType === 'device_attempt') {
              const isQuotaEv = evType === 'quota' || /quota/i.test(String(ev.reason || ''));
              if (isQuotaEv && Number.isFinite(ts0) && ts0 < Date.now() - quotaCooldownMs) continue;
              for (const k of keys0) localBlockedKeys.add(k);
              continue;
            }
            if (evType !== 'page_advanced' || String(ev.reason || '') !== 'verified') continue;
            const id = String(ev.event_id || ev.eventId || '');
            if (id && seenEv.has(id)) continue;
            if (id) seenEv.add(id);
            const ts = Date.parse(String(ev.occurred_at || ev.occurredAt || ev.ts || ''));
            if (Number.isFinite(ts) && ts < Date.now() - successWindowMs) continue;
            const ks = [...new Set([ev.device_id, ev.deviceId, ev.sender_device_id, ev.senderDeviceId, ev.scan_device_sn, ev.scanDeviceSn].map((v) => String(v || '').trim()).filter(Boolean))];
            for (const k of ks) localVerifiedCounts.set(k, (localVerifiedCounts.get(k) || 0) + 1);
          } catch { /* 坏行跳过 */ }
        }
      } catch { /* 本地事件文件不存在 */ }
      const forceSns = String(process.env.AG_FORCE_SIM || '').split(',').map((x) => x.trim()).filter(Boolean);
      const desiredCountries = String(process.env.AG_SIM_COUNTRY || '').toUpperCase().split(',').map((x) => x.trim()).filter(Boolean);
      const allowAnyCountry = !desiredCountries.length || desiredCountries.includes('ANY') || desiredCountries.includes('ALL');
      const desiredCountry = desiredCountries[0] || 'VN';
      const ordered = devs.filter((x) => {
        if (!x || x.online === false || x.frozen === true) return false;
        // channel=sms 已保证设备有卡（sim_phone_number 非空或 sim_present=1）；无号但有卡的设备按 phone-api v225 也可发
        if (!String(x.sim_phone_number || '').trim() && process.env.AF_ALLOW_NO_NUMBER === '0') return false;
        if (forceSns.length && keysOf(x).some((k) => forceSns.includes(k))) return true;
        if (!allowAnyCountry && !desiredCountries.includes(String(x.country_code || '').toUpperCase())) return false;
        if (PD.isPhoneBlocked(String(x.sim_phone_number), { records: phoneRows })) return false;
        const ks = keysOf(x);
        if (ks.some((k) => usageBlockedKeys.has(k))) return false;
        if (ks.some((k) => quotaKeys.has(k) || verifiedKeys.has(k) || badKeys.has(k))) return false;
        if (ks.some((k) => (localVerifiedCounts.get(k) || 0) >= 2)) return false;
        if (ks.some((k) => (sendUseCount.get(k) || 0) >= maxUsesAll)) return false;
        if (ks.some((k) => (phoneSuccessCount.get(k) || 0) >= 2)) return false;
        if (ks.some((k) => localBlockedKeys.has(k))) return false;
        return true;
      });
      // 可用设备都已经是过滤后的（quota / 使用上限 / 近期失败都排除了），没有历史可排序；打散避免总是偏好接口顺序里靠前的设备。
      for (let i = ordered.length - 1; i > 0; i -= 1) { const j = Math.floor(Math.random() * (i + 1)); [ordered[i], ordered[j]] = [ordered[j], ordered[i]]; }
      const prefSns = String(process.env.AG_PREFERRED_SIM || '').split(',').map((x) => x.trim()).filter(Boolean);
      if (prefSns.length) {
        const pref = ordered.filter((x) => keysOf(x).some((k) => prefSns.includes(k)));
        const rest = ordered.filter((x) => !pref.includes(x));
        ordered.splice(0, ordered.length, ...pref, ...rest);
      }
      if (!ordered.length) throw new Error('AF 没有可用发信设备');
      const maxDevices = Math.max(1, Number(process.env.SMS_MAX_DEVICES || 2) || 2);
      const perDeviceMs = Math.max(10000, Number(process.env.SEND_CONFIRM_MS || 90000) || 90000);
      const deliveredWaitMs = Math.max(1000, Number(process.env.DELIVERED_CONFIRM_MS || 120000) || 120000);
      let sendDev = null, sentTaskId = '', landed = '', stop = '';
      let sawDelivered = false;
      let quotaRetryUsed = false;
      for (let devIdx = 0; devIdx < ordered.length && devIdx < maxDevices + (quotaRetryUsed ? 1 : 0); devIdx += 1) {
        const dev = ordered[devIdx];
        const lk = await L.acquireResource(L.lockKeys.smsDevice(dev.device_id || keyOf(dev)), { ttlMs: 10 * 60 * 1000, meta: { role: 'send', flow: 'antigravity_validation', account: email, device: keyOf(dev) } });
        if (!lk) { log('AF 设备 ' + keyOf(dev) + ' 正被其他并发任务占用，跳过'); continue; }
        try {
        const rr = await D.sendSmsViaEdge(EDGE, { sn: keyOf(dev), number: target.number, body: target.body });
        log('AF 发信 ' + keyOf(dev) + ' → http=' + rr.status);
        if (!rr.ok) { log('AF 发信任务建单失败，换下一台设备'); continue; }
        sendDev = dev;
        sentTaskId = String(rr.data?.task_id || rr.data?.id || '');
        log('AF 短信任务已建 ' + (sentTaskId || '') + '，等待页面推进');
        let deadline = Date.now() + perDeviceMs;
        let deliveredExtended = false;
        let taskStatus = 'pending', delivered = false;
        while (Date.now() < deadline) {
          await page.waitForTimeout(4000);
          info = { path: await pathOf(page), text: await textOf(page) };
          if (/used too many times for verification|Try using another device to verify/i.test(info.text)) { stop = 'device-quota'; break; }
          if (/Take a selfie with your phone/i.test(info.text) && /Verify your info/i.test(info.text)) { stop = 'selfie-required'; break; }
          if (/couldn.t verify|Something went wrong and we couldn.t verify/i.test(info.text)) { stop = 'verify-failed'; break; }
          if (!/uplevelingstep|challenge\/iap|devicephoneverification/i.test(info.path)) { landed = info.path; break; }
          if (sentTaskId) {
            const t = await D.waitSmsResult(EDGE, sentTaskId, { timeoutMs: 5000, stepMs: 2000 }).catch(() => null);
            if (t) taskStatus = String(t.status || taskStatus);
            if (taskStatus === 'failed') { log('AF 短信任务失败，换下一台设备'); break; }
            if (taskStatus === 'delivered') {
              delivered = true;
              if (!deliveredExtended) {
                deliveredExtended = true;
                const extended = Date.now() + deliveredWaitMs;
                if (extended > deadline) {
                  deadline = extended;
                  log('AF 短信 delivered → 截止延长到 ' + new Date(deadline).toISOString().slice(11, 19) + '（delivered 后再等 ' + Math.round(deliveredWaitMs / 1000) + ' 秒）');
                }
              }
            }
          }
        }
          if (landed) break;
          if (stop === 'device-quota') {
            const atQ = new Date().toISOString();
            const didQ = dev.device_id || keyOf(dev);
            log('AF 设备 ' + keyOf(dev) + ' 报 device-quota，记录该设备');
            appendLocalVerificationEvent({ event_type: 'device_attempt', flow_type: 'antigravity_validation', device_id: didQ, sender_device_id: didQ, sms_task_id: sentTaskId || undefined, target_number: target.number, reason: 'device-quota', exit_ip: exitIp || '', occurred_at: atQ });
            await syncVaultDeviceAttempt({ email, acctId: token?.native_profile || '', deviceId: didQ, flowType: 'antigravity_validation', reason: 'device-quota', targetNumber: target.number, taskId: sentTaskId, exitIp: exitIp || '', occurredAt: atQ, log });
            log('AF device-quota：结束本轮，等待换新二维码');
            break;
          }
          if (stop === 'selfie-required' || stop === 'verify-failed') break;
          if (delivered) sawDelivered = true;
          const reason = taskStatus === 'failed' ? 'sms-failed' : (delivered ? 'delivered-not-advanced' : 'not-verified');
          log('AF 设备 ' + keyOf(dev) + ' 未通过（' + reason + '），继续换下一台发送');
          const at = new Date().toISOString();
          const did = dev.device_id || keyOf(dev);
          appendLocalVerificationEvent({
            event_type: 'device_attempt', flow_type: 'antigravity_validation',
            device_id: did, sender_device_id: did, sms_task_id: sentTaskId || undefined,
            target_number: target.number, reason, exit_ip: exitIp || '', occurred_at: at,
          });
          await syncVaultDeviceAttempt({ email, acctId: token?.native_profile || '', deviceId: did, flowType: 'antigravity_validation', reason, targetNumber: target.number, taskId: sentTaskId, exitIp: exitIp || '', occurredAt: at, log });
        } finally {
          try { await lk.release(); } catch {}
        }
      }
      if (!sendDev) throw new Error('AF 发信任务建单失败');
      if (!landed && !stop) stop = sawDelivered ? 'delivered-not-advanced' : 'not-verified';
      appendLedger(email, { event: 'antigravity-validation', ok: Boolean(landed), stopReason: stop, path: info.path, via: 'same-session' });
      if (!landed) { log('AF 资格验证未通过: ' + (stop || 'timeout') + ' | ' + info.path); return { ok: false, eligibility: '', landed: '', reason: stop || 'timeout' }; }
      let verifyLocal = null;
      let verifyProxy = AO.normalizeCurlProxy(String(proxy), { requireProxy: true, targetUrl: 'https://oauth2.googleapis.com/token' });
      if (/^socks5h?:\/\//i.test(verifyProxy)) {
        try {
          verifyLocal = await AO.startLocalProxy(verifyProxy, { log });
          verifyProxy = verifyLocal.url;
          log('AF 复核 API 出站走本地代理');
        } catch (e) { log('AF 复核本地代理启动失败，维持远程 SOCKS5h 代理（严禁直连物理出口）: ' + String((e && e.message) || e).slice(0, 120)); }
      }
      let fin;
      try {
        fin = await AO.finalizeAccountEligibility({ email, version: version || '1.5.31', proxy: verifyProxy, requireProxy: true, log: (m) => log('AF 复核: ' + m), tokenRecord: token });
      } finally {
        try { if (verifyLocal) verifyLocal.stop(); } catch { /* ignore */ }
      }
      log('AF 资格验证结果: ' + JSON.stringify({ ok: fin?.ok, eligibility: fin?.eligibility, projectId: fin?.projectId, modelsCount: fin?.modelsCount }));
      if (fin?.eligibility) {
        await syncVaultOAuth({ email, acctId: nativeProfile || '', token: { ...token, eligibility: fin.eligibility, project_id: fin.projectId || token.project_id || '', validation_required: fin.eligibility !== 'ready', models_count: fin.modelsCount || 0 }, nativeProfile: nativeProfile || '', exitSn, log });
      }
      if (fin?.eligibility === 'ready') {
        const verifiedAt = new Date().toISOString();
        const verifiedDevId = sendDev.device_id || keyOf(sendDev);
        const eventBody = {
          event_type: 'page_advanced', flow_type: 'antigravity_validation',
          device_id: verifiedDevId, sender_device_id: verifiedDevId,
          sms_task_id: sentTaskId || undefined, target_number: target.number,
          scope: 'target', reason: 'verified', exit_ip: exitIp || '',
          evidence_excerpt: ('landed: ' + landed).slice(0, 500), occurred_at: verifiedAt,
        };
        appendLocalVerificationEvent(eventBody);
        try {
          if (tracker && tracker.enabled) tracker.event({
            eventType: 'page_advanced', deviceId: verifiedDevId, senderDeviceId: verifiedDevId,
            targetNumber: target.number, scope: 'target', reason: 'verified',
            flowType: 'antigravity_validation', exitIp: exitIp || '', taskId: sentTaskId || undefined,
            evidenceExcerpt: ('landed: ' + landed).slice(0, 500), occurredAt: verifiedAt,
          });
        } catch { /* tracking failure must not break validation */ }
      }
      return { ok: Boolean(fin?.eligibility === 'ready'), eligibility: fin?.eligibility || '', projectId: fin?.projectId || '', modelsCount: fin?.modelsCount || 0 };
    } finally {
      try { if (B) await B.stop(); } catch { /* ignore */ }
    }
  } catch (e) {
    log('AF 验证异常: ' + String((e && e.message) || e));
    return { ok: false, eligibility: '', error: String((e && e.message) || e) };
  }
}
