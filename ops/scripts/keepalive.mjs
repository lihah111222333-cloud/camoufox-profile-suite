// keepalive.mjs —— 养号：定期打开账号确认登录态仍在，并刷新会话
//
// 为什么需要：登录态（SID 家族）本地有效期约 400 天，但真正让它提前失效的是：
//   1) 出口 IP 漂移（换隧道 = SID 立即作废）
//   2) 长期不登录被服务端清会话
//   3) 短时间反复重登触发风控
// 所以养号的核心不是"刷 cookie"，而是"用同一条隧道、以真人节奏访问一次"。
//
// 用法：
//   单个号： V_EMAIL=xxx EXIT_SN=xxx EXIT_IP=xxx node ops/scripts/keepalive.mjs
//   批量  ： node ops/scripts/keepalive.mjs --all
//   试跑  ： node ops/scripts/keepalive.mjs --all --dry-run
//   定时  ： launchd/cron 每天跑一次（错峰，别所有号同一分钟）
//
// 行为（每个号）：
//   1) 解析建号隧道 → 探活确认出口 IP 与建号一致，不一致就跳过并告警
//   2) 打开该账号 profile（不新建、不换名）→ 注入已存 cookie
//   3) 访问 mail.google.com → 停留 60~120 秒
//   4) 判定：/mail/u/ = 健康；signin/accountchooser = 需重登；recaptcha = 立即停止
//   5) 保存 cookie、写结果日志、优雅关闭（绝不强杀）
//
// 硬约束：一账号一隧道一 profile；绝不换 IP 打开；串行执行，不并行多号。
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const { resolveFarmStateFile, resolveAccountProfilesDir } = await import(ROOT + '/farm/core/state-dir.mjs');
const { withVaultAccountSession, loadVaultClientIfConfigured, isVaultServerMode } = await import(ROOT + '/farm/core/vault-session.mjs');
const { pushOrEnqueueIngest } = await import(ROOT + '/farm/core/vault-outbox.mjs');
const LEDGER = resolveFarmStateFile('accounts-qr.jsonl');
const LOST_FILE = resolveFarmStateFile('tunnel-lost.json');   // 账号 → 建号隧道首次探活不通的时间；超过 24 小时仍在 → 标为「隧道失联」
function appendLedgerRow(row) {
  try {
    fs.mkdirSync(path.dirname(LEDGER), { recursive: true, mode: 0o700 });
    fs.appendFileSync(LEDGER, JSON.stringify({ ts: new Date().toISOString(), ...row }) + '\n', { mode: 0o600 });
    fs.chmodSync(LEDGER, 0o600);
  } catch { /* ignore */ }
}
function markTunnelLost(email, dead, log) {
  let m = {};
  try { m = JSON.parse(fs.readFileSync(LOST_FILE, 'utf8')); } catch { /* 首次 */ }
  if (!dead) {
    if (m[email]) {
      delete m[email];
      try { fs.mkdirSync(path.dirname(LOST_FILE), { recursive: true, mode: 0o700 }); fs.writeFileSync(LOST_FILE, JSON.stringify(m, null, 1), { mode: 0o600 }); } catch { /* ignore */ }
    }
    return false;
  }
  if (!m[email]) {
    m[email] = Date.now();
    try { fs.mkdirSync(path.dirname(LOST_FILE), { recursive: true, mode: 0o700 }); fs.writeFileSync(LOST_FILE, JSON.stringify(m, null, 1), { mode: 0o600 }); } catch { /* ignore */ }
    return false;
  }
  const hours = (Date.now() - Number(m[email])) / 3600000;
  if (hours >= 24) { log(email + ' | LOST | 建号隧道已连续失联 ' + Math.round(hours) + ' 小时（不自动换出口，等人工决定）'); return true; }
  log(email + ' | 隧道失联 ' + Math.round(hours * 10) / 10 + ' 小时（满 24 小时报警）');
  return false;
}
const LOG = resolveFarmStateFile('keepalive.log');
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const STAY_MS = Number(process.env.STAY_MS || 90000);
const DRY = process.argv.includes('--dry-run');
const NL = String.fromCharCode(10);
const log = (...a) => {
  const line = new Date().toISOString() + ' ' + a.join(' ');
  console.log(line);
  try {
    fs.mkdirSync(path.dirname(LOG), { recursive: true, mode: 0o700 });
    fs.appendFileSync(LOG, line + NL, { mode: 0o600 });
  } catch { /* ignore */ }
};
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });

function mergeVaultAccountMeta(baseAcct, vaultAccount) {
  const out = { ...(baseAcct || {}) };
  if (!vaultAccount || typeof vaultAccount !== 'object') return out;
  const pick = (...vals) => {
    for (const v of vals) {
      if (v !== undefined && v !== null && String(v).trim()) return String(v).trim();
    }
    return '';
  };
  const exitSn = pick(vaultAccount.exit_sn, vaultAccount.exitSn, vaultAccount.exit?.sn);
  const exitIp = pick(vaultAccount.exit_ip, vaultAccount.exitIp, vaultAccount.exit?.ip);
  const exitOrg = pick(vaultAccount.exit_org, vaultAccount.exitOrg, vaultAccount.exit?.org);
  const exitCity = pick(vaultAccount.exit_city, vaultAccount.exitCity, vaultAccount.exit?.city);
  const exitRegion = pick(vaultAccount.exit_region, vaultAccount.exitRegion, vaultAccount.exit?.region);
  const exitCountry = pick(vaultAccount.exit_country, vaultAccount.exitCountry, vaultAccount.exit?.country);
  const nativeProfile = pick(vaultAccount.primary_device_id, vaultAccount.primaryDeviceId, vaultAccount.device?.primaryNativeProfileId);
  if (exitSn) out.exit = exitSn;
  if (exitIp) out.exitIp = exitIp;
  if (exitOrg) out.exitOrg = exitOrg;
  if (exitCity) out.exitCity = exitCity;
  if (exitRegion) out.exitRegion = exitRegion;
  if (exitCountry) out.exitCountry = exitCountry;
  if (nativeProfile) out.nativeProfile = nativeProfile;
  if (typeof vaultAccount.gmailOk === 'boolean') out.gmailOk = vaultAccount.gmailOk;
  return out;
}

async function loadAccounts() {
  const byEmail = new Map();
  try {
    for (const line of fs.readFileSync(LEDGER, 'utf8').split(NL)) {
      if (!line.trim()) continue;
      let r; try { r = JSON.parse(line); } catch { continue; }
      if (!r.email) continue;
      const key = String(r.email).trim().toLowerCase();
      const cur = byEmail.get(key) || {};
      byEmail.set(key, { ...cur, ...r, email: key });
    }
  } catch { /* 本地账本可能不存在 */ }
  try {
    const vc = await loadVaultClientIfConfigured();
    if (vc && typeof vc.listAccounts === 'function') {
      const res = await vc.listAccounts();
      for (const item of (Array.isArray(res?.items) ? res.items : [])) {
        const key = String(item?.email || '').trim().toLowerCase();
        if (!key) continue;
        const cur = byEmail.get(key) || { email: key };
        byEmail.set(key, mergeVaultAccountMeta(cur, item));
      }
    }
  } catch (e) {
    log('Vault 账号列表读取失败，回退本地账本: ' + String(e?.message || e).slice(0, 120));
  }
  return [...byEmail.values()].filter((r) => r.gmailOk === true && r.email);
}

async function tunnelsWithRetry() {
  for (let i = 1; i <= 5; i += 1) {
    const raw = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
    if (raw && raw.includes('"items"')) { try { return JSON.parse(raw).items || []; } catch { /* ignore */ } }
    await new Promise((r) => setTimeout(r, 3000));
  }
  return [];
}

async function keepOne(acct, items) {
  const email = acct.email;
  const acctLog = (m) => log(email + ' | ' + m);

  const checkExitAndProbe = async (effectiveAcct, vaultClient = null) => {
    const wantSn = effectiveAcct.exit || '';
    const t = items.find((x) => x.sn === wantSn);
    if (!t || !t.scanner_entry) {
      log(email + ' | SKIP | 建号隧道不可用（' + (wantSn || '未记录') + '）');
      const lost = markTunnelLost(email, true, log);
      return { ok: false, verdict: lost ? 'lost' : 'skip' };
    }
    const ip = (await curl(['-s', '--max-time', '12', '-x', t.scanner_entry, 'https://api.ipify.org'])).trim();
    // PROBE_REQUIRED：探活拿不到出口 IP = 这条隧道此刻不通（设备离线/租约失效），
    // 绝不能当成"与建号一致"就往下开浏览器 —— 那会变成用别的出口登录，等于把号废掉。
    if (!ip) {
      log(email + ' | SKIP | 隧道探活失败（' + wantSn + ' 此刻不通，设备可能离线），不打开浏览器');
      const lost = markTunnelLost(email, true, log);
      return { ok: false, verdict: lost ? 'lost' : 'skip' };
    }
    markTunnelLost(email, false, log);
    // 出口判据：隧道一致是硬条件；地址可以在同一运营商、同一城市内漂移，漂了就放行并把新地址记回账本
    const exitVerdict = await AP.judgeExit(effectiveAcct, { sn: wantSn, ip }, acctLog);
    if (exitVerdict.verdict === 'same') {
      log(email + ' | 出口 ' + wantSn + ' → ' + ip + '（与建号一致）');
    } else if (exitVerdict.verdict === 'drift') {
      const driftTs = new Date().toISOString();
      appendLedgerRow({ email, event: 'exit-drift', exit: wantSn, exitIp: ip, exitOrg: exitVerdict.org, exitCity: exitVerdict.city, exitRegion: exitVerdict.region, prevIp: exitVerdict.prevIp });
      log(email + ' | 出口 ' + wantSn + ' → ' + ip + '（' + exitVerdict.reason + '，已记回账本）');
      if (!DRY && (vaultClient || isVaultServerMode())) {
        await pushOrEnqueueIngest({
          email,
          acctId: AP.profileIdForAccount(email),
          accountPatch: {
            lastEvent: 'exit-drift',
            exitSn: wantSn,
            exitIp: ip,
            exitOrg: exitVerdict.org || '',
            exitCity: exitVerdict.city || '',
            exitCountry: exitVerdict.country || '',
            tunnelLost: false,
            lastCheckedAt: driftTs,
          },
          event: {
            eventType: 'exit-drift',
            occurredAt: driftTs,
            payload: {
              exit: wantSn,
              exitIp: ip,
              exitOrg: exitVerdict.org || '',
              exitCity: exitVerdict.city || '',
              exitRegion: exitVerdict.region || '',
              prevIp: exitVerdict.prevIp || '',
            },
          },
        }, { vaultClient, log: acctLog }).catch(() => {});
      }
    } else {
      log(email + ' | SKIP | ' + exitVerdict.reason + '，不打开浏览器');
      return { ok: false, verdict: 'skip' };
    }
    return { ok: true, t, wantSn, ip };
  };

  if (DRY) {
    const chk = await checkExitAndProbe(acct, null);
    if (!chk.ok) return chk.verdict;
    log(email + ' | DRY-RUN 到此为止');
    return 'dry';
  }

  let leaseRevoked = false;
  try {
    return await withVaultAccountSession(
      {
        email,
        actor: 'keepalive',
        deviceId: acct.nativeProfile || null,
        log: acctLog,
        onLeaseRevoked: () => {
          leaseRevoked = true;
          log(email + ' | ⚠ Vault 租约被吊销，准备优雅结束养号会话');
        },
      },
      async (ctx) => {
        const effectiveAcct = mergeVaultAccountMeta(acct, ctx?.account);
        const chk = await checkExitAndProbe(effectiveAcct, ctx?.vaultClient || null);
        if (!chk.ok) return chk.verdict;
        const { t, wantSn, ip } = chk;

        const profilesDir = ctx?.profileDir ? path.dirname(ctx.profileDir) : resolveAccountProfilesDir();
        const acctProfileId = AP.profileIdForAccount(email);
        const targetNativeId = effectiveAcct.nativeProfile || ctx?.deviceId || null;
        const existingProfiles = AP.listNativeProfiles(acctProfileId, { profilesDir });
        const hasExistingProfile = Boolean(
          (targetNativeId && fs.existsSync(path.join(profilesDir, targetNativeId, 'profile.json')))
          || existingProfiles.length > 0
        );
        const expectedIdentitySha256 = ctx?.expectedIdentitySha256 || ctx?.bundle?.identitySha256 || null;
        // 复用已有 profile 时绝不传硬编码 locale/timezoneId/os/window 覆盖冻结指纹
        const P = hasExistingProfile
          ? {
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

        // 同设备同登录态：复用账号名下已有的原生 profile，登录态由框架按 profile 自动加载
        const r = await AP.openAccountBrowser({
          email,
          proxy: t.scanner_entry.replace('socks5h://', 'socks5://'),
          options: P,
          log: acctLog,
          nativeProfileId: targetNativeId,
          profilesDir,
        });
        const A = r.session;
        let pa = null;
        let p1 = '';
        let verdict = 'unknown';
        try {
          pa = await A.getPage();
          await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
          // 等路径落稳（Gmail 打开后实测 18 秒左右才跳转，固定等 9 秒会误判成需要重登）
          let lastP = '', stable = 0;
          for (let i = 0; i < 30 && !leaseRevoked; i += 1) {
            await pa.waitForTimeout(3000);
            p1 = String(await pa.evaluate(() => location.pathname).catch(() => ''));
            if (p1 === lastP && p1 && p1 !== '/') stable += 1; else stable = 0;
            lastP = p1;
            if (stable >= 2) break;
          }
          if (leaseRevoked) {
            log(email + ' | SKIP | 租约在养号途中失效，已提前优雅退出');
            verdict = 'skip';
          } else if (/recaptcha/i.test(p1)) {
            log(email + ' | RISK | 撞到 recaptcha，立即停止并冷却');
            verdict = 'risk';
          } else if (/mail\/u\//.test(p1)) {
            log(email + ' | OK | 已登录，停留 ' + Math.round(STAY_MS / 1000) + ' 秒');
            const stayEnd = Date.now() + STAY_MS;
            while (Date.now() < stayEnd && !leaseRevoked) {
              await pa.waitForTimeout(Math.min(5000, Math.max(200, stayEnd - Date.now())));
            }
            verdict = 'ok';
          } else {
            log(email + ' | RELOGIN | 落在 ' + p1 + '（需要重新登录，不在养号流程里做）');
            verdict = 'relogin';
          }
        } catch (e) {
          log(email + ' | ERR | ' + String((e && e.message) || e).slice(0, 120));
          verdict = 'error';
        } finally {
          try {
            await AP.saveLoginState(A, { page: pa, profilesDir }).catch(() => null);
            await A.stop();
            AP.trackGoodStorageState(r.nativeProfileId, { profilesDir });
          } catch { /* ignore */ }
        }

        const checkedAt = new Date().toISOString();
        const accountPatch = {
          lastEvent: 'keepalive',
          exitSn: wantSn,
          exitIp: ip,
          tunnelLost: false,
          lastCheckedAt: checkedAt,
          ...(verdict === 'ok' ? { gmailOk: true } : {}),
          ...(verdict === 'risk' ? { risk: 'keepalive-recaptcha' } : {}),
        };
        if (ctx?.vaultClient || isVaultServerMode()) {
          await pushOrEnqueueIngest({
            email,
            acctId: acctProfileId,
            accountPatch,
            event: {
              eventType: 'keepalive',
              occurredAt: checkedAt,
              payload: {
                verdict,
                path: p1,
                exit: wantSn,
                exitIp: ip,
                nativeProfile: r.nativeProfileId,
              },
            },
          }, { vaultClient: ctx?.vaultClient || null, log: acctLog }).catch((e) => {
            log(email + ' | Vault 同步 keepalive 事件失败: ' + String(e?.message || e).slice(0, 120));
          });
        }

        return verdict;
      }
    );
  } catch (err) {
    const status = Number(err?.status ?? err?.statusCode ?? 0);
    const code = String(err?.code || '');
    if (status === 409 || code === 'vault_lease_conflict' || code === 'vault_offline_dirty_conflict') {
      log(email + ' | SKIP | 账号正由其他机器持有活跃租约或存在未同步冲突 (' + (code || status) + ')，跳过养号');
      return 'skip';
    }
    log(email + ' | ERR | Vault 会话失败: ' + String(err?.message || err).slice(0, 160));
    return 'error';
  }
}

const all = process.argv.includes('--all');
let accounts = [];
if (all) {
  accounts = await loadAccounts();
} else if (process.env.V_EMAIL) {
  const wantEmail = String(process.env.V_EMAIL).trim().toLowerCase();
  const base = { email: wantEmail };
  try {
    for (const line of fs.readFileSync(LEDGER, 'utf8').split(NL)) {
      if (!line.trim()) continue;
      try { const r = JSON.parse(line); if (String(r.email || '').trim().toLowerCase() === wantEmail) Object.assign(base, r); } catch { /* ignore */ }
    }
  } catch { /* ignore */ }
  if (process.env.EXIT_SN) base.exit = process.env.EXIT_SN;
  if (process.env.EXIT_IP) base.exitIp = process.env.EXIT_IP;
  accounts = [base];
}
if (!accounts.length) { log('没有要养号的账号（用 --all 或 V_EMAIL）'); process.exit(1); }
log('=== 养号开始，共 ' + accounts.length + ' 个，DRY=' + DRY + ' ===');
const items = await tunnelsWithRetry();
if (!items.length) { log('隧道列表取不到，终止'); process.exit(1); }
const summary = { ok: 0, relogin: 0, risk: 0, skip: 0, error: 0, dry: 0, lost: 0 };
for (const acct of accounts) {
  const v = await keepOne(acct, items);
  if (v in summary) summary[v] += 1;
  if (!DRY) await new Promise((r) => setTimeout(r, 15000));
}
log('=== 养号结束：' + JSON.stringify(summary) + ' ===');
