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
import { spawn, spawnSync } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改
const PROCESS_START_MS = Date.now();
const LEASE_GUARD_FILE = String(process.env.CAMOUFOX_VAULT_LEASE_GUARD_FILE || '').trim();
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const EMAIL = process.env.V_EMAIL;
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const { resolveFarmStateFile, resolveAccountProfilesDir } = await import(ROOT + '/farm/core/state-dir.mjs');
const { withVaultAccountSession, isVaultServerMode } = await import(ROOT + '/farm/core/vault-session.mjs');
const { pushOrEnqueueIngest } = await import(ROOT + '/farm/core/vault-outbox.mjs');
const profileId = AP.profileIdForAccount(EMAIL);
const LEDGER = resolveFarmStateFile('accounts-qr.jsonl');

function parseVaultEnvMeta() {
  const raw = String(process.env.CAMOUFOX_VAULT_ACCOUNT_JSON || '').trim();
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function buildAuthoritativeVaultMeta(ctxAccount, ctxBundle, envMeta, ctxExpectedIdentitySha256) {
  const pick = (...vals) => {
    for (const v of vals) {
      if (v !== undefined && v !== null && String(v).trim()) return String(v).trim();
    }
    return '';
  };
  const exitSn = pick(
    envMeta?.exit_sn, envMeta?.exitSn, envMeta?.exit?.sn,
    ctxAccount?.exit_sn, ctxAccount?.exitSn, ctxAccount?.exit?.sn
  );
  const exitIp = pick(
    envMeta?.exit_ip, envMeta?.exitIp, envMeta?.exit?.ip,
    ctxAccount?.exit_ip, ctxAccount?.exitIp, ctxAccount?.exit?.ip
  );
  const exitOrg = pick(
    envMeta?.exit_org, envMeta?.exitOrg, envMeta?.exit?.org,
    ctxAccount?.exit_org, ctxAccount?.exitOrg, ctxAccount?.exit?.org
  );
  const exitCity = pick(
    envMeta?.exit_city, envMeta?.exitCity, envMeta?.exit?.city,
    ctxAccount?.exit_city, ctxAccount?.exitCity, ctxAccount?.exit?.city
  );
  const exitRegion = pick(
    envMeta?.exit_region, envMeta?.exitRegion, envMeta?.exit?.region,
    ctxAccount?.exit_region, ctxAccount?.exitRegion, ctxAccount?.exit?.region
  );
  const exitCountry = pick(
    envMeta?.exit_country, envMeta?.exitCountry, envMeta?.exit?.country,
    ctxAccount?.exit_country, ctxAccount?.exitCountry, ctxAccount?.exit?.country
  );
  const primaryDeviceId = pick(
    envMeta?.primary_device_id, envMeta?.primaryDeviceId, envMeta?.device?.primaryNativeProfileId,
    ctxAccount?.primary_device_id, ctxAccount?.primaryDeviceId, ctxAccount?.device?.primaryNativeProfileId
  );
  const identitySha256 = pick(
    ctxExpectedIdentitySha256,
    ctxBundle?.identitySha256,
    envMeta?.identitySha256,
    envMeta?.identity_sha256,
    ctxAccount?.identitySha256,
    ctxAccount?.identity_sha256
  );
  const hasExit = Boolean(exitSn || exitIp || exitOrg || exitCity || exitCountry);
  return {
    hasExit,
    exit: exitSn,
    exitIp,
    exitOrg,
    exitCity,
    exitRegion,
    exitCountry,
    primaryDeviceId,
    identitySha256: identitySha256 || null,
  };
}

function appendLedgerRow(row) {
  try {
    fs.mkdirSync(path.dirname(LEDGER), { recursive: true, mode: 0o700 });
    fs.appendFileSync(LEDGER, JSON.stringify({ ts: new Date().toISOString(), ...row }) + '\n', { mode: 0o600 });
    fs.chmodSync(LEDGER, 0o600);
  } catch { /* ignore */ }
}

/** 账本里这个号的记录（后写的覆盖先写的）：本地兜底 */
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

function tunnelEntryForSn(raw, sn) {
  try {
    const it = JSON.parse(String(raw || '')).items || [];
    return (it.find((x) => x.sn === sn) || {}).scanner_entry || '';
  } catch { return ''; }
}

async function promptSwitchSameCityTunnel() {
  const flag = String(process.env.V_SWITCH_SAME_CITY_TUNNEL || '').trim();
  if (flag === '1') return true;
  if (flag === '0') return false;
  if (!process.stdin.isTTY) {
    log('同城换运营商已放行；如需改走其他同城隧道，可在终端运行 V_EMAIL=' + EMAIL + ' node ops/scripts/rebind-exit.mjs --apply --force');
    return false;
  }
  const { createInterface } = await import('node:readline/promises');
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const answer = await rl.question('同城运营商/ASN 已变化，是否切换到其他同城隧道 IP？[y/N] ');
    return /^(y|yes)$/i.test(answer.trim());
  } finally {
    rl.close();
  }
}

function switchToSameCityTunnel() {
  log('开始查找其他同城隧道（rebind-exit --apply --force）...');
  const res = spawnSync(process.execPath, [ROOT + '/ops/scripts/rebind-exit.mjs', '--apply', '--force'], {
    env: { ...process.env, V_EMAIL: EMAIL },
    stdio: ['ignore', 'inherit', 'inherit'],
    timeout: 10 * 60 * 1000,
  });
  if (res.error || res.status !== 0) {
    log('同城其他隧道切换未完成（' + (res.error ? String(res.error.message || res.error) : 'exit=' + res.status) + '），继续使用当前隧道');
    return false;
  }
  const next = ledgerRow(EMAIL);
  if (!next.exit || next.exit === process.env.V_SN) {
    log('同城其他隧道切换未改变当前隧道，继续使用当前隧道');
    return false;
  }
  log('已选定同城隧道：' + next.exit + ' / ' + (next.exitIp || '?') + '（' + (next.exitOrg || '?') + ' / ' + (next.exitCity || '?') + '）');
  process.env.V_SN = next.exit;
  return true;
}

// AUTO_RESOLVE_SN：从 profile 元数据里反查「建号时用的那条隧道」。
// 之前靠人工传 V_SN，结果两次传错/没传，导致同一个号换了 IP —— 这是人为失误，不是系统行为。
// 现在改成自动解析：扫描 profiles/*/profile.json，找 title == profileId 的记录，
// 取 created 最早的那条（= 建号那次），从 proxy.username 里取出 scanner+<SN>。
function resolveSignupSn(targetProfileId, profilesDir) {
  const dir = profilesDir || resolveAccountProfilesDir();
  let best = null;
  try {
    for (const d of fs.readdirSync(dir)) {
      const f = path.join(dir, d, 'profile.json');
      if (!fs.existsSync(f)) continue;
      let j;
      try { j = JSON.parse(fs.readFileSync(f, 'utf8')); } catch { continue; }
      const title = String(j.title || j.name || '');
      if (d !== targetProfileId && !title.includes(targetProfileId)) continue;
      const user = String((j.proxy && j.proxy.username) || '');
      const mm = /scanner\+([A-Z0-9]+)/i.exec(user);
      if (!mm) continue;
      const created = String(j.createdAt || '');
      if (!best || created < best.created) best = { sn: mm[1], created };
    }
  } catch { /* ignore */ }
  return best;
}

let exitCode = 0;
let requestShutdown = () => {};
process.on('SIGINT', () => { requestShutdown('SIGINT'); });
process.on('SIGTERM', () => { requestShutdown('SIGTERM'); });
process.on('SIGHUP', () => { requestShutdown('SIGHUP'); });

try {
  await withVaultAccountSession(
    {
      email: EMAIL,
      actor: 'open-account',
      deviceId: process.env.NATIVE_PROFILE_ID || null,
      skipLeaseIfGuarded: true,
      log,
      onLeaseRevoked: () => {
        requestShutdown('Vault 租约被吊销，主动关闭浏览器防跨机双开');
      },
    },
    async (ctx) => {
      const profilesDir = ctx?.profileDir ? path.dirname(ctx.profileDir) : resolveAccountProfilesDir();
      const envMeta = parseVaultEnvMeta();
      const vaultMeta = buildAuthoritativeVaultMeta(ctx?.account, ctx?.bundle, envMeta, ctx?.expectedIdentitySha256);

      const localLedger = ledgerRow(EMAIL);
      // Vault SSOT 优先：只要 Vault（CAMOUFOX_VAULT_ACCOUNT_JSON 或 ctx.account）提供了出口元数据，优先以 Vault 为准
      const ledger = { ...localLedger };
      if (vaultMeta.exit) ledger.exit = vaultMeta.exit;
      if (vaultMeta.exitIp) ledger.exitIp = vaultMeta.exitIp;
      if (vaultMeta.exitOrg) ledger.exitOrg = vaultMeta.exitOrg;
      if (vaultMeta.exitCity) ledger.exitCity = vaultMeta.exitCity;
      if (vaultMeta.exitRegion) ledger.exitRegion = vaultMeta.exitRegion;
      if (vaultMeta.exitCountry) ledger.exitCountry = vaultMeta.exitCountry;
      if (vaultMeta.hasExit) {
        log('出口元数据已采用 Vault 权威记录: ' + (ledger.exit || '-') + ' / ' + (ledger.exitIp || '-'));
      }

      const existingProfiles = AP.listNativeProfiles(profileId, { profilesDir });
      log('profile ' + profileId + ' | 名下已有原生 profile ' + existingProfiles.length + ' 个');
      // 出口来源优先级：人工显式传的 V_SN > Vault/账本里最新的出口（含换绑记录）> profile 元数据里的注册隧道
      const userSn = process.env.V_SN || '';
      const resolved = resolveSignupSn(profileId, profilesDir);
      if (resolved) log('注册时的隧道（来自 profile 元数据）: ' + resolved.sn + '（记录于 ' + resolved.created + '）');
      const wantSn = userSn || ledger.exit || (resolved ? resolved.sn : '');
      if (!wantSn) log('⚠ 没有找到建号隧道记录，且未指定 V_SN');
      if (userSn && ledger.exit && userSn !== ledger.exit) log('⚠ 你传的 V_SN=' + userSn + ' 和账本里的出口（' + ledger.exit + '）不一致，按你传的走');
      else if (!ledger.exit && resolved) log('账本里没有出口记录，用 profile 元数据里的注册隧道 ' + resolved.sn);
      else if (resolved && ledger.exit && ledger.exit !== resolved.sn) log('账本里的出口 ' + ledger.exit + ' 和注册时的隧道 ' + resolved.sn + ' 不同（换绑过），按账本走');
      process.env.V_SN = wantSn;

      // HARD_IP_GUARD：没有建号隧道 == 不允许换 IP 打开。
      // 2026-12-11 的教训：同一个号先后用了三条不同隧道（换 IP、换 ASN），
      // Google 从"要求恢复邮箱"升级到"要手机验证码"，账号直接废掉。
      // 所以默认行为改成：打不开建号隧道就报错退出，绝不静默换 IP。
      const resolvedSn = process.env.V_SN || '';
      if (!resolved && !resolvedSn) {
        log('拒绝打开：找不到建号隧道记录，且未指定 V_SN。');
        log('若确实要用别的出口（会换 IP，风险自负），加 V_ALLOW_IP_CHANGE=1 再跑。');
        if (process.env.V_ALLOW_IP_CHANGE !== '1') { exitCode = 2; return; }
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
      // 用之前先判出口：隧道必须一致；同城市内 IP/运营商可漂移并放行；城市或国家变化仍拒绝（可用 V_ALLOW_IP_CHANGE=1 显式放行）
      let curIp = '';
      if (process.env.V_SN) {
        curIp = (await curl(['-s', '--max-time', '12', '-x', entry || '', 'https://api.ipify.org'])).trim();
        if (entry) log('隧道当前出口: ' + (curIp || 'FAIL'));
      }
      let verdict = await AP.judgeExit(ledger, { sn: process.env.V_SN || '', ip: curIp }, log);
      if (verdict.verdict === 'same') {
        log('出口判定：与建号一致');
      } else if (verdict.verdict === 'drift') {
        let switched = false;
        if (verdict.carrierChanged) {
          log('同城换运营商/ASN，按新策略放行：' + verdict.reason);
          const shouldSwitch = await promptSwitchSameCityTunnel();
          if (shouldSwitch && switchToSameCityTunnel()) {
            rawTunnels = await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']);
            entry = tunnelEntryForSn(rawTunnels, process.env.V_SN || '');
            curIp = entry ? (await curl(['-s', '--max-time', '12', '-x', entry, 'https://api.ipify.org'])).trim() : '';
            verdict = await AP.judgeExit(ledgerRow(EMAIL), { sn: process.env.V_SN || '', ip: curIp }, log);
            if (verdict.verdict !== 'same' && verdict.verdict !== 'drift') {
              log('拒绝打开：切换同城隧道后出口校验失败：' + verdict.reason);
              exitCode = 3;
              return;
            }
            switched = true;
            log('出口判定：已切换到同城其他隧道 ' + process.env.V_SN + '（' + curIp + '）');
          } else if (!shouldSwitch) {
            log('继续使用当前隧道 ' + process.env.V_SN + '（' + curIp + '）');
          }
        }
        if (switched) {
          // 新的同名同城出口已由 rebind-exit 记入 exit-rebind，不再追加当前旧出口的 drift。
        } else {
        const driftTs = new Date().toISOString();
        appendLedgerRow({ email: EMAIL, event: 'exit-drift', exit: process.env.V_SN, exitIp: curIp, exitOrg: verdict.org, exitCity: verdict.city, exitRegion: verdict.region, prevIp: verdict.prevIp });
        if (ctx?.vaultClient || isVaultServerMode()) {
          await pushOrEnqueueIngest({
            email: EMAIL,
            acctId: profileId,
            accountPatch: {
              lastEvent: 'exit-drift',
              exitSn: process.env.V_SN,
              exitIp: curIp,
              exitOrg: verdict.org || '',
              exitCity: verdict.city || '',
              exitCountry: verdict.country || '',
              lastCheckedAt: driftTs,
            },
            event: {
              eventType: 'exit-drift',
              occurredAt: driftTs,
              payload: {
                exit: process.env.V_SN,
                exitIp: curIp,
                exitOrg: verdict.org || '',
                exitCity: verdict.city || '',
                exitRegion: verdict.region || '',
                prevIp: verdict.prevIp || '',
              },
            },
          }, { vaultClient: ctx?.vaultClient || null, log }).catch((e) => {
            log('Vault 同步 exit-drift 失败: ' + String(e?.message || e).slice(0, 120));
          });
        }
        }
      } else {
        if (process.env.V_ALLOW_IP_CHANGE !== '1') {
          log('拒绝打开：' + verdict.reason + '（确认要换出口就加 V_ALLOW_IP_CHANGE=1）');
          exitCode = 3;
          return;
        }
        log('⚠ ' + verdict.reason + '，按 V_ALLOW_IP_CHANGE=1 放行');
        const overrideTs = new Date().toISOString();
        appendLedgerRow({ email: EMAIL, event: 'exit-override', exit: process.env.V_SN, exitIp: curIp, exitOrg: verdict.org || '', exitCity: verdict.city || '', reason: verdict.reason });
        if (ctx?.vaultClient || isVaultServerMode()) {
          await pushOrEnqueueIngest({
            email: EMAIL,
            acctId: profileId,
            accountPatch: {
              lastEvent: 'exit-override',
              exitSn: process.env.V_SN,
              exitIp: curIp,
              exitOrg: verdict.org || '',
              exitCity: verdict.city || '',
              exitCountry: verdict.country || '',
              lastCheckedAt: overrideTs,
            },
            event: {
              eventType: 'exit-override',
              occurredAt: overrideTs,
              payload: {
                exit: process.env.V_SN,
                exitIp: curIp,
                exitOrg: verdict.org || '',
                exitCity: verdict.city || '',
                reason: verdict.reason || '',
              },
            },
          }, { vaultClient: ctx?.vaultClient || null, log }).catch((e) => {
            log('Vault 同步 exit-override 失败: ' + String(e?.message || e).slice(0, 120));
          });
        }
      }
      if (!entry) {
        const raw2 = rawTunnels;
        try { const it = JSON.parse(raw2).items || []; const t = it.find((x) => x.status === 'running' && x.device_online === true && x.scanner_entry); entry = (t && t.scanner_entry) || ''; } catch { /* ignore */ }
        if (entry) log('原隧道不可用，改用其他在线出口');
      }
      if (!entry) { log('没有可用出口'); exitCode = 1; return; }

      const targetNativeId = process.env.NATIVE_PROFILE_ID || vaultMeta.primaryDeviceId || ctx?.deviceId || null;
      const hasExistingProfile = Boolean(
        (targetNativeId && fs.existsSync(path.join(profilesDir, targetNativeId, 'profile.json')))
        || existingProfiles.length > 0
      );
      // 复用已有 profile 时绝不传硬编码 locale/timezoneId/os/window 覆盖冻结指纹；仅新建 profile 时给回退默认值
      const P = hasExistingProfile
        ? {
            firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
            ...(vaultMeta.identitySha256 ? { expectedIdentitySha256: vaultMeta.identitySha256 } : {}),
          }
        : {
            os: 'windows',
            geoip: false,
            humanize: false,
            window: [1360, 900],
            firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
            ...(vaultMeta.identitySha256 ? { expectedIdentitySha256: vaultMeta.identitySha256 } : {}),
          };

      let b = null;
      let p = null;  // 当前页面；保存登录态时从它读 localStorage，不开新标签页
      let nativeIdForGood = '';  // 用来维护「最后一份好的」登录态
      const timers = [];
      let closing = false;
      let resolveShutdown = null;
      const shutdownPromise = new Promise((resolve) => { resolveShutdown = resolve; });
      requestShutdown = (reason) => {
        if (closing) return;
        closing = true;
        log('优雅退出（' + reason + '）：先保存登录态再关浏览器');
        resolveShutdown(reason);
      };

      try {
        // 同一个账号永远是同一台设备、同一份登录态：名下已有原生 profile 就复用，没有才按稳定 id 新建。
        // 登录态由框架按 profile 自动加载，这里不再手工注入导出的 cookie。
        const r = await AP.openAccountBrowser({
          email: EMAIL,
          proxy: entry.replace('socks5h://', 'socks5://'),
          options: P,
          log,
          nativeProfileId: targetNativeId,
          profilesDir,
        });
        b = r.session;
        nativeIdForGood = r.nativeProfileId;
        log('profile ' + r.profileId + ' | 原生 ' + r.nativeProfileId + ' | ' + (r.reused ? '复用（指纹与登录态都保留）' : '新建'));
        p = await b.getPage();
        await p.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
        // 等路径落稳：Gmail 打开后实测 18 秒左右才跳到验证页，固定等 8 秒会误判
        let last = '', stable = 0, where = '';
        for (let i = 0; i < 30 && !closing; i += 1) {
          await p.waitForTimeout(3000);
          where = String(await p.evaluate(() => location.pathname).catch(() => ''));
          if (where === last && where && where !== '/') stable += 1; else stable = 0;
          last = where;
          if (stable >= 2) break;
        }
        log('Gmail 打开后: ' + where + (where.includes('/mail/u/') ? '  → 已登录 ✅' : '  → 未登录'));

        // 每 2 分钟主动落盘一次，防意外中断
        timers.push(setInterval(async () => {
          try { await AP.saveLoginState(b, { page: p, profilesDir }); } catch { /* ignore */ }
          if (nativeIdForGood) AP.trackGoodStorageState(nativeIdForGood, { profilesDir });
        }, 120000));

        // 退出由本进程自己执行：出现退出指令文件时走同一条收尾路径（外部信号触发保存不可靠）
        const QUIT = '/tmp/hold_quit_' + r.profileId;
        // 只清理启动前残留的旧退出指令文件；如果启动期间刚写入了新的退出文件则立刻触发优雅退出
        try {
          if (fs.existsSync(QUIT)) {
            const st = fs.statSync(QUIT);
            if (st.mtimeMs < PROCESS_START_MS) {
              fs.rmSync(QUIT, { force: true });
            } else {
              requestShutdown('启动期间收到退出指令文件 ' + QUIT);
            }
          }
        } catch { /* ignore */ }
        timers.push(setInterval(() => { if (fs.existsSync(QUIT)) requestShutdown('退出指令文件 ' + QUIT); }, 1000));

        if (LEASE_GUARD_FILE) {
          let sawKeeperPid = false;
          const checkLeaseGuard = () => {
            try {
              if (!fs.existsSync(LEASE_GUARD_FILE)) {
                if (sawKeeperPid || (Date.now() - PROCESS_START_MS > 15_000)) {
                  requestShutdown('Vault 租约守卫文件已移除，主动关闭浏览器防跨机双开');
                }
                return;
              }
              const guard = JSON.parse(fs.readFileSync(LEASE_GUARD_FILE, 'utf8'));
              if (guard?.status === 'revoked' || guard?.status === 'expired') {
                requestShutdown(`Vault 租约状态异常 (${guard.status})，主动关闭浏览器`);
                return;
              }
              const kp = Number(guard?.keeperPid || 0);
              if (Number.isInteger(kp) && kp > 0) {
                sawKeeperPid = true;
                try {
                  process.kill(kp, 0);
                } catch (err) {
                  if (err?.code !== 'EPERM') {
                    requestShutdown(`Vault 保活进程 PID=${kp} 已退出，主动关闭浏览器防跨机双开`);
                    return;
                  }
                }
              } else if (Date.now() - PROCESS_START_MS > 15_000) {
                requestShutdown('Vault 保活进程未在限定时间内就绪，主动关闭浏览器防跨机双开');
                return;
              }
              const expMs = Number(guard?.expiresAtMs || 0);
              if (Number.isFinite(expMs) && expMs > 0 && Date.now() >= expMs) {
                requestShutdown('Vault 租约已过本地 TTL 上限，主动关闭浏览器防跨机双开');
              }
            } catch {
              // Transient atomic rename read race; recheck next tick
            }
          };
          timers.push(setInterval(checkLeaseGuard, 2000));
        }

        if (!closing) {
          log('浏览器保持打开；退出：touch ' + QUIT + '（或 Ctrl+C），会先保存登录态再关');
          timers.push(setInterval(() => {}, 60000));
          await shutdownPromise;
        }
      } finally {
        for (const t of timers) clearInterval(t);
        try {
          if (b) {
            await AP.saveLoginState(b, { page: p, profilesDir }).catch(() => null);
            if (nativeIdForGood) AP.trackGoodStorageState(nativeIdForGood, { profilesDir });
            await b.stop();
          }
          log('登录态已保存');
        } catch (e) {
          log('退出时保存失败: ' + String((e && e.message) || e).slice(0, 100));
        }
      }
    }
  );
} catch (err) {
  log('运行失败: ' + String(err?.message || err).slice(0, 200));
  exitCode = err?.status === 409 ? 4 : 1;
}
process.exit(exitCode);
