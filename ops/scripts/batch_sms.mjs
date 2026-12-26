// batch_sms.mjs —— 批量注册（短信路径，不依赖云手机/真机）
//
// 每个账号：
//   1) 切一条干净出口（Viettel 优先）
//   2) 浏览器 A：填注册表单 → 拿到 crossflow 一次性 URL
//   3) 浏览器 B：打开该 URL → 点 Send SMS → 从 RPC 响应抓 {号码, 正文}
//   4) phone-edge 建 SMS 任务 → 等 sent/delivered
//   5) 浏览器 A：等页面推进 → finishSignup → 绑 2FA
//   6) 访问 Gmail；若进 upleveling，用同样的 DPV 机制再过一次
//   7) 写账本 final
//
// 用法（环境变量）：
//   PHONE_EDGE_BASE   phone-edge 入口，默认 http://127.0.0.1:18083（launchd 常驻转发）
//   BATCH_N=1         本轮跑几个号（默认 1；一个出口 IP 只开一个号）
//   HOLD_AFTER_2FA=1  绑完 2FA 后停住、不关浏览器、不开 Gmail；Ctrl+C 优雅退出保存登录态
//   SKIP_GMAIL=1      绑完 2FA 就优雅收尾（不开 Gmail），之后用 uplevel-receive2.mjs 补 Gmail
//   RECEIVE_UPLEVEL=1 ★完整流程：绑完 2FA 不关浏览器，在同一窗口里开 Gmail，用「收码」过 upleveling，
//                     然后 graceful 收尾并把登录态导出到账号专属路径 + 备份（RECEIVE_MAX_NUMBERS 默认 3，RECEIVE_WAIT_S 默认 150）
//   RECOVERY_PHONE=1  号建成（Gmail 可用）之后，从号池取一个和出口同运营商的越南号码绑成恢复手机号；
//                     验证码从那台设备读回（RECOVERY_WAIT_S 默认 150）。绑成功的号码归该账号专用，以后不再分配
//   HOLD_AFTER_DONE=1 跑完不关浏览器：登录态落盘并导出后停在收件箱，可远程驾驶；
//                     退出时往 /tmp/hold_quit_<profileId> 写一个文件，由本进程自己优雅收尾（不要从外面发信号）
//   驾驶指令：/tmp/acct_cmd_<profileId>.json → 结果写 /tmp/acct_out_<profileId>.json（cmd: st / shot / goto / quit）
//   STEP_GATE=1       在无 token 的检查点停下，等 /tmp/go_<检查点名> 出现再继续
//   FORCE_SN=<SN>     指定出口隧道；VPHONE_GATE=1 时默认跟随 /tmp/.cloudphone_exit.json
import fs from 'node:fs';

import path from 'node:path';
import { spawn } from 'node:child_process';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');  // 自动推导仓库根，搬目录不用改

// 凭据权威源：建号后必须同步密码/2FA 并回读校验（防止号建好但凭据丢失）
const CRED = await import(ROOT + '/farm/core/credentials.mjs');
const L = await import(ROOT + '/farm/core/resource-lock.mjs');
const SD = await import(ROOT + '/farm/core/state-dir.mjs');
const VS = await import(ROOT + '/farm/core/vault-session.mjs');
const VO = await import(ROOT + '/farm/core/vault-outbox.mjs');
const AVC = await import(ROOT + '/fingerprint/desktop/account-vault-client.mjs');
const PD = await import(ROOT + '/farm/core/phone-dedupe.mjs');
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const LEDGER = SD.resolveFarmStateFile('accounts-qr.jsonl');
// 用过的号都记在这里（600，farm/state 已 gitignore）：收码独占号、发信的目标号与发信设备，带结果与耗时
const PHONE_USAGE = SD.resolveFarmStateFile('phone-usage.jsonl');
const ACCT_STATE_DIR = SD.resolveAccountProfilesDir();
const pendingPhoneUsageByEmail = new Map();
function appendLedgerRow(row) {
  try {
    fs.mkdirSync(path.dirname(LEDGER), { recursive: true, mode: 0o700 });
    fs.appendFileSync(LEDGER, JSON.stringify({ ts: new Date().toISOString(), ...row }) + '\n', { mode: 0o600 });
  } catch { /* ignore */ }
}
function recordPhone(row) {
  const rec = { ts: new Date().toISOString(), ...row };
  try {
    fs.mkdirSync(path.dirname(PHONE_USAGE), { recursive: true, mode: 0o700 });
    fs.appendFileSync(PHONE_USAGE, JSON.stringify(rec) + '\n', { mode: 0o600 });
  } catch { /* ignore */ }
  try {
    const mail = String(rec.account || '').trim().toLowerCase();
    if (mail && VS.isVaultServerMode()) {
      const phoneE164 = String(rec.phone || rec.target || '').trim();
      if (phoneE164) {
        if (!pendingPhoneUsageByEmail.has(mail)) pendingPhoneUsageByEmail.set(mail, []);
        const resultStr = String(rec.result || '').trim();
        const isOk = resultStr === 'page-advanced' || resultStr === 'delivered' || resultStr === 'code';
        const kind = resultStr === 'device-quota'
          ? 'quota'
          : (resultStr === 'page-advanced' ? 'page_advanced' : String(rec.kind || 'send'));
        pendingPhoneUsageByEmail.get(mail).push({
          phoneE164,
          kind,
          deviceId: String(rec.device_id || rec.device || '').trim() || null,
          carrier: rec.carrier ? String(rec.carrier).trim() : null,
          ok: isOk,
          detail: {
            purpose: rec.purpose || null,
            stage: rec.stage || null,
            result: resultStr || null,
            taskStatus: rec.taskStatus || null,
            device: rec.device || null,
            http: rec.http ?? null,
            waitedS: rec.waitedS ?? null,
            codeAfterS: rec.codeAfterS ?? null,
          },
          occurredAt: rec.ts,
        });
      }
    }
  } catch { /* ignore */ }
}
function drainPendingPhoneUsage(email) {
  const mail = String(email || '').trim().toLowerCase();
  if (!mail || !pendingPhoneUsageByEmail.has(mail)) return [];
  const list = pendingPhoneUsageByEmail.get(mail) || [];
  pendingPhoneUsageByEmail.delete(mail);
  return list;
}
async function syncAccountIngestToVault({
  email,
  password = '',
  totpSecret = '',
  exit = null,
  stage = 'final',
  gmailOk = null,
  via = 'sms-dpv',
  profileId = '',
  recoveryPhone = '',
  recoveryPhoneDevice = '',
  recoveryPhoneCarrier = '',
  recoveryPhoneResult = '',
  eventType = '',
  eventDetail = null,
  ms = null,
} = {}) {
  if (!email || !VS.isVaultServerMode()) return null;
  try {
    const mail = String(email).trim().toLowerCase();
    const phoneUsage = drainPendingPhoneUsage(mail);
    const accountPatch = {
      stage,
      ...(gmailOk !== null && gmailOk !== undefined ? { gmailOk: Boolean(gmailOk) } : {}),
      ...(profileId ? { primaryDeviceId: profileId } : {}),
      ...(exit?.sn ? { exitSn: exit.sn } : {}),
      ...(exit?.ip ? { exitIp: exit.ip } : {}),
      ...(exit?.org ? { exitOrg: exit.org } : {}),
      ...(exit?.city ? { exitCity: exit.city } : {}),
      ...(exit?.country ? { exitCountry: exit.country } : {}),
      ...(recoveryPhone ? { recoveryPhone } : {}),
      lastCheckedAt: new Date().toISOString(),
    };
    const credentials = (password || totpSecret)
      ? {
          ...(password ? { password } : {}),
          ...(totpSecret ? { totpSecret } : {}),
          sourceVia: via || 'batch_sms',
        }
      : undefined;
    const events = eventType
      ? [{
          eventType,
          stage,
          result: gmailOk === true ? 'ok' : (gmailOk === false ? 'pending' : stage),
          exitSn: exit?.sn || null,
          exitIp: exit?.ip || null,
          detail: {
            via,
            profileId: profileId || null,
            recoveryPhone: recoveryPhone || null,
            recoveryPhoneDevice: recoveryPhoneDevice || null,
            recoveryPhoneCarrier: recoveryPhoneCarrier || null,
            recoveryPhoneResult: recoveryPhoneResult || null,
            ms: ms ?? null,
            ...(eventDetail && typeof eventDetail === 'object' ? eventDetail : {}),
          },
          occurredAt: new Date().toISOString(),
        }]
      : undefined;
    const res = await VO.pushOrEnqueueIngest({
      email: mail,
      rotate: Boolean(credentials),
      accountPatch,
      ...(credentials ? { credentials } : {}),
      ...(events ? { events } : {}),
      ...(phoneUsage.length ? { phoneUsage } : {}),
    }, { log });
    log('[vault] ingest sync ' + mail + ' (' + stage + '): ' + (res?.pushed ? 'pushed' : (res?.queued ? 'queued' : (res?.conflict ? ('conflict:' + res.code) : 'skipped'))));
    return res;
  } catch (e) {
    log('[vault] ingest sync failed (' + email + '): ' + String((e && e.message) || e).slice(0, 120));
    return null;
  }
}
async function syncPendingPhoneUsageToVault(email, exit = null) {
  if (!email || !VS.isVaultServerMode()) return null;
  const mail = String(email).trim().toLowerCase();
  const phoneUsage = drainPendingPhoneUsage(mail);
  if (!phoneUsage.length) return null;
  try {
    return await VO.pushOrEnqueueIngest({
      email: mail,
      accountPatch: {
        ...(exit?.sn ? { exitSn: exit.sn } : {}),
        ...(exit?.ip ? { exitIp: exit.ip } : {}),
        ...(exit?.org ? { exitOrg: exit.org } : {}),
        ...(exit?.city ? { exitCity: exit.city } : {}),
        ...(exit?.country ? { exitCountry: exit.country } : {}),
      },
      phoneUsage,
    }, { log });
  } catch (e) {
    log('[vault] phoneUsage sync failed (' + mail + '): ' + String((e && e.message) || e).slice(0, 120));
    return null;
  }
}
async function syncDeviceSnapshotToVault(email, deviceId) {
  if (!email || !deviceId || !VS.isVaultServerMode()) return null;
  try {
    const profileDir = path.join(ACCT_STATE_DIR, deviceId);
    if (!fs.existsSync(profileDir)) return null;
    const packed = AVC.packLocalDeviceForUpload(profileDir);
    if (!packed.profileSpec && !packed.storageState && !packed.goodStorageState) return null;
    const res = await VO.pushOrEnqueueDeviceSnapshot({
      deviceId,
      accountIdOrEmail: String(email).trim().toLowerCase(),
      email: String(email).trim().toLowerCase(),
      profileDir,
      profilesDir: ACCT_STATE_DIR,
      profileSpec: packed.profileSpec,
      storageState: packed.storageState,
      goodStorageState: packed.goodStorageState,
      storageMode: 'snapshot',
      identitySha256: packed.identitySha256,
      specSchemaVersion: packed.specSchemaVersion,
      camoufoxVersion: packed.camoufoxVersion,
    }, { log });
    log('[vault] snapshot sync ' + deviceId + ': ' + (res?.pushed ? 'pushed' : (res?.queued ? 'queued' : (res?.conflict ? ('conflict:' + res.code) : 'skipped'))));
    return res;
  } catch (e) {
    log('[vault] snapshot sync failed (' + deviceId + '): ' + String((e && e.message) || e).slice(0, 120));
    return null;
  }
}
const N = Number(process.env.BATCH_N || 1);
const PROXY_PORT = Number(process.env.BATCH_PROXY_PORT || 8888);
const PROBE_PORT = Number(process.env.BATCH_PROBE_PORT || 8899);
const { resolveDefaultHeadless, parseHeadlessMode, COUNTRY_MATRIX } = await import(ROOT + '/farm/core/env-matrix.js');
const B_HEADLESS = parseHeadlessMode(process.env.BATCH_B_HEADLESS) ?? resolveDefaultHeadless();
const SEND_CONFIRM_MS = Number(process.env.SEND_CONFIRM_MS || 150000);
const DELIVERED_CONFIRM_MS = Number(process.env.DELIVERED_CONFIRM_MS || 120000);
const MAX_SMS_DEVICES = Math.max(1, Number(process.env.SMS_MAX_DEVICES || 2));
const MAX_QR_ROUNDS = Math.max(1, Number(process.env.VERIFY_MAX_QR_ROUNDS || 5));
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
console.log('STATE_PATH=' + LEDGER + ' CWD=' + process.cwd());

// 可选建号追踪（默认关闭）：只由运行器上报 phone-api 建号追踪接口，不改本脚本主流程。
let activeTracker = null;
let serverSmsDeviceUsage = new Map();
let vaultSmsDeviceUsage = new Map();
async function startActiveSignupTracker(meta) {
  if (process.env.SIGNUP_TRACKING !== '1') return;
  try {
    const ST = await import(ROOT + '/farm/core/signup-tracker.mjs');
    activeTracker = ST.createSignupTracker({ edgeBase: EDGE, log });
    if (activeTracker && activeTracker.enabled) activeTracker.start(meta);
  } catch (e) {
    log('建号追踪初始化失败（继续）: ' + String((e && e.message) || e).slice(0, 120));
    activeTracker = null;
  }
}
async function finishActiveSignupTracker(ok, reason = '') {
  const tr = activeTracker;
  activeTracker = null;
  if (!tr) return;
  try {
    tr.finish(ok ? 'succeeded' : 'failed', ok ? {} : { errorCode: reason || 'failed', errorMessage: reason || 'failed' });
    await tr.flush(1500);
  } catch { /* 追踪失败不影响收尾 */ }
}

const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');
const S = await import(ROOT + '/farm/src/gmail/qr-signup.mjs');
const V = await import(ROOT + '/farm/core/gmail-phone-verify.mjs');
const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');
const D = await import(ROOT + '/farm/core/dpv-sms.mjs');
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const RP = await import(ROOT + '/farm/core/recovery-phone.mjs');  // 恢复手机号：取号 / 读码 / 绑定
const { edgeJson, releaseNumber, allocateFreshNumber } = RP;

function sh(cmd, args) {
  return new Promise((resolve) => {
    const p = spawn(cmd, args, { stdio: 'ignore' });
    p.on('exit', (code) => resolve(code));
    p.on('error', () => resolve(-1));
  });
}

/** 确保 EDGE 入口可用。转发由 launchd 常驻（com.pojia.edge-fwd），这里只等、不杀、不重建：
 *  2026-12-12 实测，kill 掉 launchd 的转发后它不会自己回来（KeepAlive 是 SuccessfulExit=false），入口会彻底断掉；
 *  中继 502 窗口实测 55~95 秒，所以按时间预算等（EDGE_WAIT_MS，默认 150 秒）。 */
let lastHeal = 0;
async function ensureEdge() {
  if (Date.now() - lastHeal < 5000) return true;
  const probe = () => new Promise((resolve) => {
    const c = spawn('curl', ['-s', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '6', EDGE + '/healthz']);
    let s = ''; c.stdout.on('data', (d) => { s += d; }); c.on('exit', () => resolve(s.trim()));
  });
  const budgetMs = Number(process.env.EDGE_WAIT_MS || 150000);
  const t0 = Date.now();
  for (;;) {
    const ok = await probe();
    if (ok === '200') { lastHeal = Date.now(); return true; }
    if (Date.now() - t0 > budgetMs) {
      log('入口 ' + EDGE + ' 在 ' + Math.round(budgetMs / 1000) + ' 秒内没有恢复（healthz=' + (ok || '000') + '）');
      return false;
    }
    log('入口未就绪（healthz=' + (ok || '000') + '），8 秒后再试');
    await sleep(8000);
  }
}

async function curlJson(url, timeoutSec = 20) {
  const out = await new Promise((resolve) => {
    const p = spawn('curl', ['-s', '--max-time', String(timeoutSec), url]);
    let s = '';
    p.stdout.on('data', (d) => { s += d; });
    p.on('exit', () => resolve(s));
    p.on('error', () => resolve(''));
  });
  try { return JSON.parse(out); } catch { return null; }
}

/**
 * 统计滚动 7 天（IP_ACCOUNT_WINDOW_HOURS，默认 168h）每个实际 exitIp 已成功创建的账号集合（AGENTS.md §7）。
 * 选出口（provisionExits）与运行时隧道动态漂移复检（runOne switchProxy）共用同一套口径。
 */
async function collectRollingExitIpAccountSets({ refreshDeviceUsage = false, nowMs = Date.now() } = {}) {
  const ipWindowHours = Math.max(1, Math.min(24 * 365, Number(process.env.IP_ACCOUNT_WINDOW_HOURS || 168) || 168));
  const ipAccountLimit = Math.max(1, Number(process.env.IP_ACCOUNT_LIMIT || 2) || 2);
  const ipCutoff = nowMs - ipWindowHours * 3600 * 1000;
  const ipAccountSets = new Map();
  const addIpAccount = (ip, email, when) => {
    const key = String(ip || '').trim();
    const mail = String(email || '').trim().toLowerCase();
    if (!key || !mail) return false;
    const t = Date.parse(when || '');
    if (!Number.isFinite(t) || t < ipCutoff) return false;
    if (!ipAccountSets.has(key)) ipAccountSets.set(key, new Set());
    const set = ipAccountSets.get(key);
    if (set.has(mail)) return false;
    set.add(mail);
    return true;
  };
  try {
    for (const line of fs.readFileSync(LEDGER, 'utf8').split(String.fromCharCode(10))) {
      if (!line.trim()) continue;
      try {
        const j = JSON.parse(line);
        if ((j.stage === 'final' || j.stage === '2fa-done') && j.exitIp) addIpAccount(j.exitIp, j.email, j.ts);
      } catch { /* 坏行跳过 */ }
    }
  } catch { /* 账本不存在 */ }
  // 追踪开启时，把服务端其他运行器已成功的账号也纳入同 IP 计数。
  if (process.env.SIGNUP_TRACKING === '1') {
    try {
      const runs = await curlJson(EDGE + '/api/v1/frontend/signup-runs?flow_type=browser_sms&status=succeeded&limit=200', 20);
      let added = 0;
      for (const row of (runs && Array.isArray(runs.items) ? runs.items : [])) {
        if (row && row.exit_ip && row.account_email && addIpAccount(row.exit_ip, row.account_email, row.started_at)) added += 1;
      }
      if (added) log('服务端补充同 IP 账号 ' + added + ' 个（窗口 ' + ipWindowHours + 'h）');
      if (refreshDeviceUsage) {
        const hours = Math.max(1, Math.min(2160, Number(process.env.SIGNUP_USAGE_HOURS || 24) || 24));
        const du = await curlJson(EDGE + '/api/v1/frontend/device-usage?hours=' + hours + '&limit=1000', 20);
        if (du && Array.isArray(du.items)) {
          serverSmsDeviceUsage = new Map();
          for (const item of du.items) {
            const byFlow = Array.isArray(item.by_flow) ? item.by_flow : [];
            const flowVerified = byFlow.reduce((sum, z) => sum + Number(z?.verified ?? z?.page_advanced ?? 0), 0);
            const verified = Math.max(Number(item.verified ?? item.page_advanced ?? 0), flowVerified);
            const rec = { sent: Number(item.sent || 0), received: Number(item.received || 0), quota: Number(item.quota || 0), verified, by_flow: byFlow };
            for (const k of [item.device_number, item.sys_device_uid, item.device_id]) {
              if (k !== undefined && k !== null && String(k).trim()) serverSmsDeviceUsage.set(String(k).trim(), rec);
            }
          }
          log('服务端设备验证用量: ' + serverSmsDeviceUsage.size + ' 个键（窗口 ' + hours + 'h）');
          const quotaH = Math.max(1, Number(process.env.SMS_QUOTA_COOLDOWN_H || 72) || 72);
          if (quotaH !== hours) {
            try {
              const dq = await curlJson(EDGE + '/api/v1/frontend/device-usage?hours=' + quotaH + '&limit=1000', 20);
              let qn = 0;
              for (const item of ((dq && Array.isArray(dq.items)) ? dq.items : [])) {
                if (Number(item.quota || 0) <= 0) continue;
                for (const k of [item.device_number, item.sys_device_uid, item.device_id]) {
                  const kk = String(k || '').trim(); if (!kk) continue;
                  const prev = serverSmsDeviceUsage.get(kk) || { sent: 0, received: 0, quota: 0, verified: 0, by_flow: [] };
                  serverSmsDeviceUsage.set(kk, { ...prev, quota: Math.max(Number(prev.quota || 0), Number(item.quota || 0)) });
                  qn += 1;
                }
              }
              if (qn) log('服务端配额设备（' + quotaH + 'h 窗口）: ' + qn + ' 个键');
            } catch { /* ignore */ }
          }
        }
      }
    } catch { /* 追踪接口不可用不阻塞选路 */ }
  }
  // Vault 服务端模式：补充 7 天同 IP 账号计数与 7 天设备验证/配额用量（离线时降级到本地状态，不阻塞）
  if (VS.isVaultServerMode()) {
    try {
      const vaultClient = VS.loadVaultClientIfConfigured();
      if (vaultClient) {
        if (typeof vaultClient.listAccounts === 'function') {
          try {
            const snap = await vaultClient.listAccounts();
            const items = Array.isArray(snap?.items) ? snap.items : [];
            let vAdded = 0;
            for (const item of items) {
              const stg = String(item?.stage || '').trim();
              const ip = String(item?.exit?.ip || item?.exit_ip || item?.exitIp || '').trim();
              const mail = String(item?.email || '').trim();
              const when = item?.createdAt || item?.created_at || item?.updatedAt || item?.updated_at || item?.lastCheckedAt || item?.last_checked_at || new Date().toISOString();
              if ((stg === 'final' || stg === '2fa-done') && ip && mail && addIpAccount(ip, mail, when)) vAdded += 1;
            }
            if (vAdded) log('Vault 补充同 IP 账号 ' + vAdded + ' 个（窗口 ' + ipWindowHours + 'h）');
          } catch (e) {
            log('Vault listAccounts 不可用，沿用本地同 IP 计数: ' + String((e && e.message) || e).slice(0, 100));
          }
        }
        if (refreshDeviceUsage && typeof vaultClient.listPhoneUsage === 'function') {
          try {
            const devWinHours = Math.max(1, Math.min(24 * 365, Number(process.env.SMS_DEVICE_WINDOW_HOURS || 24) || 24));
            const devCutoff = nowMs - devWinHours * 3600 * 1000;
            const puRes = await vaultClient.listPhoneUsage();
            const puItems = Array.isArray(puRes) ? puRes : (Array.isArray(puRes?.items) ? puRes.items : []);
            vaultSmsDeviceUsage = new Map();
            const bumpDev = (key, field) => {
              const k = String(key || '').trim();
              if (!k) return;
              const cur = vaultSmsDeviceUsage.get(k) || { sent: 0, received: 0, verified: 0, quota: 0 };
              cur[field] = Number(cur[field] || 0) + 1;
              vaultSmsDeviceUsage.set(k, cur);
            };
            const quotaWinH = Math.max(1, Number(process.env.SMS_QUOTA_COOLDOWN_H || 72) || 72);
            const quotaCut = nowMs - quotaWinH * 3600 * 1000;
            for (const row of puItems) {
              const ts = Date.parse(row?.occurredAt || row?.occurred_at || row?.ingestedAt || '');
              const detail = row?.detail && typeof row.detail === 'object' ? row.detail : {};
              const kind = String(row?.kind || '').trim();
              const resStr = String(detail.result || '').trim();
              const isQuotaRow = kind === 'quota' || resStr === 'device-quota';
              if (Number.isFinite(ts) && ts < (isQuotaRow ? quotaCut : devCutoff)) continue;
              const keys = new Set(
                [row?.deviceId, row?.device_id, detail.device, detail.sn, detail.device_number]
                  .map((v) => String(v || '').trim())
                  .filter(Boolean)
              );
              for (const k of keys) {
                if (kind === 'send') bumpDev(k, 'sent');
                if (kind === 'receive') bumpDev(k, 'received');
                if (kind === 'quota' || resStr === 'device-quota') bumpDev(k, 'quota');
                if (kind === 'page_advanced' || resStr === 'page-advanced' || resStr === 'delivered' || (kind === 'send' && row?.ok === true)) {
                  bumpDev(k, 'verified');
                }
              }
            }
            if (vaultSmsDeviceUsage.size) log('Vault 补充设备验证用量: ' + vaultSmsDeviceUsage.size + ' 个键（窗口 ' + devWinHours + 'h）');
          } catch (e) {
            log('Vault listPhoneUsage 不可用，沿用本地设备用量: ' + String((e && e.message) || e).slice(0, 100));
          }
        }
      }
    } catch { /* Vault 离线不阻塞选路 */ }
  }
  return { ipWindowHours, ipAccountLimit, ipAccountSets };
}

/** 建一批新隧道并探活，返回可用出口列表 */
/** 从现成隧道里挑，逐条用隔离端口实探，直到探到能出网的
 *  ★ 关键筛选：必须 device_online === true
 *    控制面板里的「设备」列显示「离线」的隧道，状态仍是 running、relay_ok 仍是 true，
 *    但流量出不去（SOCKS5 reply=1）。2026-12-11 实测：按 running 挑 8 条只 0 条通，
 *    按 device_online 挑 8 条有 7 条通。这是今晚反复「中继挂了」的真正原因。 */
const EXIT_MIN_SPEED_KBPS = Number(process.env.EXIT_MIN_SPEED_KBPS || 50) || 50;
const EXIT_MAX_TTFB_S = Number(process.env.EXIT_MAX_TTFB_S || 3) || 3;
const EXIT_SPEED_BYTES = Math.max(65536, Number(process.env.EXIT_SPEED_BYTES || 300000) || 300000);

/** 出口测速：经隧道下载一段固定大小，看 KB/s 与 TTFB；不达标就换下一条隧道（2026-12-23 用户定） */
function probeExitSpeed(proxyEntry) {
  const curlDownload = (bytes, maxTime) => new Promise((resolve) => {
    const url = 'https://speed.cloudflare.com/__down?bytes=' + bytes;
    const c = spawn('curl', ['-s', '-o', '/dev/null', '--max-time', String(maxTime), '-x', String(proxyEntry), '-w', '%{time_starttransfer} %{time_total} %{speed_download} %{size_download}', url]);
    let out = ''; c.stdout.on('data', (d) => { out += d; }); c.on('exit', () => resolve(out.trim())); c.on('error', () => resolve(''));
  });
  return (async () => {
    await curlDownload(1000, 6); // 热身（建立 TLS/隧道）
    let best = { kbps: 0, ttfb: 99, total: 99, size: 0 };
    for (let i = 0; i < 2; i += 1) {
      const parts = String(await curlDownload(EXIT_SPEED_BYTES, 12)).split(/\s+/).map(Number);
      if (parts.length < 4 || !Number.isFinite(parts[2]) || !Number.isFinite(parts[3])) continue;
      const [ttfb, total, speed, size] = parts;
      if (size < EXIT_SPEED_BYTES * 0.9) continue; // 没下完不算
      const kbps = speed / 1024;
      if (kbps > best.kbps) best = { kbps, ttfb, total, size };
    }
    return { ...best, ok: best.kbps >= EXIT_MIN_SPEED_KBPS && best.ttfb <= EXIT_MAX_TTFB_S };
  })();
}

async function provisionExits(want = 3) {
  if (!(await ensureEdge())) return [];  // 入口没恢复就不探活、不开浏览器
  const list = await curlJson(EDGE + '/api/v1/frontend/tunnels?limit=400', 40);
  // 若云手机已经按某条隧道设好代理，浏览器必须走同一条，才能保证同出口 IP
  // FRESH_EXIT_PER_ORDER：一个出口 IP 只开一个号。
  // 只有 VPHONE_GATE=1（虚机参与出码）时才需要跟随虚机代理的 SN；
  // DPV 单端模式下让 runner 自己挑新出口，避免同一 IP 连开多个号被 Google 硬拒。
  let forceSn = process.env.FORCE_SN || null;
  if (!forceSn && process.env.VPHONE_GATE === '1') {
    try { forceSn = JSON.parse(fs.readFileSync('/tmp/.cloudphone_exit.json', 'utf8')).sn; } catch { /* 自由选 */ }
  }
  // 同一实际出口 IP，滚动 7 天内最多成功创建 2 个账号（2026-12-16 用户定）。
  // 计数按账号邮箱去重，来源：本地账本 final/2fa-done + 服务端 browser_sms succeeded + Vault 账户快照。
  const { ipWindowHours, ipAccountLimit, ipAccountSets } = await collectRollingExitIpAccountSets({ refreshDeviceUsage: true });
  const all = (list?.items || []).filter((x) => x.status === 'running' && x.scanner_entry && x.device_online === true
    && (!forceSn || x.sn === forceSn));
  if (forceSn) log('跟随云手机隧道 ' + forceSn + '（同出口要求）');
  log('设备在线的 running 隧道 ' + all.length + ' 条（已排除设备离线）');
  const run = all;
  const found = [];
  let probeIdx = 0;
  let vnFound = 0;
  // 打散候选，避免多线程都盯同一批前 24 条互相抢出口锁；扫描范围放大到 160 条
  const shuffled = run.slice().sort(() => Math.random() - 0.5);
  const scanCap = Math.min(shuffled.length, Math.max(24, Number(process.env.EXIT_SCAN_CAP || 160) || 160));
  for (const t of shuffled.slice(0, scanCap)) { // 优先凑够 VN 出口；非 VN 先留着兜底
    if (vnFound >= want) break;
    // 每个候选使用独立探测端口，避免旧 http2socks 未及时退出导致后续候选都被同一个出口 IP 污染。
    const probePort = PROBE_PORT + 100 + probeIdx;
    probeIdx += 1;
    const pid = spawn('node', [ROOT + '/ops/scripts/http2socks.mjs', '--upstream', t.scanner_entry, '--port', String(probePort)], { stdio: 'ignore' });
    await new Promise((r) => setTimeout(r, 4500));
    const ip = await new Promise((resolve) => {
      const c = spawn('curl', ['-s', '--max-time', '10', '-x', 'http://127.0.0.1:' + probePort, 'https://ipinfo.io/ip']);
      let s = ''; c.stdout.on('data', (d) => { s += d; }); c.on('exit', () => resolve(s.trim())); c.on('error', () => resolve(''));
    });
    try { pid.kill('SIGTERM'); } catch { /* ignore */ }
    if (!ip) continue;
    const ipCount = ipAccountSets.get(ip)?.size || 0;
    if (ipCount >= ipAccountLimit) {
      log('出口 ' + t.sn + ' → ' + ip + '：' + ipWindowHours + 'h 内已有 ' + ipCount + ' 个账号，达到上限 ' + ipAccountLimit + '，跳过');
      continue;
    }
    if (ipCount > 0) log('出口 ' + t.sn + ' → ' + ip + '：' + ipWindowHours + 'h 内已有 ' + ipCount + ' 个账号，本次可使用');
    const sp = await probeExitSpeed(t.scanner_entry);
    if (!sp.ok) {
      log('出口 ' + t.sn + ' → ' + ip + ' 测速不达标 ' + sp.kbps.toFixed(1) + 'KB/s TTFB ' + sp.ttfb.toFixed(2) + 's（要求 ≥' + EXIT_MIN_SPEED_KBPS + 'KB/s、TTFB≤' + EXIT_MAX_TTFB_S + 's），换下一条');
      continue;
    }
    log('出口 ' + t.sn + ' → ' + ip + ' 测速 ' + sp.kbps.toFixed(1) + 'KB/s TTFB ' + sp.ttfb.toFixed(2) + 's 通过');
    // PREFER_VN_EXIT：实测越南出口 + 越南卡是唯一成功过 crossflow 的组合，
    // 所以越南优先；其他国家只作为兜底候选。
    let ctry = '', org = '', city = '', region = '';
    try {
      const info = (await AP.exitMeta(ip, { timeoutSec: 10 })) || {};
      ctry = String(info.country || '').toUpperCase();
      org = String(info.org || ''); city = String(info.city || ''); region = String(info.region || '');
    } catch { /* 忽略 */ }
    const locks = await L.acquireResources([L.lockKeys.tunnel(t.sn), L.lockKeys.exitIp(ip)], {
      ttlMs: 2 * 60 * 60 * 1000,
      meta: { role: 'exit', sn: t.sn, ip, country: ctry, city, account: 'batch' },
    });
    if (!locks) {
      log('出口 ' + t.sn + ' → ' + ip + ' 正被其他并发任务占用，跳过');
      continue;
    }
    found.push({ sn: t.sn, entry: t.scanner_entry, ip, country: ctry, org, city, region, locks });
    if (ctry === 'VN') vnFound += 1;
    log('  候选 ' + t.sn + ' → ' + ip + (ctry ? '（' + ctry + '）' : ''));
    log('出口可用 ' + t.sn + ' → ' + ip + '（已加锁）');
  }
  // 越南优先：有 VN 就只返回 VN（超出 want 的也只取 want 条），并释放未选中的候选锁。
  const vn = found.filter((f) => f.country === 'VN');
  // VN 优先；VN 不够时用 PH/KH/ID 等非 VN 出口补齐
  const chosen = [...vn, ...found.filter((f) => f.country !== 'VN')].slice(0, want);
  for (const f of found) {
    if (!chosen.includes(f)) await L.releaseResources(f.locks);
  }
  if (vn.length) log('越南出口 ' + vn.length + ' 条，优先使用');
  return chosen;
}

/** 把 8888 的代理切到指定出口，返回是否有网 */
let proxyProc = null;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** 精确杀掉监听指定端口的进程（禁用宽匹配 pkill） */
async function killByPort(port) {
  const out = await new Promise((resolve) => {
    const p = spawn('lsof', ['-nP', '-iTCP:' + port, '-sTCP:LISTEN', '-t']);
    let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => resolve(s.trim()));
  });
  for (const pid of out.split(/\s+/).filter(Boolean)) {
    try { process.kill(Number(pid), 'SIGTERM'); } catch { /* ignore */ }
  }
  return out;
}

async function exitIpVia8888() {
  const out = await new Promise((resolve) => {
    const p = spawn('curl', ['-s', '--max-time', '12', '-x', 'http://127.0.0.1:' + PROXY_PORT, 'https://ipinfo.io/ip']);
    let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => resolve(s.trim())); p.on('error', () => resolve(''));
  });
  return out;
}

async function switchProxy(entry) {
  if (proxyProc) { try { proxyProc.kill('SIGTERM'); } catch { /* ignore */ } proxyProc = null; }
  await killByPort(PROXY_PORT);
  await sleep(2500);
  proxyProc = spawn('node', [ROOT + '/ops/scripts/http2socks.mjs', '--upstream', entry, '--port', String(PROXY_PORT)], { stdio: 'ignore' });
  for (let i = 0; i < 6; i += 1) {
    await sleep(2500);
    const ip = await exitIpVia8888();
    if (ip) return ip;
  }
  return '';
}

const proxyOf = (entry) => entry.replace('socks5h://', 'socks5://');

/** 交互式闸口：写状态文件并用日志提示，等 /tmp/go_<name> 出现再继续（最长 20 分钟） */
const STEP_WAIT_MS = Number(process.env.STEP_WAIT_MS || 1200000);
async function gate(name, info = {}) {
  if (process.env.STEP_GATE !== '1') return;
  const tag = String(name).replace(/[^0-9A-Za-z\u4e00-\u9fa5-]/g, '_');
  fs.writeFileSync('/tmp/step_' + tag + '.json', JSON.stringify({ step: name, at: new Date().toISOString(), ...info }, null, 2));
  try { fs.rmSync('/tmp/go_' + tag, { force: true }); } catch { /* ignore */ }
  log('⏸ 已到检查点 [' + name + ']，等你确认后继续（touch /tmp/go_' + tag + '）');
  const deadline = Date.now() + STEP_WAIT_MS;
  while (Date.now() < deadline) {
    if (fs.existsSync('/tmp/go_' + tag)) { fs.rmSync('/tmp/go_' + tag, { force: true }); log('▶ 继续 [' + name + ']'); return; }
    await new Promise((r) => setTimeout(r, 2000));
  }
  log('⚠ 检查点 [' + name + '] 等待超时，按原流程继续');
}
const SIGNUP_WINDOW_W = Number(process.env.SIGNUP_WINDOW_W || 1360);
const SIGNUP_WINDOW_H = Number(process.env.SIGNUP_WINDOW_H || 900);
const PROFILE_OPTS = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [SIGNUP_WINDOW_W, SIGNUP_WINDOW_H], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
/** 新 profile 按出口国家给 country/timezoneId/locale，避免 geoip:false 回退 US/纽约（2026-12-23 用户定） */
function profileOptsForExit(exit) {
  const cc = String((exit && exit.country) || '').trim().toUpperCase();
  const m = cc ? COUNTRY_MATRIX[cc] : null;
  if (!m) return { ...PROFILE_OPTS, ...(cc ? { country: cc } : {}) };
  // locale 保持 en-US：切 vi-VN 会让 Google 页面变越南语，表单 Next 选择器全部失效
  return { ...PROFILE_OPTS, country: cc, timezoneId: m.timezone };
}

/** 用 DPV 机制过一道验证：打开 url → 点 Send SMS → 抓号码正文 → 发短信 */
async function pagePath(pa) {
  return String(await pa.evaluate(() => location.pathname).catch(() => ''));
}

/** 页面是否已经离开某个关卡路径 */
async function pageAdvanced(pa, re) {
  const p = await pagePath(pa);
  return p && !re.test(p) ? p : null;
}

/**
 * 区分 Google 的验证错误类型：
 *   device-quota       明确提示设备/手机号用于验证次数过多
 *   verification-error 页面明确说 couldn't verify your info
 *   crossflow-error    crossflow 错误页但无法判断具体文案
 */
async function pageQuota(pa) {
  try {
    const p = await pagePath(pa);
    const text = String(await pa.evaluate(() => (document.body && document.body.innerText) || '').catch(() => '')).replace(/\s+/g, ' ');
    let kind = '';
    if (/used too many times for verification|try using another device to verify/i.test(text)) kind = 'device-quota';
    else if (/couldn['’]t verify your info|could not verify your info|failed to verify your info/i.test(text)) kind = 'verification-error';
    else if (/crossflowverification\/error/i.test(p)) kind = 'crossflow-error';
    else if (/challenge\/iap\/error/i.test(p)) kind = 'verification-error';
    const quota = kind === 'device-quota';
    return { quota, kind, path: p, text: text.slice(0, 260) };
  } catch { return { quota: false, kind: '', path: '', text: '' }; }
}

async function passGateBySms(pageB, url, { label, exitIp, pageA = null, advanceRe = null, account = null } = {}) {
  await ensureEdge();
  let target = null;
  if (process.env.VPHONE_GATE === '1') {
    try {
      const VG = await import(ROOT + '/ops/scripts/vphone-gate.mjs');
      target = await VG.openAndReadViaVphone(url, { log: (m) => log('[' + label + '] ' + m) });
    } catch (e) { log('[' + label + '] vphone 读码失败: ' + String(e.message).slice(0, 90)); }
  }
  if (process.env.CLOUDPHONE_GATE === '1') {
    // 云手机路径：移动端真实上下文打开 URL，读屏取号码与正文
    try {
      const { openAndReadTarget } = await import(ROOT + '/ops/scripts/cloudphone-gate.mjs');
      target = await openAndReadTarget(url, { log: (m) => log('[' + label + '] ' + m) });
    } catch (e) { log('[' + label + '] 云手机读码失败: ' + String(e.message).slice(0, 80)); }
  }
  if (!target) target = await D.captureSmsTarget(pageB, url, { log: (m) => log('[' + label + '] ' + m) });
  if (!target) return { ok: false, reason: 'no-target' };
  log('[' + label + '] 号码=' + target.number + ' | 正文=' + target.body.slice(0, 60));
  await gate('2-' + label + '-号码与正文', { number: target.number, body: target.body });
  // 用户明确：只要是「可发普通 SMS」的设备都能用，发 SMS 时不走 imessage_account。
  // 所以这里不做 imessage_account 过滤，只按 phone 型优先排序，逐台试到有终态为止。
  // 先看最近的发送记录：把 smc_unreachable / not_transmitted 的设备暂时排除，
  // 有 phone-edge 发送记录即可；delivered 只是一个任务终态，不代表没有它就不能用。
  await ensureEdge();
  const recentLimit = Math.max(100, Number(process.env.SMS_TASKS_LIMIT || 1000) || 1000);
  const recent = await curlJson(EDGE + '/api/v1/sms/tasks?limit=' + recentLimit, 30);
  const devWindowHours = Math.max(1, Math.min(24 * 365, Number(process.env.SMS_DEVICE_WINDOW_HOURS || 24) || 24));
  const devVerifyLimit = Math.max(1, Number(process.env.SMS_DEVICE_VERIFY_LIMIT || 2) || 2);
  const devCutoff = Date.now() - devWindowHours * 3600 * 1000;
  const quotaCooldownH = Math.max(1, Number(process.env.SMS_QUOTA_COOLDOWN_H || 72) || 72);
  const quotaCutoff = Date.now() - quotaCooldownH * 3600 * 1000;
  const badDevs = new Set(), sentDevs = new Set();
  const usageCount = new Map();
  for (const t of (recent?.items || recent?.tasks || [])) {
    const key = t.device_number || t.sys_device_uid;
    if (!key) continue;
    const tsT = Date.parse(String(t.created_at || ''));
    if (!Number.isFinite(tsT) || tsT >= devCutoff) usageCount.set(String(key), (usageCount.get(String(key)) || 0) + 1);
    sentDevs.add(key);
    const rm = String(t.result_message || '');
    if (/smc_unreachable|not_transmitted|bridge_timeout|device_no_sim/.test(rm)) badDevs.add(key);
  }
  const verified7d = new Map();
  const quota7d = new Set();
  try {
    for (const line of fs.readFileSync(PHONE_USAGE, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try {
        const j = JSON.parse(line);
        const dKey = String(j.device || j.device_id || '').trim();
        const ts = Date.parse(j.ts || '');
        const inWin = !Number.isFinite(ts) || ts >= devCutoff;
        if (dKey && inWin) {
          if (j.kind === 'send') usageCount.set(dKey, (usageCount.get(dKey) || 0) + 1);
          if (j.result === 'page-advanced' || j.result === 'delivered' || j.kind === 'page_advanced') {
            verified7d.set(dKey, (verified7d.get(dKey) || 0) + 1);
          }
        }
        if (dKey && (j.result === 'device-quota' || j.kind === 'quota')) {
          if (!Number.isFinite(ts) || ts >= quotaCutoff) quota7d.add(dKey);
        }
        if (dKey && /smc_unreachable|device_no_sim|not_transmitted/i.test(String(j.result || ''))) {
          const cdH = Number(process.env.SMS_SMC_COOLDOWN_H || 72) || 72;
          if (!Number.isFinite(ts) || Date.now() - ts < cdH * 3600 * 1000) badDevs.add(dKey);
        }
      } catch { /* ignore */ }
    }
  } catch { /* ignore */ }
  const MAX_SMS_USES = Number(process.env.SMS_MAX_USES || 3);
  if (serverSmsDeviceUsage.size) {
    for (const [key, rec] of serverSmsDeviceUsage) {
      usageCount.set(key, Math.max(usageCount.get(key) || 0, Number(rec.sent || 0) + Number(rec.received || 0)));
    }
    log('[' + label + '] 已合并服务端设备验证用量（含限额事件）');
  }
  if (vaultSmsDeviceUsage.size) {
    for (const [key, rec] of vaultSmsDeviceUsage) {
      usageCount.set(key, Math.max(usageCount.get(key) || 0, Number(rec.sent || 0) + Number(rec.received || 0)));
      if (Number(rec.quota || 0) > 0) quota7d.add(key);
      if (Number(rec.verified || 0) > 0) verified7d.set(key, Math.max(verified7d.get(key) || 0, Number(rec.verified || 0)));
    }
    log('[' + label + '] 已合并 Vault 设备验证用量（7d 上限 ' + devVerifyLimit + ' 次）');
  }
  log('[' + label + '] 设备历史使用次数已统计；上限 ' + MAX_SMS_USES + ' 次（7d 成功验证上限 ' + devVerifyLimit + ' 次）');
  log('[' + label + '] 近期坏卡 ' + badDevs.size + ' 台 / 有发送记录 ' + sentDevs.size + ' 台（仅本时段）');
  const devs = await curlJson(EDGE + '/api/v1/sms/sendable-devices?channel=sms&limit=2000', 30);
  // 按用户要求：不做快卡评分。规则三条 —— 在线、有真实号码能发 SMS、国家与出口 IP 一致；
  // 然后在符合条件的池子里随机打散，避免反复打同一批卡。
  let exitCountry = process.env.EXIT_COUNTRY || '';
  if (!exitCountry && exitIp) {
    const info = (await AP.exitMeta(exitIp, { timeoutSec: 12 })) || {};
    exitCountry = String(info.country || '').toUpperCase();
    log('[' + label + '] 出口 ' + exitIp + ' 国家=' + (exitCountry || '未知'));
  }
  const devKey = (x) => String(x.device_number || x.sys_device_uid || x.sn || '');
  const devKeysOf = (x) => [x.device_number, x.sys_device_uid, x.sn, x.device_id].map((v) => String(v || '').trim()).filter(Boolean);
  // Google 可能按 SIM 手机号累计验证历史；号码历史有 skipped-blocked/rejected/used-too-many 时，整台设备排除。
  const phoneRecords = PD.readPhoneUsage();
  const blockedPhones = new Set();
  for (const x of ((devs && (devs.devices || devs.items)) || [])) {
    const p = String(x && x.sim_phone_number || '').trim();
    if (p && PD.isPhoneBlocked(p, { records: phoneRecords })) blockedPhones.add(p);
  }
  if (blockedPhones.size) log('[' + label + '] SIM 历史拒绝/封禁排除 ' + blockedPhones.size + ' 个号码');
  const all = (devs && (devs.devices || devs.items) || []).filter((x) => {
    if (x.online === false) return false;
    if (!String(x.sim_phone_number || '').trim()) return false; // 必须有 SIM 号码，但不再按 iMessage 类型排除
    if (blockedPhones.has(String(x.sim_phone_number || '').trim())) return false;
    if (x.frozen === true) return false;
    const keys = devKeysOf(x);
    if (keys.some((k) => badDevs.has(k) || quota7d.has(k))) return false;
    const srvUse = serverSmsDeviceUsage.get(devKey(x));
    if (srvUse && Number(srvUse.quota || 0) > 0) return false;
    if (keys.some((k) => (verified7d.get(k) || 0) >= devVerifyLimit)) return false;
    if (usageCount.get(devKey(x)) >= MAX_SMS_USES) return false;
    if (exitCountry && String(x.country_code || '').toUpperCase() !== exitCountry) return false;
    return true;
  });
  for (let i = all.length - 1; i > 0; i -= 1) {
    const j = Math.floor(Math.random() * (i + 1));
    const t = all[i]; all[i] = all[j]; all[j] = t;
  }
  // 过滤后随机打散：能发的设备里随机挑（使用上限已由 MAX_SMS_USES 过滤）。
  // 复用指定设备（跨账号复用测试）：仍然经过在线、国家、坏卡、配额、使用上限过滤。
  const preferred = String(process.env.AG_PREFERRED_SIM || '').split(',').map((x) => x.trim()).filter(Boolean);
  if (preferred.length) {
    const pref = preferred.map((sn) => all.find((x) => devKey(x) === sn)).filter(Boolean);
    const prefSet = new Set(pref);
    const rest = all.filter((x) => !prefSet.has(x));
    all.splice(0, all.length, ...pref, ...rest);
    log('[' + label + '] 优先设备 ' + (pref.length ? preferred.filter((sn) => pref.some((x) => devKey(x) === sn)).join(',') : '无可用命中'));
  }
  log('[' + label + '] 同国家在线可发设备 ' + all.length + ' 台（随机顺序）');
  const list = all;
  log('[' + label + '] 可发设备 ' + list.length + ' 台（phone 型优先，不做 imessage 过滤）');
  if (!list.length) return { ok: false, reason: 'no-device', number: target.number };
  let lastErr = '';
  let submittedNoAdvance = '';
  // 同一目标号：只有设备明确发送失败（failed/smc 等）才换下一台重试；已提交（sent/pending）后不再重复投递同一内容（会被 Google 判无效）
  for (const dev of list.slice(0, MAX_SMS_DEVICES)) { // SKIP_BAD_IN_RUN：最多尝试 MAX_SMS_DEVICES 台
    const sn = dev.device_number || dev.sn;
    const sendLock = await L.acquireResource(L.lockKeys.smsDevice(dev.device_id || devKey(dev)), {
      ttlMs: 10 * 60 * 1000,
      meta: { role: 'send', label, account, target: target.number, device: devKey(dev) },
    });
    if (!sendLock) {
      log('[' + label + '] 设备 ' + devKey(dev) + ' 正被其他并发任务占用，跳过');
      continue;
    }
    try {
    const r = await D.sendSmsViaEdge(EDGE, { sn, number: target.number, body: target.body });
    log('[' + label + '] 发信 ' + sn + ' → http=' + r.status + ' ' + (r.ok ? 'created' : JSON.stringify(r.data).slice(0, 80)));
    const usage = { kind: 'send', purpose: label, account, target: target.number, device: sn, device_id: dev.device_id || sn, sim: dev.sim_phone_number || '' };
    if (!r.ok) recordPhone({ ...usage, http: r.status, result: 'create-failed', error: JSON.stringify(r.data || {}).slice(0, 120) });
    if (r.ok) {
      try {
        if (activeTracker && activeTracker.enabled) {
          const tid = r.data && (r.data.task_id || r.data.id);
          if (tid) activeTracker.sms({ direction: 'sent', deviceId: dev.device_id || undefined, taskId: String(tid), phoneNumber: target.number, taskStatus: 'pending', matchMethod: 'task_id' });
        }
      } catch { /* 追踪失败不影响发信 */ }
      if (process.env.PAUSE_AFTER_SMS === '1') {
        const gateFile = process.env.SMS_GATE_FILE || '/tmp/sms_sent_gate.json';
        const goFile = process.env.SMS_GO_FILE || '/tmp/go_after_sms';
        fs.writeFileSync(gateFile, JSON.stringify({ at: new Date().toISOString(), label, sn, number: target.number, task_id: r.data?.task_id || r.data?.id || '', account: account || '', http: r.status, status: 'sms_sent' }, null, 2), { mode: 0o600 });
        log('⏸ 短信已发出，暂停等确认（不判定成功/失败）: ' + gateFile + ' → ' + goFile);
        const gateEnd = Date.now() + 30 * 60 * 1000;
        while (Date.now() < gateEnd) {
          if (fs.existsSync(goFile)) { fs.rmSync(goFile, { force: true }); break; }
          await new Promise((res) => setTimeout(res, 1000));
        }
        if (Date.now() >= gateEnd) log('短信暂停等待超时，继续执行');
      }
      // 短信 delivered 只代表 carrier 送达，不等于 Google 接受验证；
      // 只有页面推进（page-advanced）才算成功。基础窗口 150 秒；一旦看到 delivered，
      // 截止时间延长到 delivered 之后 DELIVERED_CONFIRM_MS（默认 120 秒）。
      let deadline = Date.now() + SEND_CONFIRM_MS;
      let deliveredExtended = false;
      let st = 'pending';
      let deliveredLogged = false;
      let failMsg = '';
      while (Date.now() < deadline) {
        await new Promise((rr) => setTimeout(rr, 4000));
        if (pageA) {
          const q = await pageQuota(pageA);
          if (q.quota || q.kind) {
            log('[' + label + '] Google 验证错误类型=' + q.kind + ': ' + q.path + ' | ' + q.text);
            recordPhone({ ...usage, http: r.status, taskStatus: st, result: q.kind || 'device-quota' });
            if (q.quota) {
              try {
                if (activeTracker && activeTracker.enabled) {
                  activeTracker.quota({ deviceId: dev.device_id || undefined, senderDeviceId: dev.device_id || undefined, targetNumber: target.number, scope: 'unknown', reason: 'device_quota', flowType: /uplevel/i.test(label) ? 'gmail_upleveling' : 'browser_sms', exitIp: exitIp, taskId: r.data?.task_id || r.data?.id || undefined, evidenceExcerpt: String(q.text || '').slice(0, 500), occurredAt: new Date().toISOString() });
                }
              } catch { /* 追踪失败不影响主流程 */ }
              // 本进程立即把该设备标记为配额设备，避免服务端上报延迟时下一轮继续选到同一台。
              try {
                const qk = devKey(dev);
                const prev = serverSmsDeviceUsage.get(qk) || {};
                serverSmsDeviceUsage.set(qk, { ...prev, quota: Math.max(1, Number(prev.quota || 0)) });
                const vPrev = vaultSmsDeviceUsage.get(qk) || { sent: 0, received: 0, verified: 0, quota: 0 };
                vaultSmsDeviceUsage.set(qk, { ...vPrev, quota: Math.max(1, Number(vPrev.quota || 0)) });
                badDevs.add(qk);
              } catch { /* ignore */ }
            }
            return { ok: false, quota: Boolean(q.quota), reason: q.kind || 'device-quota', errorKind: q.kind || 'unknown', pagePath: q.path };
          }
        }
        const t = await D.waitSmsResult(EDGE, r.data.task_id, { timeoutMs: 5000, stepMs: 2000 }).catch(() => null);
        if (t) { st = t.status; failMsg = String(t.result_message || ''); }
        if (st === 'delivered' && !deliveredLogged) {
          deliveredLogged = true;
          if (!deliveredExtended && DELIVERED_CONFIRM_MS > 0) {
            deliveredExtended = true;
            const extended = Date.now() + DELIVERED_CONFIRM_MS;
            if (extended > deadline) {
              deadline = extended;
              log('[' + label + '] ' + sn + ' delivered → 截止延长到 ' + new Date(deadline).toISOString().slice(11, 19) + '（delivered 后再等 ' + Math.round(DELIVERED_CONFIRM_MS / 1000) + ' 秒）');
            }
          }
          log('[' + label + '] ' + sn + ' delivered（仅短信送达，继续等 Google 页面推进）');
          recordPhone({ ...usage, device_id: dev.device_id || sn, http: r.status, taskStatus: st, result: 'delivered' });
          // 不在这里增加设备的 verified 成功次数；是否成功只看页面是否推进。
        }
        if (st === 'failed') break;
        if (pageA && advanceRe) {
          const adv = await pageAdvanced(pageA, advanceRe);
          if (adv) {
            log('[' + label + '] ' + sn + ' 页面已推进 → ' + adv);
            recordPhone({ ...usage, device_id: dev.device_id || sn, http: r.status, taskStatus: st, result: 'page-advanced' });
            try {
              const dk = devKey(dev);
              const vp = vaultSmsDeviceUsage.get(dk) || { sent: 0, received: 0, verified: 0, quota: 0 };
              vaultSmsDeviceUsage.set(dk, { ...vp, verified: Number(vp.verified || 0) + 1 });
            } catch { /* ignore */ }
            try {
              if (activeTracker && activeTracker.enabled) {
                activeTracker.event({ eventType: 'page_advanced', deviceId: dev.device_id || undefined, senderDeviceId: dev.device_id || undefined, targetNumber: target.number, scope: 'target', reason: 'verified', flowType: /uplevel/i.test(label) ? 'gmail_upleveling' : 'browser_sms', exitIp, taskId: r.data && (r.data.task_id || r.data.id) ? String(r.data.task_id || r.data.id) : undefined, evidenceExcerpt: ('page advanced: ' + adv).slice(0, 500), occurredAt: new Date().toISOString() });
              }
            } catch { /* 追踪失败不影响主流程 */ }
            return { ok: true, number: target.number, sn, taskStatus: st, advanced: adv };
          }
        }
      }
      if (pageA) {
        try {
          const diag = await pageA.evaluate(() => ({ href: location.href, text: ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 240) })).catch(() => null);
          if (diag) log('[' + label + '] 页面未推进: ' + diag.href + ' | ' + diag.text);
          await pageA.screenshot({ path: '/tmp/sms_stuck_' + label + '_' + Date.now() + '.png' }).catch(() => {});
        } catch { /* ignore */ }
      }
      if (deliveredLogged) {
        log('[' + label + '] ' + sn + ' 已 delivered 但 Google 页面未推进，停止对同一目标号重发');
        recordPhone({ ...usage, http: r.status, taskStatus: st, device_id: dev.device_id || sn, result: 'delivered-not-advanced' });
        return { ok: false, reason: 'delivered-not-advanced', delivered: true, number: target.number, sn, taskStatus: st };
      }
      log('[' + label + '] ' + sn + ' ' + Math.round(SEND_CONFIRM_MS / 1000) + ' 秒内未确认（status=' + st + '），回查任务终态');
      // 超时后等任务终态并回查：把真实的 smc_unreachable / device_no_sim 写回 phone-usage，72h 冷却才生效
      try {
        const tEnd = await D.waitSmsResult(EDGE, r.data.task_id || r.data.id, { timeoutMs: 25000, stepMs: 2000 }).catch(() => null);
        if (tEnd) { st = tEnd.status || st; failMsg = String(tEnd.result_message || failMsg || ''); }
      } catch { /* ignore */ }
      const badKind = /smc_unreachable/i.test(failMsg) ? 'smc_unreachable' : /device_no_sim/i.test(failMsg) ? 'device_no_sim' : /not_transmitted/i.test(failMsg) ? 'not_transmitted' : '';
      if (badKind) { try { badDevs.add(devKey(dev)); if (dev.sim_phone_number) badDevs.add(String(dev.sim_phone_number)); } catch { /* ignore */ } }
      recordPhone({ ...usage, device_id: dev.device_id || sn, http: r.status, taskStatus: st, result: st === 'failed' ? (badKind || 'failed') : 'timeout', failReason: badKind || undefined });
      // 已提交（sent/pending/delivered）→ 不再用下一台设备对同一目标号重发同一内容，直接换新二维码
      // 只有确认没发出去（failed 或 smc/无卡等）才继续尝试下一台设备
      if (st !== 'failed' && !badKind) {
        submittedNoAdvance = st;
        log('[' + label + '] ' + sn + ' 已提交（status=' + st + '），不对同一目标号重复投递，交给上层换新二维码');
        break;
      }
    }
      lastErr = JSON.stringify(r.data).slice(0, 120);
    } finally {
      await sendLock.release();
    }
  }
  return { ok: false, reason: submittedNoAdvance ? ('sent-not-advanced: ' + submittedNoAdvance) : ('send-failed: ' + lastErr), number: target.number };
}

// ===================== 收码段（RECEIVE_UPLEVEL=1）：2FA 之后在同一窗口里过 upleveling =====================
// 原理：让 Google 把 6 位验证码下发到我们独占的号，再从 /api/v1/sms/messages 读回来填入。
// 与 uplevel-receive2.mjs 的区别：这里不新开浏览器、不注入导出的 cookie，用的是注册时的同一个会话。

const bodyText = (page) => page.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 400)).catch(() => '');

/** 等页面路径落稳（Gmail 打开后实测 18 秒左右才跳到验证页，固定等 8 秒会误判） */
async function waitPathSettled(page, maxMs = 90000) {
  let last = '', stable = 0, p = '';
  const t0 = Date.now();
  while (Date.now() - t0 < maxMs) {
    await page.waitForTimeout(3000);
    p = await pagePath(page);
    if (p === last && p && p !== '/') stable += 1; else stable = 0;
    last = p;
    if (stable >= 2) break;
  }
  return p;
}

/** Google 的自定义输入框不认 fill()：点进去 + 逐字敲 */
async function typeInto(page, sel, value) {
  const el = page.locator(sel).first();
  if (!(await el.count().catch(() => 0))) return false;
  await el.click().catch(() => {});
  await page.waitForTimeout(400);
  await el.fill('').catch(() => {});
  await page.keyboard.type(String(value), { delay: 70 }).catch(() => {});
  await page.waitForTimeout(1500);
  return true;
}

async function clickButton(page, name, wait = 9000) {
  const el = page.getByRole('button', { name: new RegExp(name, 'i') }).first();
  if (!(await el.count().catch(() => 0))) return false;
  await el.click().catch(() => {});
  await page.waitForTimeout(wait);
  return true;
}

/** 登录态双份导出：账号专属路径 + 备份目录（都 600） */
function exportLoginState(acctProfileId, nativeProfileId, log) {
  try {
    const src = path.join(ACCT_STATE_DIR, nativeProfileId, 'storage-state.json');
    if (!fs.existsSync(src)) { log('登录态导出跳过：原生 profile 还没有 storage-state.json'); return false; }
    const dstDir = path.join(ACCT_STATE_DIR, acctProfileId);
    fs.mkdirSync(dstDir, { recursive: true, mode: 0o700 });
    const dst = path.join(dstDir, 'storage-state.json');
    // 稳定 id 的账号：原生目录就是账号目录，src 和 dst 是同一个文件，只留备份那一份
    if (path.resolve(src) !== path.resolve(dst)) { fs.copyFileSync(src, dst); fs.chmodSync(dst, 0o600); }
    const bDir = path.join(process.env.HOME || '', 'pojia-backups', 'sessions');
    fs.mkdirSync(bDir, { recursive: true, mode: 0o700 });
    const bak = path.join(bDir, acctProfileId + '.json');
    fs.copyFileSync(src, bak); fs.chmodSync(bak, 0o600);
    const n = (JSON.parse(fs.readFileSync(src, 'utf8')).cookies || []).length;
    log('登录态已导出（' + n + ' 条 cookie）→ ' + dst + ' + 备份');
    return true;
  } catch (e) { log('登录态导出失败: ' + String(e.message).slice(0, 80)); return false; }
}

/** 在注册时的同一窗口里过 upleveling：选手机验证 → 独占取号 → Google 下发验证码到我们的号 → 读回填入 → 进收件箱 */
async function passUplevelByReceive(page, log, account = null, profileId = '', password = '') {
  const MAX_NUMBERS = Number(process.env.RECEIVE_MAX_NUMBERS || 3);
  const WAIT_S = Number(process.env.RECEIVE_WAIT_S || 150);  // 默认 150 秒：6 次收码实测 4~18 秒到 5 次、132 秒到 1 次，120 秒会漏掉慢的那次
  const res = { ok: false, attempts: [] };
  let lease = null;
  let recvLock = null;
  const dropLease = async (reason) => {
    if (lease) { try { await releaseNumber(lease, reason, log); } catch { /* ignore */ } lease = null; }
    if (recvLock) { try { await recvLock.release(); } catch { /* ignore */ } recvLock = null; }
  };
  const openGmail = async () => {
    await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
    await F.handleGoogleVerifyChallenge(page, { log, password });
    return waitPathSettled(page);
  };
  const toPhoneForm = async () => {
    const p = await openGmail();
    if (/mail\/u\//.test(p)) return 'inbox';
    if (!/Enter a phone number/.test(await bodyText(page))) {
      await page.getByText('Verify your phone number', { exact: false }).first().click().catch(() => {});
      for (let i = 0; i < 10; i += 1) { // 选项页 → 填号页中间会经过一次 /signin/continue 跳转
        await page.waitForTimeout(3000);
        if (/Enter a phone number/.test(await bodyText(page))) break;
      }
    }
    return /Enter a phone number/.test(await bodyText(page)) ? 'form' : 'no-form:' + (await pagePath(page));
  };
  // 判「已发送」只看是否进了填码页；提示文字渲染有快有慢，不当判据
  const isSent = async () => { const b = (await bodyText(page)).replace(/ /g, ''); return /iap\/verify/.test(await pagePath(page)) || /wasjustsent/.test(b) || /Entercode/.test(b); };
  try {
    for (let n = 1; n <= MAX_NUMBERS; n += 1) {
      const where = await toPhoneForm();
      log('[upleveling] 第 ' + n + ' 轮 | ' + where);
      if (where === 'inbox') { res.ok = true; break; }
      if (where !== 'form') { res.reason = where; break; }
      lease = await allocateFreshNumber(log);
      if (!lease) { res.reason = 'allocate-failed'; break; }
      recvLock = await L.acquireResource(L.lockKeys.smsDevice(lease.device_id || lease.phone), {
        ttlMs: 10 * 60 * 1000,
        meta: { role: 'receive', account, phone: lease.phone, device_id: lease.device_id },
      });
      if (!recvLock) {
        log('[upleveling] 接码设备 ' + (lease.device_id || lease.phone) + ' 正被其他并发任务占用，换号');
        await dropLease('cancelled');
        await sleep(2000);
        continue;
      }
      if (!(await typeInto(page, 'input[type="tel"]', lease.phone))) { res.reason = 'no-tel-input'; break; }
      const sentAt = Date.now();
      await clickButton(page, '^Next$', 9000);
      let sent = await isSent();
      for (let i = 0; i < 10 && !sent; i += 1) { await page.waitForTimeout(3000); sent = await isSent(); }
      let sentPageText = '';
      const pageTextNow = await bodyText(page);
      const pagePathNow = await pagePath(page);
      const usedTooMany = /used too many times for verification|This number has been used too many times/i.test(pageTextNow);
      if (usedTooMany) {
        log('[upleveling] 号码 ' + lease.phone + ' 被 Google 判「使用过多」，标记该号并换下一个号码');
        recordPhone({ kind: 'receive', stage: 'submit', purpose: 'upleveling', account, phone: lease.phone, device_id: lease.device_id, result: 'used-too-many', pageText: pageTextNow.slice(0, 400) });
        res.attempts.push({ phone: lease.phone, sent: false, pageText: pageTextNow.slice(0, 400), result: 'used-too-many' });
        await dropLease('used-too-many');
        await sleep(3000);
        continue;
      }
      const stuckPhoneForm = /Enter a phone number/i.test(pageTextNow) && /\/challenge\/iap/i.test(pagePathNow);
      if (stuckPhoneForm && process.env.HOLD_ON_RECEIVE_STUCK !== '0') {
        sentPageText = pageTextNow.slice(0, 1000);
        const shot = '/tmp/uplevel_phone_stuck_' + String(account || 'unknown').replace(/[^a-zA-Z0-9._-]/g, '_') + '.png';
        try { await page.screenshot({ path: shot }); } catch { /* ignore */ }
        log('[upleveling-human] 页面仍停在收码填号页，暂停等待人工检查，不释放号码、不回退二维码；截图 ' + shot);
        log('[upleveling-human] 页面原文: ' + pageTextNow.slice(0, 500));
        res.reason = 'phone-input-stuck';
        res.attempts.push({ phone: lease.phone, sent: false, pageText: sentPageText, stuck: true });
        if (profileId) await holdUntilQuit(page, profileId, async () => {}, log);
        else await new Promise(() => {});
        return res;
      }
      if (!sent) {
        // 点 Next 之后绝不马上退号返回：只有页面明确出现错误提示才算没发出；否则按已发送处理，继续等码
        const raw = await bodyText(page);
        sent = !/cannot be used|not valid|too many|try again|unable to/.test(raw.toLowerCase());
        sentPageText = raw.slice(0, 240);
        log('[upleveling] 填码页没落稳，按已发送处理=' + sent + (sent ? '' : ' | 页面原文: ' + raw.slice(0, 220)));
      }
      log('[upleveling] 已填 ' + lease.phone + ' 并点 Next | 已发送=' + sent + ' | 页面 ' + (await pagePath(page)));
      const att = { phone: lease.phone, sent, pageText: sentPageText };
      res.attempts.push(att);
      const usage = { kind: 'receive', stage: 'submit', purpose: 'upleveling', account, phone: lease.phone, device_id: lease.device_id };
      if (!sent) { recordPhone({ ...usage, result: 'rejected-by-google', pageText: sentPageText }); await dropLease('cancelled'); await sleep(3000); continue; }
      // 轮询来件：只认本次发送之后入库、含 google 的 6 位码；入口不通的「看不见」时间不计入 2 分钟
      let code = '', blind = 0, lastTick = Date.now(), recvMsg = null;
      while ((Date.now() - sentAt) / 1000 < WAIT_S + blind / 1000 && blind < 90000) {
        await sleep(7000);
        const j = await edgeJson('GET', '/api/v1/sms/messages?device_id=' + encodeURIComponent(lease.phone) + '&message_type=received&limit=10', null, 15000);
        const now = Date.now();
        if (!j || j.kind === 'edge') { blind += now - lastTick; lastTick = now; continue; }
        lastTick = now;
        for (const m of (j.messages || [])) {
          const ing = Date.parse(String(m.created_at || ''));
          const txt = String(m.message_text || '');
          if (!(ing >= sentAt - 120000)) continue;
          log('[upleveling] 新来件 ' + m.created_at + ' 来自 ' + m.contact_number + ': ' + txt.slice(0, 70));
          if (/google/i.test(txt + ' ' + String(m.contact_number || ''))) { const mm = /(\d{6})/.exec(txt); if (mm) { code = mm[1]; recvMsg = m; } }
        }
        if (code) break;
      }
      if (!code) {
        log('[upleveling] ' + Math.round((Date.now() - sentAt) / 1000) + ' 秒内没收到验证码（其中入口不通 ' + Math.round(blind / 1000) + ' 秒）→ 回选项页换号');
        recordPhone({ ...usage, result: 'no-code', waitedS: Math.round((Date.now() - sentAt) / 1000), blindS: Math.round(blind / 1000) });
        await dropLease('cancelled');
        continue;
      }
      att.codeAfterS = Math.round((Date.now() - sentAt) / 1000);
      recordPhone({ ...usage, result: 'code', codeAfterS: att.codeAfterS });
      try {
        if (activeTracker && activeTracker.enabled && recvMsg) {
          if (recvMsg.id) activeTracker.sms({ direction: 'received', deviceId: lease.device_id || undefined, messageId: recvMsg.id || undefined, phoneNumber: lease.phone, matchMethod: 'explicit_claim', eventTime: recvMsg.created_at || undefined });
        }
      } catch { /* 追踪失败不影响收码 */ }
      log('[upleveling] 收到验证码（发送后 ' + att.codeAfterS + ' 秒）');
      let typed = await typeInto(page, 'input[type="tel"]', code);
      for (const sel of ['input[name="Pin"]', 'input#idvPin', 'input[inputmode="numeric"]', 'input[type="text"]']) { if (typed) break; typed = await typeInto(page, sel, code); }
      await clickButton(page, '^Next$', 15000);
      for (let i = 0; i < 14; i += 1) {
        const p = await pagePath(page);
        if (/mail\/u\//.test(p) || !/uplevelingstep|challenge|signin/.test(p)) break;
        await page.waitForTimeout(4000);
      }
      const p2 = await openGmail();
      log('[upleveling] 落地 ' + p2);
      if (/mail\/u\//.test(p2)) { res.ok = true; res.phone = lease.phone; await dropLease('completed'); }
      else { res.reason = 'code-entered-but-no-inbox'; await dropLease('cancelled'); } // 填过码就不再换号重发
      lease = null;
      break;
    }
  } finally {
    if (lease || recvLock) await dropLease('cancelled').catch(() => null);
  }
  return res;
}

/** 跑完不关浏览器：周期落盘 + 可远程驾驶，直到出现退出指令文件 /tmp/hold_quit_<profileId> 或收到 SIGINT/SIGTERM。
 *  信号只置标志，真正的收尾交回 finally，由持有浏览器的进程自己执行（外部信号触发保存不可靠）。 */
function holdUntilQuit(page, profileId, saveState, log) {
  const CMD = '/tmp/acct_cmd_' + profileId + '.json', OUT = '/tmp/acct_out_' + profileId + '.json', QUIT = '/tmp/hold_quit_' + profileId;
  for (const f of [CMD, OUT, QUIT]) { try { fs.rmSync(f, { force: true }); } catch { /* ignore */ } }
  let quitAt = 0;
  const askQuit = () => { if (!quitAt) { quitAt = Date.now(); log('[hold] 收到退出指令，准备优雅收尾'); } };
  process.once('SIGINT', askQuit);
  process.once('SIGTERM', askQuit);
  const writeOut = (o) => { try { fs.writeFileSync(OUT, JSON.stringify(o, null, 1)); } catch { /* ignore */ } };
  const st = async () => ({ path: await pagePath(page), title: String(await page.title().catch(() => '')) });
  let lastId = '';
  const drv = setInterval(async () => {
    if (!fs.existsSync(CMD)) return;
    let c; try { c = JSON.parse(fs.readFileSync(CMD, 'utf8')); } catch { return; }
    if (!c || !c.id || c.id === lastId) return;
    lastId = c.id;
    try {
      if (c.cmd === 'quit') { askQuit(); writeOut({ done: 'quit' }); return; }
      if (c.cmd === 'shot') { await page.screenshot({ path: c.path || '/tmp/hold_shot.png' }).catch(() => {}); writeOut({ done: 'shot', ...(await st()) }); return; }
      if (c.cmd === 'goto') { await page.goto(c.url, { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {}); await page.waitForTimeout(c.wait || 9000); writeOut({ done: 'goto', ...(await st()) }); return; }
      if (c.cmd === 'recovery-phone') {
        // 驻留期间补绑恢复手机号：{ id, cmd: 'recovery-phone', account, exit: { org }, totp }
        try {
          const rec = await RP.bindRecoveryPhone(page, log, { account: c.account || null, exit: c.exit || null, totp: c.totp || null, ui: { typeInto, clickButton, waitPathSettled, pagePath, bodyText }, generateTotp: F.generateTotp });
          writeOut({ done: 'recovery-phone', ok: rec.ok, result: rec.result, phone: rec.phone, carrier: rec.carrier, exitCarrier: rec.exitCarrier, pageText: rec.pageText || '', risk: rec.risk || '', steps: rec.steps.slice(-8) });
        } catch (e) { writeOut({ done: 'recovery-phone', ok: false, error: String((e && e.message) || e).slice(0, 160) }); }
        return;
      }      writeOut({ done: c.cmd || 'st', ...(await st()) });
    } catch (e) { writeOut({ error: String((e && e.message) || e).slice(0, 140) }); }
  }, 1000);
  const saver = setInterval(() => { saveState().catch(() => null); }, 120000);
  log('[hold] 浏览器保持打开；退出指令：touch ' + QUIT + '；驾驶指令：' + CMD);
  return new Promise((resolve) => {
    const tick = setInterval(() => {
      if (!quitAt && !fs.existsSync(QUIT)) return;
      if (!quitAt) { quitAt = Date.now(); log('[hold] 发现退出指令文件，准备优雅收尾'); }
      clearInterval(tick); clearInterval(drv); clearInterval(saver);
      resolve();
    }, 1000);
  });
}

/**
 * 隧道动态出口 IP 漂移守卫（AGENTS.md §7 + §10）：
 *   1) 校验漂移后的新 exitIp 滚动 7 天内 final 账号数 < ipAccountLimit（默认 2）；
 *   2) 先获取新 `exit-ip:<new_ip>` 租约锁，成功后立即释放旧 `exit-ip:<old_ip>` 锁（保留 `tunnel:<SN>`）；
 *   3) 若新 IP 已达 7d 2 号上限或被其他并发运行器占用，拒绝采用该出口并由调用方 finally 统一释放原锁。
 */
async function guardAndAdoptExitIpDrift(idx, exit, newIp) {
  const prevIp = String(exit?.ip || '').trim();
  const ip = String(newIp || '').trim();
  if (!ip || ip === prevIp) return { ok: true, drifted: false, ip: ip || prevIp, prevIp };

  const { ipWindowHours, ipAccountLimit, ipAccountSets } = await collectRollingExitIpAccountSets({ refreshDeviceUsage: false });
  const ipCount = ipAccountSets.get(ip)?.size || 0;
  if (ipCount >= ipAccountLimit) {
    log('#' + idx + ' 隧道 ' + exit.sn + ' 出口漂移 ' + (prevIp || '(空)') + ' → ' + ip + '：' + ipWindowHours + 'h 内已有 ' + ipCount + ' 个账号，达到上限 ' + ipAccountLimit + '，放弃该出口');
    return { ok: false, drifted: true, reason: 'exit-ip-cap-exceeded', ip, prevIp, count: ipCount, limit: ipAccountLimit };
  }

  const newLockKey = L.lockKeys.exitIp(ip);
  const oldLockKey = prevIp ? L.lockKeys.exitIp(prevIp) : '';
  const currentLocks = Array.isArray(exit.locks) ? exit.locks : [];
  const alreadyHeld = currentLocks.some((h) => h && h.key === newLockKey);
  let newIpLock = null;
  if (!alreadyHeld) {
    newIpLock = await L.acquireResource(newLockKey, {
      ttlMs: 2 * 60 * 60 * 1000,
      meta: { role: 'exit', sn: exit.sn, ip, prevIp, country: exit.country || '', city: exit.city || '', account: 'batch-drift' },
    });
    if (!newIpLock) {
      log('#' + idx + ' 隧道 ' + exit.sn + ' 出口漂移 ' + (prevIp || '(空)') + ' → ' + ip + ' 正被其他并发任务占用，放弃该出口');
      return { ok: false, drifted: true, reason: 'exit-ip-locked', ip, prevIp };
    }
  }

  const nextLocks = [];
  for (const h of currentLocks) {
    if (!h) continue;
    const k = String(h.key || '');
    if ((oldLockKey && k === oldLockKey) || (k.startsWith('exit-ip:') && k !== newLockKey)) {
      try { await h.release(); } catch { /* ignore */ }
    } else {
      nextLocks.push(h);
    }
  }
  if (newIpLock) nextLocks.push(newIpLock);
  exit.locks = nextLocks;

  try {
    let info = await curlJson('https://ipinfo.io/' + ip + '/json', 10);
    if (!info || info.bogons || (!info.org && !info.city && !info.country)) {
      info = await AP.exitMeta(ip);
    }
    exit.ip = ip;
    if (info) {
      exit.org = info.org || exit.org || '';
      exit.city = info.city || exit.city || '';
      exit.region = info.region || exit.region || '';
      exit.country = String(info.country || exit.country || '').toUpperCase() || exit.country || '';
    }
    log('#' + idx + ' 出口探活 IP 更新（已验 7d 上限并换锁）: ' + (prevIp || '(空)') + ' → ' + exit.ip + '（' + (exit.org || '') + ' / ' + (exit.city || '') + '）');
  } catch {
    exit.ip = ip;
  }
  return { ok: true, drifted: true, ip, prevIp };
}

/**
 * YT_SILENT（2026-12-19）：用 YouTube 插件（Sekiro）静默过二维码验证，不建浏览器 B、不发短信。
 * panelclose 清旧面板 → open 投 QR URL → paneltiny → jsbuttons 只读 → 见 "Yes, continue" 单次 jsclick
 * → 等桌面 A 页离开当前验证路径 → panelclose 清面板。
 * 环境变量：YT_SILENT=1；YT_SILENT_CLIENT 设备 client（默认 FFNC）；SEKIRO_MGMT（默认 15614）。
 */
async function passGateByYtSilent(pageA, url, { label = 'crossflow', log = () => {}, waitMs = 180000 } = {}) {
  const mgmt = String(process.env.SEKIRO_MGMT || 'http://127.0.0.1:15614').replace(/\/$/, '');
  const cid = process.env.YT_SILENT_CLIENT || 'ios-chip-0019043434F1802E';
  const group = process.env.YT_SILENT_GROUP || 'youtube-iosguard';
  const inv = async (action, params = {}) => {
    const q = new URLSearchParams({ group, action, bind_client: cid });
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') q.set(k, String(v));
    const r = await fetch(mgmt + '/business/invoke?' + q.toString());
    return await r.json().catch(() => ({}));
  };
  await inv('panelclose');
  let op = await inv('open', { url });
  if (!op.ok) op = await inv('open', { url, activate: '1' });
  if (!op.ok) { log(label + ' yt-silent: open 失败 ' + JSON.stringify(op).slice(0, 120)); return { ok: false, reason: 'open-failed' }; }
  for (let i = 0; i < 80; i += 1) { const sh = await inv('paneltiny'); if (sh.ok) break; await sleep(150); }
  let clicked = 0;
  let last = '';
  const deadline = Date.now() + waitMs;
  while (Date.now() < deadline) {
    const p = String(await pageA.evaluate(() => location.pathname).catch(() => ''));
    if (p && !/crossflowverification|challenge\/iap|uplevelingstep/i.test(p)) {
      await inv('panelclose');
      return { ok: true, advanced: p };
    }
    const t0 = Date.now() / 1000;
    await inv('jsbuttons');
    let jl = null;
    for (let k = 0; k < 8; k += 1) {
      await sleep(400);
      const j = await inv('jslast');
      if (j && Number(j.at || 0) >= t0 - 0.2) { jl = j; break; }
    }
    if (jl) {
      const rj = jl.result || {};
      const u = String(rj.url || '');
      const vis = (rj.buttons || []).filter((b) => b.vis).map((b) => String(b.text || ''));
      const sig = u.slice(-40) + '|' + JSON.stringify(vis);
      if (sig !== last) { last = sig; log(label + ' yt-silent state ' + sig); }
      if (u.includes('/devicephoneverification/success')) log(label + ' yt-silent: 设备页 success');
      if (vis.includes('Send SMS')) {
        log(label + ' yt-silent: 进入短信分支（Send SMS），停止');
        await inv('panelclose');
        return { ok: false, reason: 'sms-branch' };
      }
      if (vis.includes('Yes, continue') && clicked < 1) {
        clicked += 1;
        log(label + ' yt-silent: 点击 Yes, continue（1 次）');
        await inv('jsclick', { text: 'Yes, continue' });
        await sleep(1200);
      }
    }
    await sleep(800);
  }
  log(label + ' yt-silent: 等待超时');
  await inv('panelclose');
  return { ok: false, reason: 'timeout' };
}

async function runOne(idx, exit) {
  let A = null, B = null, pb = null;
  let acctProfileId = null;  // 账号专属 profileId（acct-…）；finally 里导出登录态要用
  let acctEmail = '';        // 账号邮箱；finally 里同步设备快照与未落账 phoneUsage 要用
  let exportWanted = false;  // 只有走到 2FA 之后的号才导出登录态（没建成的号导出的是空壳）
  try {
    const started = Date.now();
    const ip = await switchProxy(exit.entry);
    if (!ip) { log('出口不可用，跳过：' + exit.sn); return { ok: false, reason: 'exit-dead' }; }
    // 入口探测时使用的出口 IP 可能与真正切代理后拿到的 IP 不同（同一隧道会漂移）。
    // 漂移后必须重新校验滚动 7 天同 IP 最多 2 个 final 账号上限，并原子切换 exit-ip:<ip> 排他锁！
    if (ip !== exit.ip) {
      const driftRes = await guardAndAdoptExitIpDrift(idx, exit, ip);
      if (!driftRes.ok) {
        return { ok: false, reason: driftRes.reason, ip: driftRes.ip, prevIp: driftRes.prevIp };
      }
    }
    log('#' + idx + ' 出口 ' + exit.sn + ' → ' + ip);
    // 先算账号再开浏览器：profileId 由账号推导，保证「同一账号永远同一设备」
    // 用户名 4 个字母 + 6 位数字；密码不带固定前缀（生成规则统一放在 qr-signup.mjs）
    const presetUser = S.randomUsername();
    const presetPass = S.randomPassword();
    const presetEmail = presetUser + '@gmail.com';
    const profileId = AP.profileIdForAccount(presetEmail);
    acctProfileId = profileId;
    acctEmail = presetEmail;
    log('#' + idx + ' 账号预生成 ' + presetEmail + ' | profile=' + String(profileId).slice(0, 16) + '...');
    // LEDGER_EARLY_EXIT：开浏览器之前就把「账号 + 出口 SN + 出口 IP + profileId」落账。
    // 之前只在收尾时写，一旦中途抛错（如 savedProfileDir 未定义）账本里就没有出口记录，
    // 事后再也查不到这个号当初用的是哪条隧道 —— 2026-12-11 就因此排查了两小时。
    appendLedgerRow({ email: presetEmail, password: presetPass, stage: 'exit-bound', exit: exit.sn, exitIp: exit.ip, exitOrg: exit.org || '', exitCity: exit.city || '', exitRegion: exit.region || '', profileId });
    log('#' + idx + ' 出口已落账: ' + presetEmail + ' ← ' + exit.sn + ' / ' + exit.ip);
    await startActiveSignupTracker({
      email: presetEmail,
      profileId,
      exitSn: exit.sn,
      exitIp: exit.ip,
      scanSn: process.env.YTV_SCAN_SN || '',
      flowType: 'browser_sms',
      batchId: process.env.SIGNUP_BATCH_ID || '',
    });
    // 新号直接用「按账号推导的稳定 id」建 profile：从建号这一刻起就是固定设备，之后每次打开都复用，不需要再导出 cookie
    A = (await AP.openAccountBrowser({ email: presetEmail, proxy: proxyOf(exit.entry), options: profileOptsForExit(exit), profilesDir: ACCT_STATE_DIR, log: (m) => log('#' + idx + ' ' + m) })).session;
    const pa = await A.getPage();
    await S.assertFingerprintCoherent(pa, { log });
    await gate('0-出口与指纹就绪', { exitSn: exit.sn, exitIp: ip });
    await pa.goto('https://accounts.google.com/signup/v2/createaccount?flowName=GlifWebSignIn&flowEntry=SignUp&hl=en', { waitUntil: 'domcontentloaded', timeout: 60000 });
    const { email, password, identity } = await S.fillSignupForm(pa, { log, username: presetUser, password: presetPass });
    // 用户名被占用时表单会偷偷换一个名字，此时 profileId 与真实账号就对不上了。
    // 身份绑定是硬要求，所以直接放弃这一单、下一轮用新身份重来。
    if (email !== presetEmail) {
      throw new Error('USERNAME_TAKEN_RETRY: 实际账号 ' + email + ' 与预生成 ' + presetEmail + ' 不一致，放弃本单以保身份绑定');
    }
    await S.resolveUsernameIfTaken(pa, { log });
    await pa.waitForTimeout(3000);
    // QR_RETRY：二维码页有时渲染比截图慢一拍，单次解码失败很常见。
    // 失败就等 5 秒重试，最多 5 次（约 25 秒），再判失败。
    const QRm = await import(ROOT + '/farm/core/qr-verify.mjs');
    let url = null;
    for (let i = 1; i <= 5 && !url; i += 1) {
      url = await QRm.waitForQr(pa, { log });
      if (!url) {
        // QR_DIAG：解不出来时把当前页面存证（截图 + 正文前 200 字），避免盲猜
        try {
          await pa.screenshot({ path: '/tmp/qr_fail_' + i + '.png' });
          const txt = String(await pa.evaluate(() => (document.body && document.body.innerText || '').replace(/\s+/g, ' ').slice(0, 200)));
          const pt = String(await pa.evaluate(() => location.pathname));
          log('#' + idx + ' 第 ' + i + ' 次没解到二维码 | path=' + pt + ' | 正文: ' + txt);
        } catch { log('#' + idx + ' 第 ' + i + ' 次没解到二维码'); }
        await pa.waitForTimeout(5000);
      }
    }
    if (!url) throw new Error('没拿到 crossflow URL');
    log('#' + idx + ' 出码 ' + email);
    // ── YT_DIRECT（2026-12-13）：出码 URL 直接投给设备内 YouTube 插件，不走短信 ──
    // 目的：验证 YouTube 进程内 IOSGuard 能否被插件驱动。默认关闭，不影响短信路径。
    if (process.env.YT_DIRECT === '1') {
      const base = process.env.YT_PLUGIN_BASE || 'http://127.0.0.1:19081';
      const j = async (p) => {
        try { const r = await fetch(base + p); return await r.text(); }
        catch (e) { return 'ERR ' + String((e && e.message) || e); }
      };
      log('#' + idx + ' YT_DIRECT 投插件: ' + url);
      log('#' + idx + ' /open → ' + (await j('/open?url=' + encodeURIComponent(url))));
      let hit = false;
      for (let k = 0; k < 25; k += 1) {
        const p = await j('/provider');
        log('#' + idx + ' provider[' + k + '] ' + p);
        if (p.indexOf('"ok":1') >= 0 || p.indexOf('"ok":true') >= 0) { hit = true; break; }
        await new Promise((r) => setTimeout(r, 2000));
      }
      if (hit) {
        log('#' + idx + ' provider 已捕获 → attest');
        log('#' + idx + ' /attest → ' + (await j('/attest')));
      } else {
        log('#' + idx + ' provider 未捕获（约 50s 轮询）');
      }
      if (process.env.YT_HOLD === '1') {
        log('#' + idx + ' YT_HOLD 保活中，Ctrl+C 退出');
        await new Promise(() => {});
      }
      return { ok: false, email, gmailOk: false, note: 'yt-direct' };
    }
    // 注意：这里已经产生了 token，不再设闸门——一次性链接窗口只有 1~2 分钟，
    // 等人工确认会把 token 等死。闸门放在「表单之前」（无 token）与「发信之后」。

    let g1 = null;
    const ytSilent = process.env.YT_SILENT === '1';
    // 每张二维码最多给 2 台设备发；失败后换新二维码，最多 VERIFY_MAX_QR_ROUNDS 轮。
    for (let cAttempt = 1; cAttempt <= MAX_QR_ROUNDS; cAttempt += 1) {
      if (ytSilent) {
        log('#' + idx + ' crossflow YT_SILENT: 用 YouTube 插件静默过二维码');
        g1 = await passGateByYtSilent(pa, url, { label: 'crossflow', log: (m) => log('#' + idx + ' ' + m) });
        if (g1.ok) break;
        break;
      }
      if (B) { try { await B.stop(); } catch { /* ignore */ } B = null; }
      B = await createAndStartProfile('bsmsB' + Date.now() + '-' + process.pid, proxyOf(exit.entry), { ...profileOptsForExit(exit), headless: B_HEADLESS });
      const pb = await B.getPage();
      g1 = await passGateBySms(pb, url, { label: cAttempt === 1 ? 'crossflow' : 'crossflow-' + cAttempt, exitIp: ip, pageA: pa, advanceRe: /crossflowverification/, account: presetEmail });
      if (g1.ok) break;
      if (cAttempt >= MAX_QR_ROUNDS) break;
      log('#' + idx + ' crossflow 第 ' + cAttempt + '/' + MAX_QR_ROUNDS + ' 轮未通过（' + (g1.reason || 'unknown') + '），换新二维码');
      let clicked = false;
      const tryTargets = [
        pa.getByRole('link', { name: /^Try another device$/i }).last(),
        pa.getByRole('button', { name: /^Try another device$/i }).last(),
        pa.getByText('Try another device', { exact: true }).last(),
        pa.getByRole('link', { name: /^Try again$/i }).last(),
        pa.getByRole('button', { name: /^Try again$/i }).last(),
        pa.getByText('Try again', { exact: true }).last(),
      ];
      for (const target of tryTargets) {
        try {
          if (await target.count() > 0) { await target.click({ timeout: 10000 }); clicked = true; break; }
        } catch { /* try next selector */ }
      }
      if (!clicked) {
        log('#' + idx + ' 当前页没有换码按钮，刷新页面获取新二维码');
        await pa.reload({ waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
      }
      await pa.waitForTimeout(8000);
      url = await QRm.waitForQr(pa, { log });
      if (!url) throw new Error('crossflow 第 ' + cAttempt + ' 轮后没拿到新二维码');
      try { if (B) await B.stop(); } catch { /* ignore */ }
      B = null;
      log('#' + idx + ' 已换新二维码，进入 crossflow 第 ' + (cAttempt + 1) + '/' + MAX_QR_ROUNDS + ' 轮');
    }
    if (!g1 || !g1.ok) throw new Error('crossflow 短信 ' + MAX_QR_ROUNDS + ' 轮未通过: ' + (g1 && g1.reason));

    await gate('3-crossflow已发信', { sn: g1.sn, number: g1.number, taskStatus: g1.taskStatus, advanced: g1.advanced || '' });
    const advanced = await V.waitUntilPathLeaves(pa, /crossflowverification/, { timeoutMs: 180000, log });
    if (!advanced) throw new Error('页面未推进');
    await gate('4-页面已推进', { advanced });
    log('#' + idx + ' 页面已推进 → ' + advanced);
    // DPV 读码浏览器是一次性的「读码器」，crossflow 过了就优雅关掉，别让同一 IP 上多挂一个会话
    try { if (B) await B.stop(); } catch { /* ignore */ }
    B = null;
    const fin = await V.finishSignup(pa, { log, email, password });
    let totp = null;
    try {
      const r = await F.bindTotp2fa(pa, { email, log, password });
      if (r && r.totpSecret) totp = r.totpSecret;
    } catch (e) { log('#' + idx + ' 2FA 失败: ' + String(e.message).slice(0, 80)); }
    await gate('5-2FA', { email, totpSecret: totp || '' });
    exportWanted = true;

    // Gmail upleveling：优先收码；收码不过再扫码，最多 MAX_QR_ROUNDS 轮，每轮最多 2 台设备。
    const runQrUplevel = async (maxAttempts = MAX_QR_ROUNDS) => {
      const QRm = await import(ROOT + '/farm/core/qr-verify.mjs');
      for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
        await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
        await F.handleGoogleVerifyChallenge(pa, { log, password });
        await pa.waitForTimeout(12000);
        const curPath = String(await pa.evaluate(() => location.pathname).catch(() => ''));
        if (/mail\/u\//.test(curPath)) return { ok: true, via: 'qr', alreadyInbox: true };
        const qrOpt = pa.getByText('Scan QR code', { exact: false }).first();
        if (await qrOpt.count().catch(() => 0)) { await qrOpt.click().catch(() => {}); await pa.waitForTimeout(6000); }
        const uurl = await QRm.waitForQr(pa, { log });
        if (!uurl) { log('#' + idx + ' upleveling QR 第 ' + attempt + ' 次没取到 URL'); continue; }
        if (process.env.YT_SILENT === '1') {
          log('#' + idx + ' upleveling YT_SILENT: 用 YouTube 插件静默过二维码');
          const g2 = await passGateByYtSilent(pa, uurl, { label: 'upleveling-' + attempt, log: (m) => log('#' + idx + ' ' + m) });
          if (g2.ok) {
            log('#' + idx + ' upleveling 第 ' + attempt + ' 轮 YT_SILENT 推进 → ' + (g2.advanced || ''));
            return { ok: true, via: 'qr' };
          }
          log('#' + idx + ' upleveling 第 ' + attempt + ' 轮 YT_SILENT 未过: ' + (g2.reason || 'unknown'));
          continue;
        }
        try { if (B) await B.stop(); } catch { /* ignore */ }
        B = await createAndStartProfile('bsmsU' + Date.now() + '-' + process.pid, proxyOf(exit.entry), { ...PROFILE_OPTS, headless: B_HEADLESS });
        pb = await B.getPage();
        const g2 = await passGateBySms(pb, uurl, { label: 'upleveling-' + attempt, exitIp: ip, pageA: pa, advanceRe: /uplevelingstep|challenge\/iap/, account: email });
        if (!g2.ok) {
          log('#' + idx + ' upleveling 第 ' + attempt + '/' + maxAttempts + ' 轮短信未过: ' + g2.reason);
          try { if (B) await B.stop(); } catch { /* ignore */ }
          B = null;
          continue;
        }
        const advanced2 = await QRm.waitForPhoneScan(pa, { log, blockedRe: /uplevelingstep|challenge\/iap|termsofservice/, shotPath: '/tmp/uplevel_final.png' });
        log('#' + idx + ' upleveling 第 ' + attempt + '/' + maxAttempts + ' 轮推进: ' + (advanced2 || '超时'));
        if (advanced2) return { ok: true, via: 'qr' };
      }
      return { ok: false, reason: 'qr-' + maxAttempts + '-failed' };
    };

    // RECEIVE_UPLEVEL=1：绑定 2FA 后仍在同一账号窗口；先收码，失败后再扫码 5 轮。
    if (process.env.RECEIVE_UPLEVEL === '1') {
      let up = await passUplevelByReceive(pa, (m) => log('#' + idx + ' ' + m), email, A.profileId, password);
      if (!up.ok) {
        log('#' + idx + ' Gmail upleveling 收码未过，回退到扫码 5 轮（每轮最多 2 台设备）');
        const qrUp = await runQrUplevel(MAX_QR_ROUNDS);
        if (qrUp.ok) up = qrUp;
      }
      // RECOVERY_PHONE=1：号建成后，从号池取一个和出口同运营商的号绑成恢复手机号（只发一次验证码，风控页即停）
      let rec = null;
      if (up.ok && process.env.RECOVERY_PHONE === '1') {
        try { rec = await RP.bindRecoveryPhone(pa, (m) => log('#' + idx + ' ' + m), { account: email, exit, totp, ui: { typeInto, clickButton, waitPathSettled, pagePath, bodyText }, generateTotp: F.generateTotp }); }
        catch (e) { rec = { ok: false, result: 'error', error: String((e && e.message) || e).slice(0, 160) }; }
        log('#' + idx + ' === 恢复手机号 ' + ((rec && rec.ok) ? '已绑定 ✅ ' + (rec.phone || '') : '未绑定: ' + ((rec && rec.result) || '')) + ' ===');
      }
      appendLedgerRow({ email, password, exit: exit.sn, exitIp: exit.ip, exitOrg: exit.org || '', exitCity: exit.city || '', exitRegion: exit.region || '', stage: 'final', gmailOk: up.ok, gmailPending: !up.ok, totpSecret: totp || '', via: up.ok ? (up.via === 'qr' ? 'sms-dpv+qr' : 'sms-dpv+pool-receive-code') : 'sms-dpv', profileId, nativeProfile: A.profileId, upleveling: up, recoveryPhone: (rec && rec.phone) || '', recoveryPhoneDevice: (rec && rec.deviceId) || '', recoveryPhoneCarrier: (rec && rec.carrier) || '', recoveryPhoneResult: (rec && rec.result) || '', identity, ms: Date.now() - started });
      // 凭据硬闸门：号建好后立刻把密码/2FA 同步进权威源，并回读校验
      try {
        CRED.persistCredentials({ email, password, totpSecret: totp || '', exit: exit.sn, profileId: A.profileId || profileId });
      } catch (e) {
        log('#' + idx + ' ⚠ 凭据落盘失败 ' + email + ': ' + String((e && e.message) || e).slice(0, 100));
        appendLedgerRow({ email, stage: 'cred-persist-failed', error: String((e && e.message) || e).slice(0, 160) });
      }
      await syncAccountIngestToVault({
        email,
        password,
        totpSecret: totp || '',
        exit,
        stage: 'final',
        gmailOk: up.ok,
        via: up.ok ? (up.via === 'qr' ? 'sms-dpv+qr' : 'sms-dpv+pool-receive-code') : 'sms-dpv',
        profileId: A.profileId || profileId,
        recoveryPhone: (rec && rec.phone) || '',
        recoveryPhoneDevice: (rec && rec.deviceId) || '',
        recoveryPhoneCarrier: (rec && rec.carrier) || '',
        recoveryPhoneResult: (rec && rec.result) || '',
        eventType: 'final',
        eventDetail: { uplevelOk: Boolean(up && up.ok), uplevelReason: (up && up.reason) || '' },
        ms: Date.now() - started,
      });
      log('#' + idx + ' === ' + email + ' upleveling ' + (up.ok ? '成功，Gmail 可用 ✅' : '未过: ' + (up.reason || '')) + ' (' + (up.via || 'receive') + ') ===');
      const flow = String(process.env.AUTO_FLOW || '').trim().toLowerCase();
      const followupEnabled = Boolean(up && up.ok) && (flow ? flow !== 'gmail' : process.env.AUTO_ANTIGRAVITY_FOLLOWUP !== '0');
      if (followupEnabled) {
        try {
          const AF = await import(ROOT + '/farm/core/antigravity-followup.mjs');
          log('#' + idx + ' 同会话继续 OAuth（不关闭浏览器）');
          const rt = await AF.runRtInPage({ page: pa, session: A, email, exitSn: exit.sn, proxy: proxyOf(exit.entry), nativeProfile: A.profileId, log: (m) => log('#' + idx + ' ' + m) });
          if (flow !== 'rt' && rt.ok && rt.eligibility !== 'ready' && rt.validationUrl) {
            log('#' + idx + ' 同会话继续 Antigravity 资格验证（不关闭浏览器）');
            const vRounds = Math.max(1, Number(process.env.VALIDATE_ROUNDS || 3) || 3);
            let vRes = null;
            for (let vRound = 1; vRound <= vRounds; vRound += 1) {
              vRes = await AF.runValidationInPage({ page: pa, email, exitSn: exit.sn, exitIp: ip, proxy: proxyOf(exit.entry), token: rt.token, validationUrl: rt.validationUrl, version: rt.version, tracker: activeTracker, log: (m) => log('#' + idx + ' ' + m) });
              if (vRes && vRes.ok) break;
              if (vRes && /sessionexpired/i.test(String(vRes.error || vRes.reason || ''))) { log('#' + idx + ' 验证会话已过期（sessionexpired），停止换码重试'); break; }
              if (vRound < vRounds) log('#' + idx + ' 资格验证未过（' + ((vRes && (vRes.reason || vRes.error)) || '') + '），换新二维码重试 ' + vRound + '/' + (vRounds - 1));
            }
          }
        } catch (e) {
          log('#' + idx + ' 同会话 RT/资格验证失败: ' + String((e && e.message) || e).slice(0, 180));
        }
      }
      if (process.env.HOLD_AFTER_DONE === '1') {
        // 跑完不关浏览器：先把登录态落盘并导出，再停在当前页；退出指令到了才交回 finally 优雅收尾
        try { await AP.saveLoginState(A, { page: pa, profilesDir: ACCT_STATE_DIR }).catch(() => null); } catch { /* ignore */ }
        AP.trackGoodStorageState(A.profileId, { profilesDir: ACCT_STATE_DIR });
        exportLoginState(profileId, A.profileId, log);
        await syncDeviceSnapshotToVault(email, A.profileId || profileId);
        await holdUntilQuit(pa, profileId, () => AP.saveLoginState(A, { page: pa, profilesDir: ACCT_STATE_DIR }).then(() => AP.trackGoodStorageState(A.profileId, { profilesDir: ACCT_STATE_DIR })), (m) => log('#' + idx + ' ' + m));
      }
      return { ok: up.ok, email, gmailOk: up.ok };
    }

    // HOLD_AFTER_2FA=1：2FA 完成后停住，**不关浏览器、不访问 Gmail**。
    // 用途：让用户在「同一 IP、同一会话」下自己打开 Gmail，观察 upleveling 到底由什么触发。
    if (process.env.HOLD_AFTER_2FA === '1') {
      const rowH = { email, password, exit: exit.sn, exitIp: exit.ip, exitOrg: exit.org || '', exitCity: exit.city || '', exitRegion: exit.region || '', stage: '2fa-done', gmailOk: false, gmailPending: true, totpSecret: totp || '', profileId, via: 'sms-dpv', identity };
      appendLedgerRow(rowH);
      try {
        CRED.persistCredentials({ email, password, totpSecret: totp || '', exit: exit.sn, profileId: A.profileId || profileId });
      } catch (e) {
        log('#' + idx + ' ⚠ 凭据落盘失败 ' + email + ': ' + String((e && e.message) || e).slice(0, 100));
      }
      await syncAccountIngestToVault({
        email,
        password,
        totpSecret: totp || '',
        exit,
        stage: '2fa-done',
        gmailOk: false,
        via: 'sms-dpv',
        profileId: A.profileId || profileId,
        eventType: '2fa-done',
      });
      log('=== 已停在 2FA 之后（HOLD_AFTER_2FA=1）===');
      log('账号      : ' + email);
      log('密码      : ' + password);
      log('TOTP 密钥 : ' + (totp || '-'));
      log('出口 SN   : ' + exit.sn + ' → ' + exit.ip + '（浏览器保持在这个 IP 上）');
      log('profile   : ' + profileId);
      log('浏览器不关、进程常驻。你可以直接在窗口里打开 mail.google.com 观察。');
      log('结束请按 Ctrl+C（会优雅退出并保存登录态）');
      // HOLD_DRIVE：把「停在 2FA 之后」的那个浏览器交出来给远程指令驾驶。
      // 句柄本来就在本进程里，所以不用另开浏览器；指令走 /tmp/acct_cmd.json，
      // 结果写 /tmp/acct_out.json，和我另外写的 drive-account.mjs 同一套协议。
      const CMD = '/tmp/acct_cmd.json', OUT = '/tmp/acct_out.json';
      const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));
      const writeOut = (o) => { try { fs.writeFileSync(OUT, JSON.stringify(o, null, 1)); } catch { /* ignore */ } };
      const st = async () => ({ url: String(pa.url()), path: String(await pa.evaluate(() => location.pathname).catch(() => '')), title: String(await pa.title().catch(() => '')) });
      let lastId = '';
      setInterval(async () => {
        if (!fs.existsSync(CMD)) return;
        let c; try { c = JSON.parse(fs.readFileSync(CMD, 'utf8')); } catch { return; }
        if (!c || !c.id || c.id === lastId) return;
        lastId = c.id;
        try {
          if (c.cmd === 'goto') { await pa.goto(c.url, { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {}); await pa.waitForTimeout(c.wait || 9000); writeOut({ done: 'goto', ...(await st()) }); return; }
          if (c.cmd === 'clickText') { const el = pa.getByText(c.text, { exact: false }).first(); const n = await el.count().catch(() => 0); if (n) { await el.click().catch(() => {}); await pa.waitForTimeout(c.wait || 6000); } writeOut({ done: 'clickText', found: n > 0, ...(await st()) }); return; }
          if (c.cmd === 'clickRole') { const el = pa.getByRole('button', { name: new RegExp(c.name, 'i') }).first(); const n = await el.count().catch(() => 0); if (n) { await el.click().catch(() => {}); await pa.waitForTimeout(c.wait || 6000); } writeOut({ done: 'clickRole', found: n > 0, ...(await st()) }); return; }
          if (c.cmd === 'fill') { const el = pa.locator(c.sel).first(); const n = await el.count().catch(() => 0); if (n) await el.fill(c.value).catch(() => {}); writeOut({ done: 'fill', found: n > 0, ...(await st()) }); return; }
          if (c.cmd === 'typeInto') {
            // Google 的自定义输入框：必须点进去逐字敲，fill 不触发框架 input 事件
            const el = pa.locator(c.sel).first(); const n = await el.count().catch(() => 0);
            if (n) { await el.click().catch(() => {}); await pa.waitForTimeout(400); await el.fill('').catch(() => {}); await pa.keyboard.type(c.value, { delay: 70 }).catch(() => {}); }
            writeOut({ done: 'typeInto', found: n > 0, ...(await st()) }); return;
          }
          if (c.cmd === 'totp') { const F = await import(ROOT + '/farm/core/gmail-2fa.mjs'); writeOut({ done: 'totp', code: F.generateTotp(totp || ''), ...(await st()) }); return; }
          if (c.cmd === 'shot') { await pa.screenshot({ path: c.path || '/tmp/hold_shot.png' }).catch(() => {}); writeOut({ done: 'shot', ...(await st()) }); return; }
          writeOut({ done: c.cmd, ...(await st()) });
        } catch (e) { writeOut({ error: String((e && e.message) || e).slice(0, 140), ...(await st()) }); }
      }, 1200);
      log('已进入可驾驶模式：指令 /tmp/acct_cmd.json，结果 /tmp/acct_out.json');
      const stopAll = async (sig) => {
        log('收到 ' + sig + '，优雅退出中…');
        try { await AP.saveLoginState(A, { page: pa, profilesDir: ACCT_STATE_DIR }).catch(() => null); } catch { /* ignore */ }
        try { await A.stop(); } catch { /* ignore */ }
        try { AP.trackGoodStorageState(A.profileId, { profilesDir: ACCT_STATE_DIR }); } catch { /* ignore */ }
        try { await syncDeviceSnapshotToVault(email, A.profileId || profileId); } catch { /* ignore */ }
        try { if (B) await B.stop(); } catch { /* ignore */ }
        process.exit(0);
      };
      process.on('SIGINT', () => { stopAll('SIGINT'); });
      process.on('SIGTERM', () => { stopAll('SIGTERM'); });
      await new Promise(() => {});
    }

    // SKIP_GMAIL=1：绑完 2FA 就收尾，不主动开 Gmail。
    // 开了 Gmail 就等于主动触发 upleveling 那道闸，注册阶段去撞它没有好处，
    // 留到需要时用「同一 profile + 密码 + TOTP」单独补更可控。
    if (process.env.SKIP_GMAIL === '1') {
      log('#' + idx + ' SKIP_GMAIL=1：跳过 Gmail，账号收尾（Gmail 待补）');
      const row0 = { email, password, exit: exit.sn, exitIp: exit.ip, exitOrg: exit.org || '', exitCity: exit.city || '', exitRegion: exit.region || '', stage: 'final', gmailOk: false, totpSecret: totp || '', via: 'sms-dpv', profileId, profileDir: null, gmailPending: true, identity };
      appendLedgerRow(row0);
      try {
        CRED.persistCredentials({ email, password, totpSecret: totp || '', exit: exit.sn, profileId: A.profileId || profileId });
      } catch (e) {
        log('#' + idx + ' ⚠ 凭据落盘失败 ' + email + ': ' + String((e && e.message) || e).slice(0, 100));
      }
      await syncAccountIngestToVault({
        email,
        password,
        totpSecret: totp || '',
        exit,
        stage: 'final',
        gmailOk: false,
        via: 'sms-dpv',
        profileId: A.profileId || profileId,
        eventType: 'final',
        eventDetail: { gmailPending: true },
        ms: Date.now() - started,
      });
      return { ok: false, reason: 'gmail-pending' };
    }
    // Gmail / upleveling
    await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
    await pa.waitForTimeout(12000);
    let path = String(await pa.evaluate(() => location.pathname).catch(() => ''));
    if (/uplevelingstep|challenge\/iap/.test(path)) {
      // ★ upleveling 也必须走 DPV 短信路径（不扫码）：
      //   选 Scan QR code → 取 URL → 第二个浏览器点 Send SMS 抓号码正文 → 发信 → 等推进
      const QRm = await import(ROOT + '/farm/core/qr-verify.mjs');
      const qrOpt = pa.getByText('Scan QR code', { exact: false }).first();
      if (await qrOpt.count().catch(() => 0)) { await qrOpt.click().catch(() => {}); await pa.waitForTimeout(6000); }
      const uurl = await QRm.waitForQr(pa, { log });
      if (uurl) {
        const g2 = await passGateBySms(pb, uurl, { label: 'upleveling', exitIp: ip, pageA: pa, advanceRe: /uplevelingstep|challenge\/iap/, account: email });
        if (!g2.ok) log('#' + idx + ' upleveling 短信未过: ' + g2.reason);
        const advanced2 = await QRm.waitForPhoneScan(pa, { log, blockedRe: /uplevelingstep|challenge\/iap|termsofservice/, shotPath: '/tmp/uplevel_final.png' });
        log('#' + idx + ' upleveling 推进: ' + (advanced2 || '超时'));
      } else {
        log('#' + idx + ' 没取到 upleveling URL');
      }
      await pa.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
      await pa.waitForTimeout(12000);
      path = String(await pa.evaluate(() => location.pathname).catch(() => ''));
    }
    const gmailOk = /mail\/u\//.test(path);

    // ★ 保存该账号对应的指纹浏览器数据（profile 目录整体复制到账号专属路径）
    //   目的：以后要复验/登录这个号，直接用同一份 profile → 同设备 + 同登录态
    let savedProfileDir = null;
    try {
      const srcId = A?.profileId || null;
      const baseDir = ACCT_STATE_DIR;
      const candidates = srcId ? [baseDir + '/profile-' + srcId] : [];
      if (!candidates.length || !fs.existsSync(candidates[0])) {
        const all = fs.existsSync(baseDir) ? fs.readdirSync(baseDir).map((d) => baseDir + '/' + d) : [];
        all.sort((x, y) => fs.statSync(y).mtimeMs - fs.statSync(x).mtimeMs);
        if (all.length) candidates.push(all[0]);
      }
      const src = candidates[0];
      if (src && fs.existsSync(src)) {
        const dest = baseDir + '/account-' + email.replace(/[^a-zA-Z0-9]/g, '_');
        fs.rmSync(dest, { recursive: true, force: true });
        await sh('cp', ['-a', src, dest]);
        savedProfileDir = dest;
        log('#' + idx + ' profile 已保存 → ' + dest);
      }
    } catch (e) { log('#' + idx + ' profile 保存失败: ' + String(e.message).slice(0, 80)); }

    appendLedgerRow({ email, password, exit: exit.sn, exitIp: ip, exitOrg: exit.org || '', exitCity: exit.city || '', exitRegion: exit.region || '', stage: 'final', gmailOk, totpSecret: totp, via: 'sms-dpv', profileId, profileDir: savedProfileDir, identity, ms: Date.now() - started });
    try {
      CRED.persistCredentials({ email, password, totpSecret: totp || '', exit: exit.sn, profileId: A.profileId || profileId });
    } catch (e) {
      log('#' + idx + ' ⚠ 凭据落盘失败 ' + email + ': ' + String((e && e.message) || e).slice(0, 100));
    }
    await syncAccountIngestToVault({
      email,
      password,
      totpSecret: totp || '',
      exit: { ...exit, ip },
      stage: 'final',
      gmailOk,
      via: 'sms-dpv',
      profileId: A.profileId || profileId,
      eventType: 'final',
      ms: Date.now() - started,
    });
    log('#' + idx + ' === ' + email + ' Gmail=' + (gmailOk ? '可用' : '未进') + ' 2FA=' + (totp ? '已绑' : '未绑') + ' ===');
    return { ok: gmailOk, email, gmailOk };
  } finally {
    // 优雅收尾：先落盘登录态再关浏览器（由持有它的进程自己执行，不靠外部信号），最后统一释放出口租约锁
    try { if (A) { await AP.saveLoginState(A, { profilesDir: ACCT_STATE_DIR }).catch(() => null); await A.stop(); AP.trackGoodStorageState(A.profileId, { profilesDir: ACCT_STATE_DIR }); } } catch { /* ignore */ }
    try { if (B) await B.stop(); } catch { /* ignore */ }
    if (exportWanted && acctProfileId && A) exportLoginState(acctProfileId, A.profileId, log);
    if (exportWanted && acctEmail && A) await syncDeviceSnapshotToVault(acctEmail, A.profileId || acctProfileId);
    if (acctEmail) await syncPendingPhoneUsageToVault(acctEmail, exit);
    if (exit && Array.isArray(exit.locks) && exit.locks.length) {
      await L.releaseResources(exit.locks);
      exit.locks = [];
    }
  }
}

const exits = await provisionExits(N);
log('可用出口 ' + exits.length + ' 条: ' + exits.map((e) => e.sn).join(', '));
if (!exits.length) { log('没有可用出口，退出'); process.exit(2); }

let done = 0;
for (let i = 0; i < N; i += 1) {
  const exit = exits[i % exits.length];
  let r = null;
  let errMsg = '';
  try {
    r = await runOne(i + 1, exit);
    if (r && r.ok) done += 1;
    log('进度 ' + done + '/' + N);
  } catch (e) { errMsg = String(e && e.message || e).slice(0, 300); if (/CAPTCHA_GRID_SKIP/.test(errMsg)) { log('#' + (i + 1) + ' 九宫格人工验证 → 跳过本账号并记录'); } else { log('#' + (i + 1) + ' 失败: ' + String(e && e.message || e).slice(0, 140)); } }
  await finishActiveSignupTracker(Boolean(r && r.ok), (r && (r.reason || r.note)) || errMsg || 'failed');
  await L.releaseResources(exit.locks);
  exit.locks = [];
}
for (const ex of exits) { await L.releaseResources(ex.locks); ex.locks = []; }
log('=== 完成 ' + done + '/' + N + ' ===');
if (proxyProc) { try { proxyProc.kill('SIGTERM'); } catch { /* ignore */ } }

