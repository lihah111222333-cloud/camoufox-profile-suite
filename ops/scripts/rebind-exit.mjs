// rebind-exit.mjs —— 原隧道长时间不可用时，给账号换一条「同城市、同国家」的新隧道；运营商可以不同，同运营商优先（只换一次、单独记账）
//
// 用法:
//   V_EMAIL=xxx node ops/scripts/rebind-exit.mjs            只列出候选，不改账本
//   V_EMAIL=xxx node ops/scripts/rebind-exit.mjs --apply    取第一条可用候选，写一条 exit-rebind 进账本
//   V_EMAIL=xxx V_SN=<隧道> node ops/scripts/rebind-exit.mjs --apply   人工指定候选，检查项一样不少
//
// 规则:
//   1) 原隧道现在「可用」就不换：可用 = 通，且出口还是建号时的运营商和城市。同一台设备可能自己换了运营商
//      （kzw373718 实测 Viettel → VNPT），那种情况和不通一样，按换出口处理
//   2) 候选必须同时满足：设备在线、真连两次出口一致、没被别的账号用过、城市 / 国家和建号时一致（运营商可不同）
//   3) 换完之后账本里的 exit / exitIp / exitOrg / exitCity 指向新隧道，旧值留在同一行的 prev 字段里；
//      之后 open-account / keepalive 按新隧道走。一个号只建议换一次 —— 昨天两个号出事都是短时间反复换出口。
//   4) 原隧道失联不满 24 小时、或者原隧道其实还可用（比如地址一直在跳），要换都得加 --force
import fs from 'node:fs';
import { spawn } from 'node:child_process';
import { resolveFarmStateFile } from '../../farm/core/state-dir.mjs';

const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const normEmail = (v) => String(v || '').trim().toLowerCase();
const parseLostMs = (val) => {
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  if (typeof val === 'string' && val.trim()) {
    const n = Number(val);
    if (Number.isFinite(n)) return n;
    const parsed = Date.parse(val);
    if (Number.isFinite(parsed)) return parsed;
  }
  if (val && typeof val === 'object') return parseLostMs(val.ts ?? val.at ?? val.since);
  return null;
};

const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const LEDGER = resolveFarmStateFile('accounts-qr.jsonl');
const LOST_FILE = resolveFarmStateFile('tunnel-lost.json');
const TOKENS_FILE = resolveFarmStateFile('antigravity-tokens.jsonl');
const EMAIL = normEmail(process.env.V_EMAIL || '');
const APPLY = process.argv.includes('--apply');
const FORCE = process.argv.includes('--force');
const ALLOW_COUNTRY = process.env.REBIND_ALLOW_COUNTRY === '1';
const ALLOW_REPEAT = process.env.REBIND_ALLOW_REPEAT === '1';
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });
const AP = await import(new URL('../../farm/core/account-profile.mjs', import.meta.url).href);
const { isVaultServerMode } = await import(new URL('../../farm/core/vault-session.mjs', import.meta.url).href);
const { pushOrEnqueueIngest } = await import(new URL('../../farm/core/vault-outbox.mjs', import.meta.url).href);
if (!EMAIL) { log('用法: V_EMAIL=xxx node ops/scripts/rebind-exit.mjs [--apply] [--force]'); process.exit(2); }
if (!fs.existsSync(LEDGER)) { log('账本文件不存在: ' + LEDGER); process.exit(2); }

const allLedgerRows = [];
const rows = [];
for (const line of fs.readFileSync(LEDGER, 'utf8').split(/\r?\n/)) {
  if (!line.trim()) continue;
  try {
    const r = JSON.parse(line);
    if (r && typeof r === 'object') {
      allLedgerRows.push(r);
      if (normEmail(r.email) === EMAIL) rows.push(r);
    }
  } catch { /* 坏行跳过 */ }
}
const acct = Object.assign({}, ...rows);
if (!acct.exit || (!acct.exitIp && !ALLOW_COUNTRY)) { log('账本里没有这个号的建号隧道 / 建号 IP'); process.exit(2); }
const priorRebind = rows.find((r) => r.event === 'exit-rebind');
if (priorRebind && !ALLOW_REPEAT) {
  log('账号 ' + EMAIL + ' 已执行过一次 exit-rebind（' + (priorRebind.prevExit || '?') + ' → ' + (priorRebind.exit || '?') + '），按规则每个账号只允许换绑一次，拒绝重复换绑');
  process.exit(5);
}
if (priorRebind && ALLOW_REPEAT) log('已显式设置 REBIND_ALLOW_REPEAT=1，允许再次换绑');
const want = { org: String(acct.exitOrg || ''), city: String(acct.exitCity || ''), country: String(acct.exitCountry || (ALLOW_COUNTRY ? 'VN' : '')) };
if ((!want.org || !want.city || !want.country) && acct.exitIp) await AP.exitMeta(acct.exitIp).then((m) => { if (!want.org && m?.org) want.org = m.org; if (!want.city && m?.city) want.city = m.city; if (!want.country && m?.country) want.country = m.country; }).catch(() => {});
log('账号 ' + EMAIL + ' | 建号隧道 ' + acct.exit + ' / ' + acct.exitIp + ' | ' + (want.org || '?') + ' / ' + (want.city || '?'));

let items = [];
for (let i = 0; i < 8 && !items.length; i += 1) {
  try { items = JSON.parse(await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=1000'])).items || []; } catch { /* retry */ }
  if (!items.length) await sleep(8000);
}
if (!items.length) { log('隧道列表取不到'); process.exit(1); }
const old = items.find((x) => x.sn === acct.exit);
const oldIp = old && old.scanner_entry ? (await curl(['-s', '--max-time', '12', '-x', old.scanner_entry, 'https://api.ipify.org'])).trim() : '';
if (oldIp) {
  const v = await AP.judgeExit(Object.assign({}, acct, { exitOrg: want.org, exitCity: want.city, exitRegion: want.region, exitCountry: want.country }), { sn: acct.exit, ip: oldIp }, (m) => log('  ' + m));
  if (v.verdict === 'same' || v.verdict === 'drift') {
    if (!FORCE) { log('原隧道现在可用（' + v.reason + '，出口 ' + oldIp + '），不换出口；确属隧道本身不稳要换，加 --force'); process.exit(0); }
    log('原隧道现在可用（' + v.reason + '，出口 ' + oldIp + '），但按 --force 仍换（人工判断：这条隧道地址不稳）');
  }
  if (v.verdict === 'foreign') log('原隧道通着，但' + v.reason + ' —— 这条隧道对这个号已经不能用，按换出口处理');
  else if (v.verdict !== 'same' && v.verdict !== 'drift') log('原隧道出口 ' + oldIp + ' 判定：' + v.reason + '（拿不准时不要加 --apply）');
}

let lost = {};
try { lost = JSON.parse(fs.readFileSync(LOST_FILE, 'utf8')); } catch { /* 还没有记录 */ }
let lostTs = null;
for (const [k, v] of Object.entries(lost)) {
  if (normEmail(k) === EMAIL) {
    lostTs = parseLostMs(v);
    if (lostTs !== null) break;
  }
}
const lostH = lostTs !== null ? (Date.now() - lostTs) / 3600000 : null;
if (!FORCE && (lostH === null || lostH < 24)) { log('原隧道不可用' + (lostH !== null ? '才 ' + lostH.toFixed(1) + ' 小时' : '（没有失联计时）') + '，不满 24 小时不换；确认现在就换加 --force'); process.exit(3); }
if (!oldIp) log('原隧道不通' + (lostH !== null ? '，已记录失联 ' + lostH.toFixed(1) + ' 小时' : '（没有失联计时记录，可能刚掉）'));

const usedSn = new Set(), usedIp = new Set();
for (const r of allLedgerRows) {
  const rowEmail = normEmail(r.email);
  if (rowEmail && rowEmail !== EMAIL) {
    if (r.exit) usedSn.add(String(r.exit));
    if (r.exitIp) usedIp.add(String(r.exitIp));
  }
}
let cands = (items || []).filter((x) => x.status === 'running' && x.device_online === true && x.scanner_entry && x.sn !== acct.exit && !usedSn.has(x.sn));
// V_SN：人工指定一条候选（比如从全量扫描里挑出来的），仍要过全部检查：没被别的账号用过、真连两次一致、运营商和城市一致
const forced = process.env.V_SN || '';
if (forced) {
  const t = items.find((x) => x.sn === forced);
  if (!t || !t.scanner_entry) { log('指定的新隧道 ' + forced + ' 不在列表里'); process.exit(4); }
  if (usedSn.has(forced)) { log('指定的新隧道 ' + forced + ' 已被别的账号用过，不换'); process.exit(4); }
  cands = [t];
}
for (let i = cands.length - 1; i > 0; i -= 1) { const j = Math.floor(Math.random() * (i + 1)); const t = cands[i]; cands[i] = cands[j]; cands[j] = t; }
const ok = [];
for (const t of cands.slice(0, 40)) {
  const a = (await curl(['-s', '--max-time', '12', '-x', t.scanner_entry, 'https://api.ipify.org'])).trim();
  if (!a || usedIp.has(a)) continue;
  const b = (await curl(['-s', '--max-time', '12', '-x', t.scanner_entry, 'https://api.ipify.org'])).trim();
  if (b !== a) continue;
  const meta = await AP.exitMeta(a);
  if (!meta) continue;
  const sameCity = String(meta.city).toLowerCase() === want.city.toLowerCase() && String(meta.country).toLowerCase() === want.country.toLowerCase();
  const sameCountry = String(meta.country).toLowerCase() === want.country.toLowerCase();
  const sameOrg = sameCity && String(meta.org).toLowerCase() === want.org.toLowerCase();
  const tag = sameCity ? ('候选' + (sameOrg ? '(同运营商)' : '(同城不同运营商)')) : (ALLOW_COUNTRY && sameCountry ? '候选(同国家不同城市)' : '不符');
  log('  ' + tag + ' ' + t.sn + ' → ' + a + ' | ' + meta.org + ' / ' + meta.city);
  if (sameCity || (ALLOW_COUNTRY && sameCountry)) { ok.push({ sn: t.sn, ip: a, ...meta, sameOrg, sameCity }); if (ok.length >= 6) break; }
}
if (!ok.length) { log('没有找到可用出口，不换'); process.exit(4); }
ok.sort((a, b) => Number(Boolean(b.sameCity)) - Number(Boolean(a.sameCity)) || Number(Boolean(b.sameOrg)) - Number(Boolean(a.sameOrg)));
if (!APPLY) { log('以上为候选（未改账本）。确认换就加 --apply，会取第一条（同运营商优先）'); process.exit(0); }
const pick = ok[0];
const nowIso = new Date().toISOString();
const rebindNote = '原隧道失联' + (lostH !== null ? ' ' + lostH.toFixed(1) + ' 小时' : '') + (pick.sameCity ? '，人工决定换同城市出口（同运营商优先）' : '，人工决定换同国家出口');
fs.appendFileSync(LEDGER, JSON.stringify({ ts: nowIso, email: EMAIL, event: 'exit-rebind', exit: pick.sn, exitIp: pick.ip, exitOrg: pick.org, exitCity: pick.city, exitRegion: pick.region, exitCountry: pick.country, prevExit: acct.exit, prevIp: acct.exitIp, prevOrg: want.org, prevCity: want.city, note: rebindNote }) + '\n', { mode: 0o600 });
// 同步最新 Antigravity token 的 exit，后续验证/OAuth 才能按新隧道打开。
try {
  if (fs.existsSync(TOKENS_FILE)) {
    const lines = fs.readFileSync(TOKENS_FILE, 'utf8').split(/\r?\n/);
    let lastIdx = -1;
    for (let i = 0; i < lines.length; i += 1) {
      try { const j = JSON.parse(lines[i]); if (j && normEmail(j.email) === EMAIL) lastIdx = i; } catch { /* skip */ }
    }
    if (lastIdx >= 0) {
      const j = JSON.parse(lines[lastIdx]);
      j.exit = pick.sn;
      lines[lastIdx] = JSON.stringify(j);
      fs.writeFileSync(TOKENS_FILE, lines.join('\n'), { mode: 0o600 });
      log('已同步最新 Antigravity token 的 exit → ' + pick.sn);
    }
  }
} catch (e) { log('同步 Antigravity token exit 失败: ' + String((e && e.message) || e).slice(0, 120)); }
// 同步 Account Vault 出口字段，避免验证脚本仍读取旧隧道。
if (isVaultServerMode()) {
  try {
    const res = await pushOrEnqueueIngest({
      email: EMAIL,
      acctId: AP.profileIdForAccount(EMAIL),
      accountPatch: {
        exitSn: pick.sn,
        exitIp: pick.ip || undefined,
        exitOrg: pick.org || undefined,
        exitCity: pick.city || undefined,
        exitCountry: pick.country || undefined,
        tunnelLost: false,
      },
      events: [{
        ts: nowIso,
        eventType: 'exit-rebind',
        actor: 'rebind-exit',
        payload: {
          exit: pick.sn,
          exitIp: pick.ip,
          exitOrg: pick.org,
          exitCity: pick.city,
          exitRegion: pick.region,
          exitCountry: pick.country,
          prevExit: acct.exit,
          prevIp: acct.exitIp,
          prevOrg: want.org,
          prevCity: want.city,
          note: rebindNote,
        },
      }],
    }, { log });
    if (res && res.pushed) log('已同步 Account Vault 出口 → ' + pick.sn);
    else log('Account Vault 出口同步未立即落盘（状态: ' + JSON.stringify({ pushed: Boolean(res?.pushed), queued: Boolean(res?.queued), error: res?.error || null }) + '）');
  } catch (e) { log('同步 Account Vault 出口失败: ' + String((e && e.message) || e).slice(0, 140)); }
}
let lostChanged = false;
for (const k of Object.keys(lost)) {
  if (normEmail(k) === EMAIL) {
    delete lost[k];
    lostChanged = true;
  }
}
if (lostChanged) {
  try { fs.writeFileSync(LOST_FILE, JSON.stringify(lost, null, 1), { mode: 0o600 }); } catch { /* ignore */ }
}
log('已换：' + acct.exit + ' / ' + acct.exitIp + ' → ' + pick.sn + ' / ' + pick.ip + '（' + pick.org + ' / ' + pick.city + '），账本已记 exit-rebind');
