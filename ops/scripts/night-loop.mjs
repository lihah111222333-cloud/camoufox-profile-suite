#!/usr/bin/env node
// Overnight continuous signup -> Gmail -> Antigravity RT -> validation supervisor.
// Runs 5 independent pipelines until NIGHT_END_AT (default 2026-12-17 07:30 +08:00).
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const END_AT = process.env.NIGHT_END_AT || '2026-12-17T07:30:00+08:00';
const END_TS = Date.parse(END_AT);
const STAMP = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
const LOGDIR = process.env.NIGHT_LOG_DIR || '/tmp/cfx-night-' + STAMP;
fs.mkdirSync(LOGDIR, { recursive: true, mode: 0o700 });
const STATE_FILE = path.join(LOGDIR, 'summary.json');
const LOG = path.join(LOGDIR, 'supervisor.log');
const SLOTS = Math.max(1, Number(process.env.NIGHT_SLOTS || 3) || 3);
const stats = { start: new Date().toISOString(), endAt: END_AT, slots: SLOTS, batches: 0, gmailOk: 0, rtOk: 0, ready: 0, failures: 0, accounts: [] };
function log(...a) { const line = new Date().toISOString() + ' ' + a.join(' '); try { fs.appendFileSync(LOG, line + '\n', { mode: 0o600 }); } catch {} console.log(line); }
function save() { try { fs.writeFileSync(STATE_FILE, JSON.stringify(stats, null, 2), { mode: 0o600 }); } catch {} }
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
function readJsonl(f) { try { return fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean); } catch { return []; } }
const LEDGER = path.join(ROOT, 'farm/state/accounts-qr.jsonl');
const TOKENS = path.join(ROOT, 'farm/state/antigravity-tokens.jsonl');
function latestToken(email) { const rows = readJsonl(TOKENS).filter((x) => String(x.email || '').toLowerCase() === email.toLowerCase()); return rows[rows.length - 1] || null; }
function finalGmailOk(email) { const rows = readJsonl(LEDGER).filter((x) => String(x.email || '').toLowerCase() === email.toLowerCase() && x.stage === 'final'); return rows.length > 0 && rows[rows.length - 1].gmailOk === true; }
function runNode(script, args, env, logFile) {
  return new Promise((resolve) => {
    let fd; try { fd = fs.openSync(logFile, 'a', 0o600); } catch { fd = 'ignore'; }
    const p = spawn(process.execPath, [path.join(ROOT, script), ...args], { cwd: ROOT, env: { ...process.env, ...env }, stdio: ['ignore', fd, fd] });
    p.on('error', (e) => { try { if (typeof fd === 'number') fs.closeSync(fd); } catch {} resolve(1); });
    p.on('close', (code) => { try { if (typeof fd === 'number') fs.closeSync(fd); } catch {} resolve(code ?? 1); });
  });
}
let tunnelLock = false;
async function ensureTunnels(slot) {
  if (tunnelLock) return;
  tunnelLock = true;
  try {
    const list = await (await fetch(EDGE + '/api/v1/frontend/tunnels?limit=400')).json();
    const active = (list.items || []).filter((x) => x.status === 'running' && x.device_online && x.scanner_entry);
    if (active.length >= 50) return;
    log('slot' + slot + ' 活跃隧道仅 ' + active.length + ' 条，准备新建 VN 隧道');
    const cand = await (await fetch(EDGE + '/api/v1/frontend/tunnels/device-candidates?limit=80&online=1&exclude_has_tunnel=1')).json();
    const sns = (cand.items || []).filter((x) => x.online && String(x.country_code || '').toUpperCase() === 'VN').slice(0, 3).map((x) => x.sn);
    if (!sns.length) { log('没有可用 VN 设备候选'); return; }
    const out = await (await fetch(EDGE + '/api/v1/frontend/tunnels/batch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ sns }) })).json();
    log('新建隧道 created=' + (out.created || 0) + ' exists=' + (out.exists || 0) + ' failed=' + (out.failed || 0));
  } catch (e) { log('开隧道异常 ' + String(e.message || e)); }
  finally { tunnelLock = false; }
}
async function postProcess(email, slot, label) {
  log('slot' + slot + ' RT 开始 ' + label);
  const rtLog = path.join(LOGDIR, label + '-rt.log');
  let rt = null;
  for (let i = 1; i <= 2; i += 1) {
    await runNode('ops/scripts/antigravity-rt.mjs', [], { V_EMAIL: email }, rtLog);
    rt = latestToken(email);
    if (rt && rt.refresh_token) break;
    await sleep(15000);
  }
  if (!rt || !rt.refresh_token) { log('slot' + slot + ' RT 失败 ' + label); stats.failures += 1; save(); return; }
  stats.rtOk += 1; save();
  if (rt.eligibility === 'ready') { stats.ready += 1; log('slot' + slot + ' 直接 ready ' + label); stats.accounts.push({ email, label, state: 'ready', at: new Date().toISOString() }); save(); return; }
  let ready = false;
  for (let a = 1; a <= 4 && Date.now() < END_TS; a += 1) {
    const vlog = path.join(LOGDIR, label + '-validate-' + a + '.log');
    log('slot' + slot + ' QR 验证 ' + label + ' attempt ' + a);
    await runNode('ops/scripts/antigravity-validate-qr.mjs', [], { V_EMAIL: email, SEND_CONFIRM_MS: process.env.SEND_CONFIRM_MS || '240000' }, vlog);
    const tok = latestToken(email);
    if (tok && tok.eligibility === 'ready') { ready = true; break; }
    let txt = ''; try { txt = fs.readFileSync(vlog, 'utf8'); } catch {}
    if (txt.includes('账号出口不可用') && a <= 2) {
      log('slot' + slot + ' ' + label + ' 出口离线，尝试同城换隧道');
      await runNode('ops/scripts/rebind-exit.mjs', ['--apply', '--force'], { V_EMAIL: email }, path.join(LOGDIR, label + '-rebind-' + a + '.log'));
      stats.accounts.push({ email, label, state: 'rebind-after-exit-offline', at: new Date().toISOString() }); save();
    }
    await sleep(15000);
  }
  if (ready) { stats.ready += 1; stats.accounts.push({ email, label, state: 'ready', at: new Date().toISOString() }); log('slot' + slot + ' READY ' + label); }
  else { stats.failures += 1; stats.accounts.push({ email, label, state: 'validation-failed', at: new Date().toISOString() }); log('slot' + slot + ' 验证失败 ' + label); }
  save();
}
async function slotLoop(slot) {
  const proxyPort = 19020 + slot * 2;
  const probePort = 19120 + slot * 2;
  let n = 0;
  while (Date.now() < END_TS) {
    n += 1; stats.batches += 1; save();
    const label = 's' + slot + '-b' + n;
    const blog = path.join(LOGDIR, label + '.log');
    log('slot' + slot + ' batch start ' + label);
    const code = await runNode('ops/scripts/batch_sms.mjs', [], {
      BATCH_N: '1',
      ...(process.env.BATCH_B_HEADLESS !== undefined ? { BATCH_B_HEADLESS: process.env.BATCH_B_HEADLESS } : {}),
      RECEIVE_UPLEVEL: '1',
      BATCH_PROXY_PORT: String(proxyPort), BATCH_PROBE_PORT: String(probePort),
      SIGNUP_BATCH_ID: label
    }, blog);
    let text = ''; try { text = fs.readFileSync(blog, 'utf8'); } catch {}
    const m = text.match(/[A-Za-z0-9._%+-]+@gmail\.com/);
    const email = m ? m[0] : '';
    log('slot' + slot + ' batch end ' + label + ' code=' + code + ' email=' + (email || 'none'));
    if (email && finalGmailOk(email)) {
      stats.gmailOk += 1; save();
      await postProcess(email, slot, label);
    } else {
      stats.failures += 1; save();
      if (code === 2 || /没有可用出口/.test(text)) await ensureTunnels(slot);
    }
    await sleep(5000);
  }
  log('slot' + slot + ' reached deadline');
}
if (!Number.isFinite(END_TS) || Date.now() >= END_TS) { log('END_AT invalid or already passed: ' + END_AT); process.exit(2); }
log('supervisor start; end=' + END_AT + ' dir=' + LOGDIR);
save();
await Promise.all(Array.from({ length: SLOTS }, (_, i) => slotLoop(i)));
stats.finished = new Date().toISOString(); save();
log('supervisor finished');
