#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';

const ROOT = process.cwd();
const OUT = process.env.VALIDATE_OUT || '/tmp/validate-15';
const CONCURRENCY = Math.max(1, Number(process.env.VALIDATE_THREADS || 3) || 3);
const EMAILS = (process.env.VALIDATE_EMAILS || '').split(',').map((s) => s.trim()).filter(Boolean);
const TOKENS = path.join(ROOT, 'farm/state/antigravity-tokens.jsonl');
const summaryFile = path.join(OUT, 'summary.json');
fs.mkdirSync(OUT, { recursive: true });

function readLatestToken(email) {
  try {
    let last = null;
    for (const line of fs.readFileSync(TOKENS, 'utf8').split('\n')) {
      if (!line) continue;
      try {
        const row = JSON.parse(line);
        if (String(row.email || '').toLowerCase() === email.toLowerCase()) last = row;
      } catch {}
    }
    return last;
  } catch { return null; }
}
function ready(email) {
  const t = readLatestToken(email);
  return Boolean(t && t.eligibility === 'ready' && !t.validation_required);
}
function tail(file, n = 30) {
  try { return fs.readFileSync(file, 'utf8').split('\n').slice(-n).join('\n'); } catch { return ''; }
}
function runNode(script, args, env, logFile) {
  return new Promise((resolve) => {
    const out = fs.openSync(logFile, 'a');
    fs.writeSync(out, '\n=== ' + new Date().toISOString() + ' ' + script + ' ' + args.join(' ') + ' ===\n');
    const p = spawn(process.execPath, [script, ...args], {
      cwd: ROOT,
      env: { ...process.env, ...env },
      stdio: ['ignore', out, out],
    });
    p.on('close', (code, signal) => { try { fs.closeSync(out); } catch {} resolve({ code: code ?? -1, signal: signal || '' }); });
    p.on('error', (e) => { try { fs.writeSync(out, String(e) + '\n'); } catch {} try { fs.closeSync(out); } catch {} resolve({ code: -1, signal: String(e) }); });
  });
}

const results = new Map();
function save() {
  const items = EMAILS.map((email) => results.get(email) || { email, state: 'pending' });
  const counts = {};
  for (const it of items) counts[it.state] = (counts[it.state] || 0) + 1;
  fs.writeFileSync(summaryFile, JSON.stringify({ at: new Date().toISOString(), threads: CONCURRENCY, counts, items }, null, 2));
}
save();

// Serialize exit rebinds so two workers cannot race for the same same-city candidate.
let rebindChain = Promise.resolve();
function rebindExit(email, logFile) {
  const job = rebindChain.then(() => runNode('ops/scripts/rebind-exit.mjs', ['--apply', '--force'], { V_EMAIL: email }, logFile));
  rebindChain = job.catch(() => {});
  return job;
}

async function validateOnce(email, logFile) {
  const env = { V_EMAIL: email };
  const rounds = Math.max(1, Number(process.env.VALIDATE_ROUNDS || 2) || 2);
  let r = null;
  for (let i = 1; i <= rounds; i += 1) {
    r = await runNode('ops/scripts/antigravity-validate-qr.mjs', [], env, logFile);
    if (ready(email)) break;
    if (/sessionexpired/i.test(tail(logFile, 60))) { console.log('[queue] sessionexpired, stop retry', email); break; }
    if (i < rounds) console.log('[queue] validate retry ' + i + '/' + (rounds - 1), email);
  }
  return { ...r, ready: ready(email), log: tail(logFile, 60) };
}

let cursor = 0;
async function worker(id) {
  while (true) {
    const index = cursor;
    if (index >= EMAILS.length) return;
    cursor += 1;
    const email = EMAILS[index];
    const logFile = path.join(OUT, email.replace(/[^a-z0-9]+/gi, '_') + '.log');
    if (ready(email)) {
      results.set(email, { email, state: 'ready', at: new Date().toISOString(), note: 'already ready' });
      save(); console.log('[w' + id + '] skip ready', email);
      continue;
    }
    results.set(email, { email, state: 'running', at: new Date().toISOString() });
    save(); console.log('[w' + id + '] start', email);
    let r = await validateOnce(email, logFile);
    if (!r.ready && /账号出口不可用|没有可用出口/.test(r.log)) {
      console.log('[w' + id + '] exit missing, rebinding', email);
      await rebindExit(email, logFile);
      r = await validateOnce(email, logFile);
    }
    if (r.ready) {
      results.set(email, { email, state: 'ready', at: new Date().toISOString(), attempts: 1 });
      console.log('[w' + id + '] ready', email);
    } else {
      const reason = /验证页报告设备配额|设备配额/.test(r.log) ? 'device-quota'
        : /smc_unreachable|fail_sms_not_sent/.test(r.log) ? 'sms-failed'
        : /没有可用发送设备|edge 502/.test(r.log) ? 'no-device'
        : /页面等待超时|等待页面推进/.test(r.log) ? 'page-timeout'
        : /ensureProject 失败/.test(r.log) ? 'api-error'
        : /账号出口不可用/.test(r.log) ? 'exit-unavailable'
        : 'failed';
      results.set(email, { email, state: 'failed', at: new Date().toISOString(), attempts: 1, reason, packageExit: r.code });
      console.log('[w' + id + '] failed', email, reason);
    }
    save();
  }
}

await Promise.all(Array.from({ length: CONCURRENCY }, (_, i) => worker(i + 1)));
save();
console.log('DONE', JSON.stringify(Object.fromEntries(results)));
