#!/usr/bin/env node
// Find N unused VN exit tunnels for concurrent batch_sms workers.
// Runs on tp5; outputs only SN/IP/country/org, never scanner_entry secrets.
import fs from 'node:fs';
import { spawn } from 'node:child_process';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18081';
const LEDGER = process.env.QR_LEDGER || (ROOT + '/farm/state/accounts-qr.jsonl');
const WANT = Number(process.env.EXIT_COUNT || 4);
const SCAN = Number(process.env.EXIT_SCAN || 60);
const PROBE_PORT = Number(process.env.EXIT_PROBE_PORT || 19099);
const REQUIRE_ASN = (process.env.EXIT_ASN || '').toUpperCase().split(',').map(s => s.trim()).filter(Boolean);
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

function curlText(args, timeout = 20000) {
  return new Promise((resolve) => {
    const p = spawn('curl', args, { stdio: ['ignore', 'pipe', 'ignore'] });
    let out = '';
    const timer = setTimeout(() => { try { p.kill('SIGKILL'); } catch {} resolve(''); }, timeout);
    p.stdout.on('data', d => { out += d; });
    p.on('exit', () => { clearTimeout(timer); resolve(out); });
  });
}
async function edgeJson(pathname) {
  const raw = await curlText(['-s', '--max-time', '30', EDGE + pathname], 35000);
  return JSON.parse(raw);
}
const usedIps = new Set();
try {
  for (const line of fs.readFileSync(LEDGER, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    try { const j = JSON.parse(line); if (j.exitIp) usedIps.add(String(j.exitIp).trim()); } catch {}
  }
} catch {}
const skipSns = new Set((process.env.SKIP_SNS || '').split(',').map(s => s.trim()).filter(Boolean));
const all = await edgeJson('/api/v1/frontend/tunnels?limit=400');
const candidates = (all.items || []).filter(t => t.status === 'running' && t.device_online && t.scanner_entry && !skipSns.has(t.sn));
console.log('# candidates=' + candidates.length + ' scan=' + Math.min(SCAN, candidates.length) + ' want=' + WANT);
const found = [];
for (const t of candidates.slice(0, SCAN)) {
  if (found.length >= WANT) break;
  const pid = spawn('node', [ROOT + '/ops/scripts/http2socks.mjs', '--upstream', t.scanner_entry, '--port', String(PROBE_PORT)], { stdio: 'ignore' });
  let info = null;
  try {
    await sleep(4000);
    const raw = await curlText(['-s', '--max-time', '12', '-x', 'http://127.0.0.1:' + PROBE_PORT, 'https://ipinfo.io/json'], 15000);
    if (raw) { try { info = JSON.parse(raw); } catch {} }
  } finally {
    try { pid.kill('SIGTERM'); } catch {}
    await sleep(300);
  }
  if (!info || !info.ip) continue;
  const ip = String(info.ip).trim();
  if (usedIps.has(ip) || found.some(f => f.ip === ip)) continue;
  const country = String(info.country || '').toUpperCase();
  if (country !== 'VN') continue;
  const asn = String(info.org || '').toUpperCase().match(/AS\d+/)?.[0] || '';
  if (REQUIRE_ASN.length && !REQUIRE_ASN.includes(asn)) continue;
  found.push({ sn: t.sn, ip, country, asn, org: info.org || '' });
  console.log(JSON.stringify(found[found.length - 1]));
}
if (found.length < WANT) {
  console.error('# only found ' + found.length + '/' + WANT);
  process.exit(1);
}
