#!/usr/bin/env node
// vm-proxy.mjs —— 维护宿主 8888 上的 http2socks，供 vphone 虚机当系统代理。
//
// 背景：隧道条目有 600 秒租约（TTL）。8888 挂的条目到期后虚机就断网，
// 表现为「vphone 打开 Google 页面只渲染 logo」——容易误判成 token 过期。
//
// ★ 关键设计：续租优先「同一条隧道（同一个 SN）」而不是随便换新隧道。
//   隧道 TTL 只是中继侧的租约，换租约不等于换出口 IP：
//   只要还挂在同一台设备（SN）上，出口 IP 通常不变。
//   随便换 SN 才会真正换 IP —— 那会破坏「虚机与浏览器同出口」这个前提。
//
// 用法：
//   node ops/scripts/vm-proxy.mjs            # 探活；不通则用同一个 SN 续租
//   node ops/scripts/vm-proxy.mjs --check    # 只探活
//   node ops/scripts/vm-proxy.mjs --sn F2XX  # 指定 SN（首次或换设备时）
import fs from 'node:fs';
import { spawn } from 'node:child_process';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const PORT = process.env.VM_PROXY_PORT || '8888';
const STATE = '/tmp/.vm_proxy.json';
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const curl = (args) => new Promise((res) => { const p = spawn('curl', args); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });

const exitIp = async () => (await curl(['-s', '--max-time', '12', '-x', 'http://127.0.0.1:' + PORT, 'https://ipinfo.io/ip'])).trim();

function readState() {
  try { return JSON.parse(fs.readFileSync(STATE, 'utf8')); } catch { return {}; }
}
function writeState(o) { fs.writeFileSync(STATE, JSON.stringify(o, null, 2)); }

const argv = process.argv.slice(2);
const wantSn = argv.includes('--sn') ? argv[argv.indexOf('--sn') + 1] : null;
const st = readState();

// 找出当前 8888 挂的是哪条隧道（SN）：从进程命令行取 upstream，再和隧道列表比对
async function currentUpstream() {
  const ps = await new Promise((res) => { const p = spawn('bash', ['-lc', "ps -Ao command | grep 'http2socks.mjs --upstream' | grep -- '--port '" + PORT + " | grep -v grep | head -1"]); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s.trim())); });
  const m = /--upstream (\S+)/.exec(ps);
  return m ? m[1] : '';
}

const cur = await exitIp();
if (cur) {
  // 探活成功：记录当前 SN 与出口，后续续租就认这个 SN
  if (!st.sn || wantSn) {
    const up = await currentUpstream();
    const l0 = JSON.parse(('' + (await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']))) || '{}');
    const hit0 = (l0.items || []).find((x) => x.scanner_entry === up) || null;
    if (hit0) writeState({ sn: hit0.sn, exitIp: cur, at: new Date().toISOString() });
    if (hit0) { log(PORT + ' 出口正常: ' + cur + '（SN ' + hit0.sn + '）'); process.exit(0); }
    const list = JSON.parse(('' + (await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400']))) || '{}');
    const hit = (list.items || []).find((x) => x.scanner_entry && (wantSn ? x.sn === wantSn : false));
    writeState({ sn: (hit && hit.sn) || st.sn || null, exitIp: cur, at: new Date().toISOString() });
  } else {
    writeState({ ...st, exitIp: cur, at: new Date().toISOString() });
  }
  log(PORT + ' 出口正常: ' + cur + (st.sn ? '（SN ' + st.sn + '）' : ''));
  process.exit(0);
}
if (argv.includes('--check')) { log(PORT + ' 出口不通'); process.exit(3); }

// 不通：优先用同一个 SN 续租
const raw = await curl(['-s', '--max-time', '30', EDGE + '/api/v1/frontend/tunnels?limit=400']);
let items = [];
try { items = JSON.parse(raw).items || []; } catch { log('隧道列表解析失败'); process.exit(2); }
const bySn = new Map(items.map((x) => [x.sn, x]));
const candidates = [];
if (wantSn) candidates.push(wantSn);
if (st.sn && st.sn !== wantSn) candidates.push(st.sn);

let chosen = null;
for (const sn of candidates) {
  const rec = bySn.get(sn);
  if (!rec || rec.device_online !== true) { log('SN ' + sn + ' 不可用（离线或不存在）'); continue; }
  // 先尝试用现有 entry 直接探活
  if (rec.scanner_entry) {
    const ip = (await curl(['-s', '--max-time', '12', '-x', rec.scanner_entry, 'https://ipinfo.io/ip'])).trim();
    if (ip) { chosen = { sn, entry: rec.scanner_entry, ip, renewed: false }; break; }
  }
  // 再尝试续租（同一 SN 重新建隧道，设备不变 → 出口通常不变）
  await curl(['-s', '--max-time', '40', '-X', 'POST', EDGE + '/api/v1/frontend/tunnels/batch', '-H', 'content-type: application/json', '-d', JSON.stringify({ sns: [sn] })]);
  await sleep(8000);
  const list2 = JSON.parse(('' + (await curl(['-s', '--max-time', '20', EDGE + '/api/v1/frontend/tunnels/' + sn]))) || '{}');
  const entry = list2.scanner_entry;
  if (!entry) { log('SN ' + sn + ' 续租后仍无入口'); continue; }
  const ip = (await curl(['-s', '--max-time', '12', '-x', entry, 'https://ipinfo.io/ip'])).trim();
  if (ip) { chosen = { sn, entry, ip, renewed: true }; break; }
}

if (!chosen) {
  log('同一 SN 续租失败，退回到其他在线隧道（注意：出口 IP 会变）');
  for (const t of items.filter((x) => x.status === 'running' && x.device_online === true && x.scanner_entry).slice(0, 12)) {
    const ip = (await curl(['-s', '--max-time', '12', '-x', t.scanner_entry, 'https://ipinfo.io/ip'])).trim();
    if (ip) { chosen = { sn: t.sn, entry: t.scanner_entry, ip, renewed: false, switched: true }; break; }
  }
}
if (!chosen) { log('没有任何可用隧道'); process.exit(3); }

const pids = await new Promise((res) => { const p = spawn('lsof', ['-nP', '-iTCP:' + PORT, '-sTCP:LISTEN', '-t']); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s.trim())); });
for (const pid of pids.split(/\s+/).filter(Boolean)) { try { process.kill(Number(pid), 'SIGTERM'); } catch { /* ignore */ } }
await sleep(2000);
const proc = spawn('node', [ROOT + '/ops/scripts/http2socks.mjs', '--upstream', chosen.entry, '--port', PORT], { stdio: 'ignore', detached: true });
proc.unref();
await sleep(5000);
const now = await exitIp();
const prevIp = st.exitIp || null;
writeState({ sn: chosen.sn, exitIp: now || chosen.ip, prevIp, at: new Date().toISOString() });
log('已挂 ' + chosen.sn + ' → ' + (now || 'FAIL') + (chosen.renewed ? '（同 SN 续租）' : '') + (chosen.switched ? '（换了隧道！IP 可能变化）' : ''));
if (prevIp && now && prevIp !== now) log('⚠ 出口 IP 变了: ' + prevIp + ' → ' + now + '，浏览器侧要跟着换');
process.exit(now ? 0 : 4);
