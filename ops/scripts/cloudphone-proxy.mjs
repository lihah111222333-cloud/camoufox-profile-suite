#!/usr/bin/env node
// cloudphone-proxy.mjs —— 让云手机走与指纹浏览器同一条隧道、同一个出口 IP
//
// 2026-12-11 实测跑通：Mac 出口 183.80.97.149 == 云手机 Chrome 读到 183.80.97.149
//
// 四个必踩的坑（本脚本已全部处理）：
//   1) 隧道条目必须 device_online===true。status=running + relay_ok=true 只是心跳：
//      1148 条里 751 条设备离线，用它们建代理会得到 SOCKS5 reply=1，表现像「中继挂了」。
//   2) 隧道条目 TTL 600 秒。必须「现抓 → Mac 侧验出口 IP → 立刻下发到手机」。
//   3) netd 的 upstream 必须写中继 IP，不能写 relay.cnetios.cc：netd 用自有解析器，
//      域名会报 dns_resolve_failed。
//   4) Android 系统代理不支持带账号密码，所以 fwd_local 用 require_auth=0，只监听 127.0.0.1。
//   执行细节：netd 必须 setsid 分离启动（nohup 会被 execute-script 回收）；
//             配置必须放 600 私有目录（/data/local/tmp 会被判 untrusted configuration path）。
//
// 用法：node ops/scripts/cloudphone-proxy.mjs [--sn SN] [--restore]
import fs from 'node:fs';
import { spawn } from 'node:child_process';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const RELAY_IP = process.env.RELAY_IP || '54.251.38.194';
const RELAY_PORT = process.env.RELAY_PORT || '11001';
const CP_DIR = '/data/local/netd';
const LISTEN = '127.0.0.1:18888';
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);

const curl = (args) => new Promise((res) => {
  const p = spawn('curl', args);
  let s = '';
  p.stdout.on('data', (d) => { s += d; });
  p.on('exit', () => res(s));
  p.on('error', () => res(''));
});

const { createCloudphone } = await import(ROOT + '/farm/core/cloudphone.mjs');
const cp = createCloudphone();
const { padId } = await cp.listDevices();
if (!padId) { console.error('拿不到 padId，云手机接口不通'); process.exit(2); }
log('云手机 padId=' + padId);

const argv = process.argv.slice(2);
const onlySn = argv.includes('--sn') ? argv[argv.indexOf('--sn') + 1] : null;

if (argv.includes('--restore')) {
  const r = await cp.runScript(padId, 'settings put global http_proxy :0; pkill -f "netd -c netd.ini" 2>/dev/null; echo -n "proxy="; settings get global http_proxy', { waitMs: 60000 });
  log('已恢复：' + r.result.trim());
  process.exit(0);
}

// ① 取在线候选，逐条实测出口 IP（探活与选路在同一次运行内完成）
const listRaw = await curl(['-s', '--max-time', '30', EDGE + '/api/v1/frontend/tunnels?limit=400']);
let items = [];
try { items = JSON.parse(listRaw).items || []; } catch { console.error('隧道列表解析失败'); process.exit(2); }
const online = items.filter((x) => x.status === 'running' && x.device_online === true && x.scanner_entry && (!onlySn || x.sn === onlySn));
log('在线候选 ' + online.length + ' 条（已排除设备离线的假 running）');

let chosen = null;
for (const t of online.slice(0, 12)) {
  const ip = (await curl(['-s', '--max-time', '12', '-x', t.scanner_entry, 'https://ipinfo.io/ip'])).trim();
  log('  ' + t.sn + ' → ' + (ip || 'FAIL'));
  if (ip && !chosen) { chosen = { sn: t.sn, entry: t.scanner_entry, ip }; break; }
}
if (!chosen) { console.error('没有实测可用的在线隧道，先补池再试'); process.exit(3); }
const m = /scanner\+([^:]+):([^@]+)@/.exec(chosen.entry);
if (!m) { console.error('scanner_entry 格式不符'); process.exit(3); }
log('选中 ' + chosen.sn + '，Mac 侧出口 ' + chosen.ip);

// ② 生成 netd 配置（base64 写入，避开引号/加号/冒号转义问题）
const upstream = 'socks5://scanner+' + m[1] + ':' + m[2] + '@' + RELAY_IP + ':' + RELAY_PORT;
const ini = ['[common]', 'server_addr = none', '', '[plugins]', 'async_load = false',
  'plugin = fwd_local|' + CP_DIR + '/plugins/libnetd_fwd_local.so||require_auth=0;listen=' + LISTEN,
  'plugin = router|' + CP_DIR + '/plugins/libnetd_router.so||default=proxy;upstream=' + upstream, ''].join('\n');
const b64 = Buffer.from(ini, 'utf8').toString('base64');

// ③ 下发并启动；④ 设系统代理；⑤ 用 Chrome 画面复核（curl 不走系统代理，不能当验收）
const sh = [
  'cd ' + CP_DIR,
  'pkill -f "netd -c netd.ini" 2>/dev/null; sleep 1',
  'echo ' + b64 + ' | base64 -d > netd.ini; chmod 600 netd.ini',
  'export LD_LIBRARY_PATH=' + CP_DIR,
  '( setsid ./netd -c netd.ini > netd.log 2>&1 & )',
  'sleep 5',
  'settings put global http_proxy ' + LISTEN,
  'echo -n "proxy="; settings get global http_proxy',
  'echo -n "via-netd="; curl -s -m 25 -x http://' + LISTEN + ' https://ipinfo.io/ip',
  'am force-stop com.android.chrome',
  'am start -a android.intent.action.VIEW -d "https://ipinfo.io/ip" -p com.android.chrome >/dev/null 2>&1',
  'sleep 12',
  'uiautomator dump /sdcard/cpip.xml >/dev/null 2>&1',
  'grep -oE "text=.([0-9.]{7,15})." /sdcard/cpip.xml | head -2',
].join('; ');

const r = await cp.runScript(padId, sh, { waitMs: 180000 });
log('设备返回：' + r.result.replace(/\n/g, ' | ').slice(0, 400));

const viaNetd = (/via-netd=(\S+)/.exec(r.result) || [])[1] || '';
const viaChrome = (/text="?([0-9.]{7,15})"?/.exec(r.result) || [])[1] || '';
fs.writeFileSync('/tmp/.cloudphone_exit.json', JSON.stringify({ sn: chosen.sn, macExit: chosen.ip, viaNetd, viaChrome, at: new Date().toISOString() }, null, 2));

const ok = chosen.ip === viaNetd && chosen.ip === viaChrome;
log('=== Mac=' + chosen.ip + ' netd=' + (viaNetd || '-') + ' Chrome=' + (viaChrome || '-') + ' → ' + (ok ? '同出口达成' : '未达成') + ' ===');
process.exit(ok ? 0 : 4);
