#!/usr/bin/env node
// pick-viettel-exit.mjs —— 按「出口国家/ASN」挑隧道，杜绝静默选到坏段
//
// 背景（2026-12-10 实测，单变量对照）：
//   同一台 iPhone X / iOS 16.7.2 / YouTube 21.33.6、同一浏览器指纹、同一入口，
//   只换出口：
//     菲律宾 Globe 138.84.150.136  → 要 SMS
//     越南 Viettel 171.248.169.202 → 免短信直接通过
//   也就是说出口 ASN 是「是否触发短信」的决定变量之一。
//   而当天有一次因为随手选了非 Viettel 的出口，白烧一轮 token 与操作。
//   所以把「只选 Viettel、且排除已用过的 IP」固化成脚本，不靠人记。
//
// 用法：
//   node ops/scripts/pick-viettel-exit.mjs                # 输出 export 行，供 source
//   node ops/scripts/pick-viettel-exit.mjs --json         # 输出 JSON
//   node ops/scripts/pick-viettel-exit.mjs --allow-asn AS7552,AS131425
//
// 依赖：本地 18082 转发到 phone-edge（ssh -N -L 18082:127.0.0.1:18081 root@tp5）

import fs from 'node:fs';

const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18082';
const LEDGER = process.env.QR_LEDGER || 'farm/state/accounts-qr.jsonl';
const DEFAULT_ASN = ['AS7552'];            // Viettel Group —— 已实测可用段
const REQUIRED_COUNTRY = 'VN';

const argv = process.argv.slice(2);
const jsonOut = argv.includes('--json');
const allowIdx = argv.indexOf('--allow-asn');
const allowAsn = allowIdx >= 0 && argv[allowIdx + 1]
    ? argv[allowIdx + 1].toUpperCase().split(',').map((s) => s.trim()).filter(Boolean)
    : DEFAULT_ASN;
const limitIdx = argv.indexOf('--scan');
const scanLimit = limitIdx >= 0 ? Number(argv[limitIdx + 1]) || 25 : 25;

function usedIps() {
    const used = new Set();
    try {
        for (const line of fs.readFileSync(LEDGER, 'utf8').split('\n')) {
            if (!line.trim()) continue;
            try { const j = JSON.parse(line); if (j.exitIp) used.add(String(j.exitIp).trim()); } catch { /* 坏行跳过 */ }
        }
    } catch { /* 账本不存在就是空集 */ }
    return used;
}

async function curl(url, attempt = 1) {
    // 用 curl 而不是内置 fetch：实测同一条 URL 用 fetch 会拿到 502、curl 是 200
    // （本地转发/边缘对 HTTP 客户端细节敏感），所以统一走 curl，并对瞬时 502 做退避重试。
    const { execFile } = await import('node:child_process');
    const body = await new Promise((resolve) => {
        execFile('curl', ['-s', '--max-time', '20', '-w', '\n%{http_code}', url], (err, stdout) => resolve(stdout || ''));
    });
    const idx = body.lastIndexOf('\n');
    const payload = idx >= 0 ? body.slice(0, idx) : body;
    const code = idx >= 0 ? body.slice(idx + 1).trim() : '';
    if (code !== '200') {
        if (attempt >= 3) throw new Error('edge 请求失败（重试 ' + attempt + ' 次）: http=' + code + ' ' + url);
        await new Promise((r) => setTimeout(r, attempt * 1500));
        return await curl(url, attempt + 1);
    }
    return payload;
}

async function api(path) {
    const text = await curl(EDGE + path);
    return JSON.parse(text);
}

async function probe(entry, ipOnly = false) {
    const { execFile } = await import('node:child_process');
    return await new Promise((resolve) => {
        const target = ipOnly ? 'https://ipinfo.io/ip' : 'https://ipinfo.io/json';
        execFile('curl', ['-s', '--max-time', '12', '-x', entry, target], (err, stdout) => {
            if (err || !stdout) return resolve(null);
            if (ipOnly) return resolve(stdout.trim());
            try { const j = JSON.parse(stdout); return resolve({ ip: j.ip, org: j.org || '', country: j.country || '' }); } catch { return resolve(null); }
        });
    });
}

const used = usedIps();
const list = await api('/api/v1/frontend/tunnels?limit=200');
const running = (list.items || []).filter((x) => x.status === 'running' && x.scanner_entry);
if (!running.length) { console.error('没有 running 的隧道，先检查 18082 转发与隧道池'); process.exit(2); }

for (const t of running.slice(0, scanLimit)) {
    const ip = await probe(t.scanner_entry, true);
    if (!ip) continue;
    if (used.has(ip)) continue;
    const info = await probe(t.scanner_entry, false);
    if (!info) continue;
    if (info.country !== REQUIRED_COUNTRY) continue;
    const asn = (info.org.match(/^AS\d+/) || [''])[0].toUpperCase();
    if (!allowAsn.includes(asn)) continue;
    const out = { sn: t.sn, ip, org: info.org, asn, country: info.country, entry: t.scanner_entry };
    if (jsonOut) { console.log(JSON.stringify(out, null, 2)); } else {
        console.log('export PROXY_OVERRIDE=' + out.entry);
        console.log('export SN=' + out.sn);
        console.error('# 选中 ' + out.sn + ' ' + out.ip + ' ' + out.org);
    }
    process.exit(0);
}

console.error('扫了 ' + Math.min(scanLimit, running.length) + ' 条，没有符合 国家=' + REQUIRED_COUNTRY + ' 且 ASN in [' + allowAsn.join(',') + '] 且 IP 未用过的出口');
process.exit(3);
