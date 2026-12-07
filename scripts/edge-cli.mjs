#!/usr/bin/env node
// phone-edge 快速运维 CLI（与 desktop/edge-client.mjs 共用同一套实现）。
//
//   node scripts/edge-cli.mjs status
//   node scripts/edge-cli.mjs login
//   node scripts/edge-cli.mjs tunnels [limit]
//   node scripts/edge-cli.mjs candidates [limit]     # device-candidates 挑在线设备
//   node scripts/edge-cli.mjs new --country VN [--count 1]   # 建隧道并等到 running
//   node scripts/edge-cli.mjs proxy --sn SN [--verify]       # 输出 scanner_entry
//   node scripts/edge-cli.mjs egress
//   node scripts/edge-cli.mjs register-ip
//   node scripts/edge-cli.mjs sms-tasks --phone +201146404150
//   node scripts/edge-cli.mjs sms-code  --phone +201146404150
//
// 凭据来源：环境变量（EDGE_USERNAME / EDGE_PASSWORD / PHONE_SHELL_KEY）或 /etc/phone-edge/phone-edge.env。

import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createEdgeClient, extractVerificationCode, normalizeTunnelEgress } from '../desktop/edge-client.mjs';

function loadEnvFile(filePath) {
    const out = {};
    try {
        for (const line of fs.readFileSync(filePath, 'utf8').split('\n')) {
            const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/.exec(line);
            if (m) out[m[1]] = m[2];
        }
    } catch {}
    return out;
}

const env = { ...loadEnvFile(process.env.PHONE_EDGE_ENV_FILE || '/etc/phone-edge/phone-edge.env'), ...process.env };
const client = createEdgeClient({
    baseUrl: env.PHONE_EDGE_BASE || undefined,
    username: env.EDGE_USERNAME || '',
    password: env.EDGE_PASSWORD || '',
    shellKey: env.PHONE_SHELL_KEY || ''
});

/** 经 socks5h 隧道真实取一次 ipinfo，确认设备是否承载流量（running ≠ 可用） */
function verifyTunnelEgress(scannerEntry, timeoutSec = 20) {
    if (!scannerEntry || typeof scannerEntry !== 'string') return { ok: false, error: 'no scanner_entry' };
    const proxy = scannerEntry.replace(/^socks5h:\/\//i, 'socks5h://');
    try {
        const out = execFileSync('curl', ['-s', '-m', String(timeoutSec), '-x', proxy, 'https://ipinfo.io/json'], {
            encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']
        });
        const j = JSON.parse(out);
        return { ok: Boolean(j && j.ip), ip: j.ip, country: String(j.country || '').toUpperCase(), org: j.org };
    } catch (err) {
        return { ok: false, error: String(err?.message || err).split('\n')[0].slice(0, 80) };
    }
}

function arg(name, fallback = undefined) {
    const index = process.argv.indexOf(`--${name}`);
    return index === -1 ? fallback : process.argv[index + 1];
}

const command = process.argv[2] || 'status';

try {
    switch (command) {
        case 'status': {
            const health = await client.health();
            console.log(JSON.stringify({ baseUrl: client.baseUrl, health }, null, 2));
            if (health.ok) console.log(JSON.stringify(await client.me(), null, 2));
            break;
        }
        case 'login': {
            const session = await client.login();
            console.log(JSON.stringify({ expiresAt: session.expiresAt, user: session.user, tokenFile: client.tokenFile }, null, 2));
            break;
        }
        case 'tunnels': {
            const list = await client.tunnels({ limit: Number(process.argv[3]) || 20 });
            console.log(JSON.stringify({ total: list.total, items: list.items }, null, 2));
            break;
        }
        case 'candidates': {
            const list = await client.deviceCandidates({ limit: Number(process.argv[3]) || 20, online: 1 });
            console.log(JSON.stringify({ total: list.total, items: list.items }, null, 2));
            break;
        }
        case 'new': {
            const country = String(arg('country', 'VN')).toUpperCase();
            const count = Number(arg('count', 1));
            const cand = await client.deviceCandidates({ limit: 60, online: 1, exclude_has_tunnel: 1, exclude_precious: 0 });
            const sns = cand.items
                .filter((item) => String(item.country_code || '').toUpperCase() === country && item.online)
                .slice(0, count)
                .map((item) => item.sn)
                .filter(Boolean);
            if (!sns.length) {
                console.error(`没有 ${country} 的在线候选设备`);
                process.exit(2);
            }
            const res = await client.createTunnels(sns);
            console.error(JSON.stringify({ created: res?.created, exists: res?.exists, failed: res?.failed, warnings: res?.warnings }, null, 2));
            for (const sn of sns) {
                const entry = await client.waitTunnelRunning(sn);
                // 2026-12-07 实测：waitTunnelRunning 返回 running 但设备不承载流量（零会话），
                // 必须经隧道实际拉一次数据才算可用。这里用 curl 走 socks5h 取 ipinfo。
                const probe = verifyTunnelEgress(entry || '');
                console.log(JSON.stringify({
                    sn,
                    running: Boolean(entry),
                    scanner_entry: entry,
                    verified: probe.ok,
                    exitIp: probe.ip || null,
                    exitCountry: probe.country || null,
                    countryMatch: probe.country ? probe.country === country : null,
                    probeError: probe.error || null
                }, null, 2));
                if (!probe.ok) {
                    // 哑设备（running 但无流量）不留在池里：删掉并如实报告
                    try {
                        await client.request(`/api/v1/frontend/tunnels/${encodeURIComponent(String(sn))}`, { method: 'DELETE' });
                        console.error(`[dead] ${sn} 无流量，已删除`);
                    } catch (err) {
                        console.error(`[dead] ${sn} 无流量，删除失败：${err?.message}`);
                    }
                }
            }
            break;
        }
        case 'proxy': {
            const sn = arg('sn');
            if (!sn) {
                console.error('缺少 --sn');
                process.exit(2);
            }
            const detail = await client.tunnelDetail(sn);
            const entry = detail?.scanner_entry;
            if (!entry) {
                console.error(`隧道 ${sn} 无 scanner_entry（status=${detail?.status} relay_ok=${detail?.relay_ok}）`);
                process.exit(1);
            }
            console.log(entry);
            break;
        }
        case 'egress': {
            const list = await client.tunnels({ limit: Number(arg('limit', 50)) });
            console.log(JSON.stringify(list.items.map(normalizeTunnelEgress).filter(Boolean), null, 2));
            break;
        }
        case 'register-ip': {
            console.log(JSON.stringify(await client.registerIp(), null, 2));
            break;
        }
        case 'sms-tasks': {
            const list = await client.smsTasks({ phone: arg('phone'), status: arg('status'), limit: Number(arg('limit', 20)) });
            console.log(JSON.stringify({ total: list.total, items: list.items }, null, 2));
            break;
        }
        case 'sms-code': {
            const list = await client.smsMessages({ phone: arg('phone'), task_id: arg('task'), limit: Number(arg('limit', 10)) });
            const items = list.items.map((item) => {
                const text = String(item.text || item.body || item.content || '');
                return { text, code: extractVerificationCode(text), at: item.created_at || item.received_at || null };
            });
            console.log(JSON.stringify({ count: items.length, latest: items[0] || null, items }, null, 2));
            break;
        }
        default:
            console.error(`未知命令: ${command}`);
            process.exit(2);
    }
} catch (err) {
    const extra = [
        err?.code && `[${err.code}]`,
        err?.kind && `kind=${err.kind}`,
        err?.hint && `hint=${err.hint}`,
        err?.retryAfterSec && `retry_after=${err.retryAfterSec}s`
    ]
        .filter(Boolean)
        .join(' ');
    console.error(`[edge-cli] ${extra ? `${extra} ` : ''}${String(err?.message || err).split('\n')[0]}`);
    process.exit(1);
}
