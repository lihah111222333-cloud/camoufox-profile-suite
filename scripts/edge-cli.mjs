#!/usr/bin/env node
// phone-edge 快速运维 CLI（与 desktop/edge-client.mjs 共用同一套实现）。
//
//   node scripts/edge-cli.mjs status
//   node scripts/edge-cli.mjs login
//   node scripts/edge-cli.mjs tunnels [limit]
//   node scripts/edge-cli.mjs egress
//   node scripts/edge-cli.mjs register-ip
//   node scripts/edge-cli.mjs sms-tasks --phone +201146404150
//   node scripts/edge-cli.mjs sms-code  --phone +201146404150
//
// 凭据来源：环境变量（EDGE_USERNAME / EDGE_PASSWORD / PHONE_SHELL_KEY）或 /etc/phone-edge/phone-edge.env。

import fs from 'node:fs';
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
    console.error(`[edge-cli] ${err?.code || 'error'}: ${String(err?.message || err).split('\n')[0]}`);
    process.exit(1);
}
