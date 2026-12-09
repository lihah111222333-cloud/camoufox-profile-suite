#!/usr/bin/env node
// edge-mac.mjs —— 在 macOS 上直接使用后台隧道接口的 CLI 包装。
//
// 背景：仓库里的 client/（phone-edge_*.deb）是 Linux 客户端，里面的 netd 是
//   「端口敲门 + mTLS」隧道客户端，作用是把 127.0.0.1:18080 接到边缘 :8443。
//   它存在的意义是让任意一台陌生机器能安全访问后台，所以必须带敲门口令和客户端证书。
//   但如果我们本来就能 SSH 到跑 phone-api 的那台机器，敲门/mTLS 这层就是多余的：
//   一条 SSH 本地转发就能拿到同一个 HTTP 接口；调用方 edge-cli.mjs 本来就是纯 Node，
//   跨平台，不需要任何 Linux 二进制。
//
// 用法：
//   node ops/scripts/edge-mac.mjs status
//   node ops/scripts/edge-mac.mjs tunnels 20
//   node ops/scripts/edge-mac.mjs new --country VN --count 1
//
// 环境变量：
//   PHONE_EDGE_SSH_HOST   必填，phone-api 所在主机（如 13.251.73.125）
//   PHONE_EDGE_SSH_USER   默认 ubuntu
//   PHONE_EDGE_SSH_KEY    默认 ~/.ssh/central-2.pem
//   PHONE_EDGE_SSH_REMOTE 默认 127.0.0.1:18090
//   PHONE_EDGE_LOCAL_PORT 默认 18390
//   EDGE_USERNAME / EDGE_PASSWORD / PHONE_SHELL_KEY 原样透传给 edge-cli

import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import os from 'node:os';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, 'edge-cli.mjs');

const host = process.env.PHONE_EDGE_SSH_HOST || '';
const user = process.env.PHONE_EDGE_SSH_USER || 'ubuntu';
const key = process.env.PHONE_EDGE_SSH_KEY || path.join(os.homedir(), '.ssh/central-2.pem');
const remote = process.env.PHONE_EDGE_SSH_REMOTE || '127.0.0.1:18090';
const localPort = Number(process.env.PHONE_EDGE_LOCAL_PORT || 18390);
const passArgs = process.argv.slice(2);

if (!host) {
    console.error('缺少 PHONE_EDGE_SSH_HOST（phone-api 所在主机，如 13.251.73.125）');
    process.exit(2);
}

const forward = [
    '-N',
    '-i', key,
    '-o', 'BatchMode=yes',
    '-o', 'StrictHostKeyChecking=no',
    '-o', 'ExitOnForwardFailure=yes',
    '-o', 'ServerAliveInterval=30',
    '-L', localPort + ':' + remote,
    user + '@' + host,
];

const base = 'http://127.0.0.1:' + localPort;
const ssh = spawn('ssh', forward, { stdio: ['ignore', 'ignore', 'pipe'] });
let sshErr = '';
ssh.stderr.on('data', (d) => { sshErr += String(d).slice(0, 200); });

const cleanup = () => { try { ssh.kill('SIGTERM'); } catch { /* 已退出 */ } };
process.on('exit', cleanup);
process.on('SIGINT', () => { cleanup(); process.exit(130); });
process.on('SIGTERM', () => { cleanup(); process.exit(143); });

async function waitHealthy() {
    const deadline = Date.now() + 12000;
    while (Date.now() < deadline) {
        try {
            const r = await fetch(base + '/healthz', { signal: AbortSignal.timeout(1500) });
            if (r.ok) return true;
        } catch { /* 转发还没就绪 */ }
        await new Promise((r) => setTimeout(r, 300));
    }
    return false;
}

if (!(await waitHealthy())) {
    console.error('SSH 转发没起来或 ' + base + '/healthz 不通；远端 ' + remote + ' 是否在听？' + (sshErr ? ' ssh: ' + sshErr.trim() : ''));
    cleanup();
    process.exit(4);
}

const child = spawn(process.execPath, [CLI, ...passArgs], {
    stdio: 'inherit',
    env: { ...process.env, PHONE_EDGE_BASE: base },
});
child.on('exit', (c) => { cleanup(); process.exit(c ?? 0); });
