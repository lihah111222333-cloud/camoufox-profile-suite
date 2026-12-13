#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// One-command idempotent Mac/Linux workstation bootstrap for Account Pool Server Store.
// Checks Node >= 22 + Zstd, runs npm ci & setup:camoufox, validates SSH key (rejects ~/Desktop TCC trap),
// installs com.pojia.edge-fwd (launchd/systemd-user), writes 0600 vault-client.json without shell-history leaks,
// and performs a read-only smoke check against /api/v1/auth/whoami & /api/v1/accounts.

import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import zlib from 'node:zlib';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '../..');

export const EDGE_FWD_LABEL = 'com.pojia.edge-fwd';
export const DEFAULT_EDGE_LOCAL_PORT = 18083;
export const DEFAULT_EDGE_REMOTE_PORT = 18081;
export const DEFAULT_TP5_HOST = '156.240.236.16';

export function checkRuntimePrerequisites() {
    const nodeVersion = process.versions.node;
    const major = Number(String(nodeVersion).split('.')[0] || 0);
    const hasNativeZstd = typeof zlib.zstdCompressSync === 'function' && typeof zlib.createZstdCompress === 'function';

    let zstdBin = false;
    try {
        execFileSync('zstd', ['--version'], { stdio: ['ignore', 'pipe', 'ignore'], timeout: 3000 });
        zstdBin = true;
    } catch {
        zstdBin = false;
    }

    let gitBin = false;
    try {
        execFileSync('git', ['--version'], { stdio: ['ignore', 'pipe', 'ignore'], timeout: 3000 });
        gitBin = true;
    } catch {
        gitBin = false;
    }

    return {
        nodeVersion,
        nodeMajor: major,
        nodeOk: major >= 22,
        nodeRecommended: major >= 24,
        hasNativeZstd,
        zstdBin,
        gitBin,
    };
}

export function validateSshKeyPath(rawKeyPath, { homeDir = os.homedir(), checkExists = true } = {}) {
    if (!rawKeyPath) {
        throw Object.assign(new Error('缺少 SSH 私钥路径'), { code: 'SSH_KEY_MISSING' });
    }
    const expanded = String(rawKeyPath).startsWith('~/')
        ? path.join(homeDir, String(rawKeyPath).slice(2))
        : String(rawKeyPath);
    const resolved = path.resolve(expanded);
    const desktopDir = path.resolve(homeDir, 'Desktop');
    if (resolved === desktopDir || resolved.startsWith(desktopDir + path.sep)) {
        throw Object.assign(
            new Error(`拒绝使用 ~/Desktop 下的 SSH 私钥 (${resolved})：macOS TCC 权限会拦截 launchd 后台读取，请移至 ~/.ssh/`),
            { code: 'SSH_KEY_TCC_DESKTOP_TRAP', path: resolved }
        );
    }
    if (checkExists) {
        if (!fs.existsSync(resolved)) {
            throw Object.assign(new Error(`SSH 私钥不存在: ${resolved}`), { code: 'SSH_KEY_NOT_FOUND', path: resolved });
        }
        const st = fs.statSync(resolved);
        if (!st.isFile()) {
            throw Object.assign(new Error(`SSH 私钥不是普通文件: ${resolved}`), { code: 'SSH_KEY_NOT_FILE', path: resolved });
        }
        const mode = st.mode & 0o777;
        if ((mode & 0o077) !== 0) {
            try {
                fs.chmodSync(resolved, 0o600);
            } catch (err) {
                throw Object.assign(
                    new Error(`SSH 私钥权限过宽 (${mode.toString(8)}) 且自动 chmod 600 失败: ${err.message}`),
                    { code: 'SSH_KEY_BAD_PERMS', path: resolved }
                );
            }
        }
    }
    return resolved;
}

function escapeRegExp(str) {
    return String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function escapeXml(str) {
    return String(str || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&apos;');
}

export function upsertSshConfigBlock(existingContent, {
    alias = 'tp5',
    hostName = DEFAULT_TP5_HOST,
    user = 'root',
    identityFile,
} = {}) {
    const begin = `# BEGIN CAMOUFOX ${alias}`;
    const end = `# END CAMOUFOX ${alias}`;
    const block = [
        begin,
        `Host ${alias}`,
        `    HostName ${hostName}`,
        `    User ${user}`,
        `    IdentityFile ${identityFile}`,
        '    IdentitiesOnly yes',
        '    ServerAliveInterval 30',
        '    ServerAliveCountMax 3',
        end,
    ].join('\n');

    const text = String(existingContent || '');
    const re = new RegExp(`${escapeRegExp(begin)}[\\s\\S]*?${escapeRegExp(end)}\\n?`, 'm');
    if (re.test(text)) {
        return text.replace(re, block + '\n');
    }
    const hostRe = new RegExp(`^Host\\s+${escapeRegExp(alias)}(?:\\s|$)`, 'm');
    if (hostRe.test(text)) {
        return text;
    }
    return (text.trimEnd() ? text.trimEnd() + '\n\n' : '') + block + '\n';
}

export function renderLaunchdPlist({
    label = EDGE_FWD_LABEL,
    sshAlias = 'tp5',
    localPort = DEFAULT_EDGE_LOCAL_PORT,
    remotePort = DEFAULT_EDGE_REMOTE_PORT,
    logDir = path.join(os.homedir(), 'Library', 'Logs'),
} = {}) {
    const outLog = path.join(logDir, `${label}.log`);
    const errLog = path.join(logDir, `${label}.err.log`);
    return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${escapeXml(label)}</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/ssh</string>
        <string>-N</string>
        <string>-o</string>
        <string>BatchMode=yes</string>
        <string>-o</string>
        <string>ExitOnForwardFailure=yes</string>
        <string>-o</string>
        <string>ServerAliveInterval=30</string>
        <string>-o</string>
        <string>ServerAliveCountMax=3</string>
        <string>-L</string>
        <string>127.0.0.1:${escapeXml(String(localPort))}:127.0.0.1:${escapeXml(String(remotePort))}</string>
        <string>${escapeXml(sshAlias)}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>StandardOutPath</key>
    <string>${escapeXml(outLog)}</string>
    <key>StandardErrorPath</key>
    <string>${escapeXml(errLog)}</string>
</dict>
</plist>
`;
}

export function renderSystemdUserUnit({
    sshAlias = 'tp5',
    localPort = DEFAULT_EDGE_LOCAL_PORT,
    remotePort = DEFAULT_EDGE_REMOTE_PORT,
} = {}) {
    return `[Unit]
Description=Camoufox phone-edge SSH tunnel forwarder
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/ssh -N -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -L 127.0.0.1:${localPort}:127.0.0.1:${remotePort} ${sshAlias}
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
`;
}

function writePrivateAtomic(filePath, content, mode = 0o600) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmp, content, { mode });
    try { fs.chmodSync(tmp, mode); } catch { /* ignore */ }
    fs.renameSync(tmp, filePath);
    try { fs.chmodSync(filePath, mode); } catch { /* ignore */ }
}

function readBundleFromStdinSync() {
    return fs.readFileSync(0, 'utf8');
}

async function promptBootstrapCredentialsInteractive() {
    if (!process.stdin.isTTY) {
        throw new Error('非交互终端请通过 --bundle-file <0600-json> 或 --stdin 注入凭据（严禁在命令行参数明文传 token）');
    }
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    try {
        const serverUrl = (await rl.question('Gateway URL (default https://156.240.236.16:8443): ')).trim()
            || 'https://156.240.236.16:8443';
        const knockToken = (await rl.question('Knock Token (base64url, optional): ')).trim();
        const tlsFingerprintSha256 = (await rl.question('TLS Pin SHA-256 (optional): ')).trim();
        const machineToken = (await rl.question('Machine Token (cfx_m_..., will be stored in 0600 file): ')).trim();
        return { serverUrl, knockToken, tlsFingerprintSha256, machineToken };
    } finally {
        rl.close();
    }
}

function parseCliArgs(argv = process.argv.slice(2)) {
    const opts = {
        dryRun: false,
        skipNpmCi: false,
        skipCamoufox: false,
        skipEdgeTunnel: false,
        skipSmoke: false,
        sshKey: path.join(os.homedir(), '.ssh', 'id_ed25519_tp5'),
        tp5Host: DEFAULT_TP5_HOST,
        tp5User: 'root',
        bundleFile: '',
        stdin: false,
        stateDir: process.env.CAMOUFOX_VAULT_STATE_DIR
            || process.env.GMAIL_CREATOR_STATE_DIR
            || path.join(os.homedir(), '.local', 'state', 'gmail-account-creator'),
        insecure: false,
        help: false,
    };
    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') opts.help = true;
        else if (arg === '--dry-run') opts.dryRun = true;
        else if (arg === '--skip-npm-ci') opts.skipNpmCi = true;
        else if (arg === '--skip-camoufox') opts.skipCamoufox = true;
        else if (arg === '--skip-edge-tunnel') opts.skipEdgeTunnel = true;
        else if (arg === '--skip-smoke') opts.skipSmoke = true;
        else if (arg === '--ssh-key' && argv[i + 1]) opts.sshKey = argv[++i];
        else if (arg === '--tp5-host' && argv[i + 1]) opts.tp5Host = argv[++i];
        else if (arg === '--tp5-user' && argv[i + 1]) opts.tp5User = argv[++i];
        else if (arg === '--bundle-file' && argv[i + 1]) opts.bundleFile = argv[++i];
        else if (arg === '--stdin') opts.stdin = true;
        else if (arg === '--state-dir' && argv[i + 1]) opts.stateDir = argv[++i];
        else if (arg === '--insecure') opts.insecure = true;
        else if (arg === '--token' || arg === '--machine-token') {
            throw new Error('安全策略禁止在命令行参数传入明文 token（防止写入 shell history）。请改用 --bundle-file <0600文件> 或 --stdin');
        }
    }
    return opts;
}

function runStepCommand(cmd, args, cwd) {
    const res = spawnSync(cmd, args, { cwd, stdio: 'inherit' });
    if (res.status !== 0) {
        throw new Error(`命令执行失败 (${res.status}): ${cmd} ${args.join(' ')}`);
    }
}

async function main() {
    const opts = parseCliArgs();
    if (opts.help) {
        console.log(`Usage: node ops/scripts/bootstrap-workstation.mjs [options]
Options:
  --dry-run                  Validate environment & render plan without modifying system
  --bundle-file <path>       Read { serverUrl, knockToken, tlsFingerprintSha256, machineToken } from 0600 JSON file
  --stdin                    Read credential bundle JSON from stdin (never passes tokens via argv)
  --ssh-key <path>           SSH private key for tp5 (default: ~/.ssh/id_ed25519_tp5; rejects ~/Desktop)
  --tp5-host <ip>            TP5 host IP (default: ${DEFAULT_TP5_HOST})
  --tp5-user <user>          TP5 SSH user (default: root)
  --state-dir <dir>          Vault client state dir (default: ~/.local/state/gmail-account-creator)
  --skip-npm-ci              Skip npm ci
  --skip-camoufox            Skip npm run setup:camoufox
  --skip-edge-tunnel         Skip launchd / systemd-user phone-edge tunnel setup
  --skip-smoke               Skip read-only API smoke check
  --insecure                 Allow self-signed TLS without pin (dev only)`);
        return;
    }

    // 1. Check Node >= 22 & zstd & git
    const prereq = checkRuntimePrerequisites();
    console.log(`[1/6] Runtime: node=${prereq.nodeVersion} zstdNative=${prereq.hasNativeZstd} zstdBin=${prereq.zstdBin} git=${prereq.gitBin}`);
    if (!prereq.nodeOk || !prereq.hasNativeZstd) {
        throw new Error(`需要 Node.js >= 22（推荐 24.11+）且支持 zlib.zstdCompressSync，当前为 ${prereq.nodeVersion}`);
    }
    if (!prereq.zstdBin) {
        console.warn('警告：未检测到 zstd 命令行工具（Node 原生 Zstd 可用，建议 brew install zstd / apt install zstd）');
    }

    // 2. npm ci & setup:camoufox
    if (!opts.dryRun) {
        if (!opts.skipNpmCi) {
            console.log('[2/6] Running npm ci...');
            runStepCommand('npm', ['ci'], REPO_ROOT);
        } else {
            console.log('[2/6] Skipping npm ci (--skip-npm-ci)');
        }
        if (!opts.skipCamoufox) {
            console.log('[2/6] Running npm run setup:camoufox...');
            runStepCommand('npm', ['run', 'setup:camoufox'], REPO_ROOT);
        } else {
            console.log('[2/6] Skipping setup:camoufox (--skip-camoufox)');
        }
    } else {
        console.log('[2/6] [dry-run] Would run npm ci & npm run setup:camoufox');
    }

    // 3. Validate SSH key & install phone-edge tunnel forwarder
    if (!opts.skipEdgeTunnel) {
        const validatedKey = validateSshKeyPath(opts.sshKey, { checkExists: !opts.dryRun });
        console.log(`[3/6] SSH key validated (not under ~/Desktop): ${validatedKey}`);
        if (!opts.dryRun) {
            const sshConfigPath = path.join(os.homedir(), '.ssh', 'config');
            const prevCfg = fs.existsSync(sshConfigPath) ? fs.readFileSync(sshConfigPath, 'utf8') : '';
            const nextCfg = upsertSshConfigBlock(prevCfg, {
                alias: 'tp5',
                hostName: opts.tp5Host,
                user: opts.tp5User,
                identityFile: validatedKey,
            });
            writePrivateAtomic(sshConfigPath, nextCfg, 0o600);

            if (process.platform === 'darwin') {
                const plistPath = path.join(os.homedir(), 'Library', 'LaunchAgents', `${EDGE_FWD_LABEL}.plist`);
                writePrivateAtomic(plistPath, renderLaunchdPlist(), 0o644);
                const uid = typeof process.getuid === 'function' ? process.getuid() : '';
                try { execFileSync('launchctl', ['bootout', `gui/${uid}`, plistPath], { stdio: 'ignore' }); } catch { /* ignore */ }
                try {
                    execFileSync('launchctl', ['bootstrap', `gui/${uid}`, plistPath], { stdio: 'inherit' });
                } catch {
                    execFileSync('launchctl', ['load', '-w', plistPath], { stdio: 'inherit' });
                }
                console.log(`[3/6] Installed & loaded launchd agent: ${plistPath}`);
            } else if (process.platform === 'linux') {
                const unitPath = path.join(os.homedir(), '.config', 'systemd', 'user', 'pojia-edge-fwd.service');
                writePrivateAtomic(unitPath, renderSystemdUserUnit(), 0o644);
                try {
                    execFileSync('systemctl', ['--user', 'daemon-reload'], { stdio: 'inherit' });
                    execFileSync('systemctl', ['--user', 'enable', '--now', 'pojia-edge-fwd.service'], { stdio: 'inherit' });
                } catch (err) {
                    console.warn('systemctl --user 启动失败（可能无 user dbus 会话）:', err.message);
                }
                console.log(`[3/6] Installed systemd user unit: ${unitPath}`);
            }
        } else {
            console.log(`[3/6] [dry-run] Would configure ~/.ssh/config tp5 & ${process.platform === 'darwin' ? 'launchd' : 'systemd-user'} edge-fwd`);
        }
    } else {
        console.log('[3/6] Skipping SSH / phone-edge tunnel setup');
    }

    // 4. Configure 0600 vault-client.json without shell history leaks
    let bundle = null;
    if (opts.bundleFile) {
        const absBundle = path.resolve(opts.bundleFile);
        const st = fs.statSync(absBundle);
        if ((st.mode & 0o077) !== 0) {
            throw new Error(`凭据引导文件权限过宽 (${(st.mode & 0o777).toString(8)})，请先执行 chmod 600 ${absBundle}`);
        }
        bundle = JSON.parse(fs.readFileSync(absBundle, 'utf8'));
    } else if (opts.stdin) {
        bundle = JSON.parse(readBundleFromStdinSync());
    } else if (process.env.CAMOUFOX_VAULT_BOOTSTRAP_JSON) {
        bundle = JSON.parse(process.env.CAMOUFOX_VAULT_BOOTSTRAP_JSON);
    } else if (!opts.dryRun) {
        bundle = await promptBootstrapCredentialsInteractive();
    }

    const clientModPath = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'account-vault-client.mjs');
    const vaultClientMod = await import(pathToFileURL(clientModPath).href);
    const absVaultStateDir = path.resolve(opts.stateDir);
    if (!opts.dryRun && bundle) {
        const saved = vaultClientMod.saveVaultClientConfig(absVaultStateDir, {
            mode: 'server',
            serverUrl: String(bundle.serverUrl || `https://${opts.tp5Host}:8443`).trim(),
            knockToken: String(bundle.knockToken ?? '').trim(),
            tlsFingerprintSha256: String(bundle.tlsFingerprintSha256 ?? '').trim(),
            machineToken: String(bundle.machineToken || '').trim(),
            allowInsecureTls: Boolean(opts.insecure || bundle.allowInsecureTls),
        });
        if (!saved.hasMachineToken) {
            throw new Error('缺少 machineToken，无法写入 vault-machine-auth.json');
        }
        console.log(`[4/6] Wrote 0600 vault client config in ${absVaultStateDir} (machineId=${saved.machineId}, prefix=${saved.tokenPrefix})`);
    } else {
        console.log(`[4/6] [dry-run] Target vault client config dir: ${absVaultStateDir}`);
    }

    // 5. Configure App mode=server in desktop-state.json (if already present) so it never overrides vault-client.json
    if (!opts.dryRun) {
        const desktopStatePath = path.join(absVaultStateDir, 'desktop-state.json');
        if (fs.existsSync(desktopStatePath)) {
            const prevState = JSON.parse(fs.readFileSync(desktopStatePath, 'utf8'));
            const nextState = {
                ...(prevState && typeof prevState === 'object' ? prevState : {}),
                uiPrefs: {
                    ...(prevState?.uiPrefs && typeof prevState.uiPrefs === 'object' ? prevState.uiPrefs : {}),
                    accountStoreMode: 'server',
                },
            };
            writePrivateAtomic(desktopStatePath, JSON.stringify(nextState, null, 2) + '\n', 0o600);
            console.log(`[5/6] Set uiPrefs.accountStoreMode=server in ${desktopStatePath}`);
        } else {
            console.log('[5/6] desktop-state.json not yet created; App will inherit mode=server from vault-client.json');
        }
    } else {
        console.log('[5/6] [dry-run] Would set uiPrefs.accountStoreMode=server in desktop-state.json (if present)');
    }

    // 6. Read-only smoke check (whoami + listAccounts) — NEVER launches any browser
    if (!opts.dryRun && !opts.skipSmoke) {
        const client = vaultClientMod.createAccountVaultClient({
            stateDir: absVaultStateDir,
            allowInsecureTls: opts.insecure,
        });
        const who = await client.whoami();
        const list = await client.listAccounts({ forceRefresh: true });
        console.log(`[6/6] Smoke check OK: actor=${who?.actor} scopes=${(who?.scopes || []).join(',')} accounts=${list?.summary?.total ?? list?.items?.length ?? 0}`);
    } else {
        console.log('[6/6] Smoke check skipped');
    }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    main().catch((err) => {
        console.error(err?.message || String(err));
        process.exit(1);
    });
}
