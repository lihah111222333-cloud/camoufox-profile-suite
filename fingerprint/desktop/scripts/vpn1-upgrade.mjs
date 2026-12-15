import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync, spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { selectVpn1Token as selectToken, decodeKnockToken, sendCloudKnockSequence, requestCloudGatewayJson,
    extractCloudSessionCookieFromHeaders, normalizeFingerprint } from '../cloud-bridge.mjs';
import { createDesktopAppUpdater } from '../app-updater.mjs';

const serverUrl = 'https://156.238.245.223:9443';
const tlsFingerprintSha256 = '9A:00:7B:26:06:33:F6:DD:53:15:C7:E7:A8:3D:52:04:BA:C6:62:E9:95:59:F6:0F:16:BA:92:2C:52:C2:57:FD';


export function statePath(admin, root, exists = fs.existsSync) {
    const dir = path.join(root, admin ? 'gmail-account-creator' : 'camoufox-cloud-client');
    const desktop = path.join(dir, 'desktop-state.json');
    return admin || exists(desktop) ? desktop : path.join(dir, 'cloud-client-state.json');
}

function prompt(label, hidden = true) {
    const script = 'text returned of (display dialog "' + label + '" with title "Camoufox VPN1 兼容升级" default answer ""' +
        (hidden ? ' with hidden answer' : '') + ')';
    const result = spawnSync('/usr/bin/osascript', ['-e', script], { encoding: 'utf8' });
    if (result.status !== 0 || !result.stdout.trim()) throw new Error('升级已取消');
    return result.stdout.replace(/\n$/, '');
}

export async function run(edition) {
    if (process.platform !== 'darwin' || !['admin', 'client'].includes(edition)) throw new Error('请选择 macOS 管理端或用户端');
    const admin = edition === 'admin';
    const app = '/Applications/Camoufox ' + (admin ? 'Studio' : 'Cloud') + '.app';
    const baseDir = path.join(app, 'Contents/Resources/resources/suite/desktop');
    const state = statePath(admin, process.env.XDG_STATE_HOME || path.join(os.homedir(), '.local/state'));
    const checkClosed = () => {
        const running = spawnSync('/usr/bin/pgrep', ['-f', '^' + app.replace('.', '[.]') + '/Contents/']);
        if (running.status !== 1) throw new Error('请完全退出 ' + app + ' 后再运行');
    };
    checkClosed();
    const currentVersion = JSON.parse(fs.readFileSync(path.join(baseDir, 'package.json'), 'utf8')).version;
    const bundled = JSON.parse(fs.readFileSync(path.join(baseDir, 'cloud-defaults.json'), 'utf8'));
    if (!fs.existsSync(state)) throw new Error('请先在此版本中保存 VPN1 配置，退出应用后再升级');
    const stat = fs.lstatSync(state);
    if (!stat.isFile() || stat.uid !== process.getuid()) throw new Error('请使用原安装账号运行');
    const original = fs.readFileSync(state, 'utf8');
    const data = JSON.parse(original);
    const saved = data.cloudConfig || {};
    if ((saved.serverUrl || bundled.serverUrl)?.replace(/\/+$/, '') !== serverUrl ||
        (saved.tlsFingerprintSha256 && normalizeFingerprint(saved.tlsFingerprintSha256) !== normalizeFingerprint(tlsFingerprintSha256))) {
        throw new Error('当前服务器或证书与 VPN1 不匹配，已停止');
    }
    const knockToken = selectToken(saved, bundled) || prompt('请粘贴管理员提供的新版 VPN1 敲门令牌').trim();
    if (!selectToken({ knockToken })) throw new Error('令牌无效或已停用');
    const cfg = { serverUrl, tlsFingerprintSha256, knockToken };
    const username = prompt('VPN1 登录账号', false).trim();
    const password = prompt('VPN1 登录密码');
    await sendCloudKnockSequence(decodeKnockToken(knockToken));
    await new Promise(resolve => setTimeout(resolve, 350));
    const login = await requestCloudGatewayJson(serverUrl, { path: '/api/auth/login', method: 'POST',
        tlsFingerprintSha256, body: { username, password }, timeoutMs: 12000 });
    const cookie = extractCloudSessionCookieFromHeaders(login.headers);
    if (login.status !== 200 || !login.json?.ok || !cookie) throw new Error('登录未通过，已停止升级 (HTTP ' + login.status + ')');
    const updater = createDesktopAppUpdater({ edition, baseDir, currentVersion, requireAuth: true,
        getCloudConfig: () => cfg, getAuthCredentials: url => url === serverUrl ? { cookie } : null,
        parentPid: 0, getActiveProfilesCount: () => { checkClosed(); return 0; } });
    const result = await updater.installUpdate();
    if (!result.ok || result.mode !== 'app-patch') throw new Error(result.message || '没有可用补丁');
    execFileSync('/usr/bin/codesign', ['--force', '--sign', '-', app]);
    if (fs.readFileSync(state, 'utf8') !== original) throw new Error('配置已变更，请在应用中手动保存新令牌');
    data.cloudConfig = { ...saved, ...cfg, lastKnockedAt: null };
    const tmp = state + '.' + process.pid + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    fs.renameSync(tmp, state);
    console.log('已安装 v' + result.version);
    execFileSync('/usr/bin/open', [app]);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    run(process.argv[2]).catch(error => { console.error(error.message); process.exitCode = 1; });
}
