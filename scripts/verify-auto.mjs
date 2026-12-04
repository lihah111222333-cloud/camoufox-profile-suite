#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// 谷歌验证「全自动」处理脚本。
//
//   node scripts/verify-auto.mjs "<谷歌验证链接>"
//   node scripts/verify-auto.mjs --watch            # 盯住指纹浏览器，二维码页一出现就自动跑
//   node scripts/verify-auto.mjs "<链接>" --profile camoufox-xxx --port 62457
//
// 支持三种输入：
//   1. g.co/verify/XXXX                     —— 直接走「手机发短信」流程
//   2. accounts.google.com/.../challenge/iap/qrcode?...  —— 从页面文本抽取 g.co 短链后再走
//   3. accounts.google.com/v3/signin/continue?plt=...    —— 打开后落到二维码页，再抽取
//
// 输出（给操作者直接看 / 直接发短信）：
//   号码 / 短信内容 / 当前阶段 / 建议
//
// 说明：这条流程不需要扫码。Google 的「手机发短信」页在点击 Send SMS 时由 JS 生成 sms: 深链，
// 脚本在 document_start 就装了钩子把它写进 localStorage，点击后取回；若钩子没捕到（浏览器直接把
// 深链交给系统「信息」App），脚本会截屏并把草稿窗口区域存成图片，返回路径供人工核对。

import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);

const DEFAULT_PROFILE = process.env.VERIFY_PROFILE || 'camoufox-cd14f6df-0ee';

function parseArgs(argv) {
    const args = { url: null, watch: false, profile: DEFAULT_PROFILE, port: null, timeoutMs: 120000 };
    const rest = [];
    for (let i = 0; i < argv.length; i += 1) {
        const item = argv[i];
        if (item === '--watch') args.watch = true;
        else if (item === '--profile') args.profile = argv[++i];
        else if (item === '--port') args.port = Number(argv[++i]);
        else if (item === '--timeout') args.timeoutMs = Number(argv[++i]) * 1000;
        else rest.push(item);
    }
    args.url = rest[0] || null;
    args.account = args0('--account');
    args.linkOnly = argv.includes('--link-only');
    args.home = args0('--home');
    function args0(name) {
        const i = argv.indexOf(name);
        return i === -1 ? null : argv[i + 1];
    }
    return args;
}

async function probeStudio(port) {
    try {
        const response = await fetch(`http://127.0.0.1:${port}/api/health`, { signal: AbortSignal.timeout(1500) });
        if (!response.ok) return null;
        const payload = await response.json().catch(() => null);
        if (payload && payload.service === 'camoufox-studio-ui') return payload;
    } catch {}
    return null;
}

/** 逐个试探监听端口找 studio（Tauri 用的是临时端口，每次启动都会变）。 */
async function discoverStudioPort(explicitPort) {
    if (explicitPort) {
        const health = await probeStudio(explicitPort);
        if (health) return { port: explicitPort, health };
        throw new Error(`端口 ${explicitPort} 上没有 Camoufox Studio`);
    }
    const { stdout } = await execFileAsync('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN'], { timeout: 8000 }).catch(() => ({ stdout: '' }));
    const ports = new Set();
    for (const line of String(stdout).split('\n')) {
        const m = /:(\d{4,5})\s+\(LISTEN\)/.exec(line);
        if (m) ports.add(Number(m[1]));
    }
    for (const port of ports) {
        const health = await probeStudio(port);
        if (health) return { port, health };
    }
    throw new Error('没找到 Camoufox Studio（先启动 App，或用 --port 指定）');
}

function makeRpc(port) {
    return async function rpc(method, params = {}, timeoutMs = 120000) {
        const response = await fetch(`http://127.0.0.1:${port}/rpc`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: `http://127.0.0.1:${port}` },
            body: JSON.stringify({ method, params }),
            signal: AbortSignal.timeout(timeoutMs)
        });
        const payload = await response.json().catch(() => null);
        if (!payload || payload.ok === false) {
            const message = payload?.message || payload?.error || `RPC ${method} 失败 (${response.status})`;
            throw Object.assign(new Error(String(message)), { code: payload?.code, payload });
        }
        return payload.result;
    };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * 从 super AI TOOLS 的 antigravity 账号里取一条验证链接（复用同仓的 CLI，避免重复实现
 * token 刷新 / loadCodeAssist / validation_url 解析）。
 */
async function antigravityValidationUrl({ account, home }) {
    const candidates = [
        process.env.ANTIGRAVITY_CLI,
        new URL('./antigravity-verify-cli.mjs', import.meta.url).pathname,
        '/Volumes/hello/wj/cockpit-tools/scripts/antigravity-verify-cli.mjs'
    ].filter(Boolean);
    const cli = candidates.find((candidate) => fs.existsSync(candidate));
    if (!cli) throw new Error('找不到 antigravity-verify-cli.mjs（用 ANTIGRAVITY_CLI 指定）');
    const args = [cli, 'link'];
    if (home) args.push('--home', home);
    const { stdout } = await execFileAsync(process.execPath, args, { timeout: 120000, maxBuffer: 8 * 1024 * 1024 });
    const rows = String(stdout)
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line.startsWith('{'))
        .map((line) => {
            try {
                return JSON.parse(line);
            } catch {
                return null;
            }
        })
        .filter(Boolean);
    const withLink = rows.filter((row) => row.validation_url);
    if (!withLink.length) {
        return { url: null, account, rows };
    }
    if (account) {
        const needle = String(account).toLowerCase();
        const hit =
            withLink.find((row) => String(row.email || '').toLowerCase() === needle) ||
            withLink.find((row) => decodeURIComponent(String(row.validation_url)).toLowerCase().includes(needle)) ||
            withLink.find((row) => String(row.hash || '').toLowerCase().startsWith(needle.slice(0, 12)));
        if (!hit) return { url: null, account, rows, reason: '该账号在 antigravity oauth homes 里没有匹配项（可能需要 App 侧的账号）' };
        return { url: hit.validation_url, account: hit.email || account, rows };
    }
    return { url: withLink[0].validation_url, account: withLink[0].email || null, rows };
}

/**
 * 账号 → 指纹浏览器环境：验证链接必须在「登录着这个账号的窗口」里打开，否则 Google 只会看到
 * 另一个账号的会话（这正是之前“打开链接没跳到验证”的原因）。
 */
async function resolveProfileForAccount(rpc, account) {
    if (!account) return null;
    const needle = String(account).toLowerCase();
    try {
        const list = await rpc('profiles', {}, 60000);
        const rows = Array.isArray(list) ? list : list?.profiles || [];
        const hit =
            rows.find((row) => String(row.account_email || '').toLowerCase() === needle) ||
            rows.find((row) => String(row.account_email || '').toLowerCase().includes(needle)) ||
            rows.find((row) => String(row.name || '').toLowerCase().includes(needle));
        return hit?.id || null;
    } catch {
        return null;
    }
}

/** AccountChooser 页：点掉对应账号，让 Google 用正确的会话继续 → 才会跳到验证页。 */
async function chooseAccountIfNeeded(rpc, profileId, account) {
    const info = await rpc('debug_inspect_profile', { profileId }, 30000).catch(() => null);
    const page = (info?.pages || []).find((p) => String(p.url || '').includes('AccountChooser'));
    if (!page) return false;
    const email = String(account || '').trim();
    if (!email) return false;
    try {
        await rpc('profile.pageAction', {
            profileId,
            pageIndex: page.pageIndex,
            maxText: 600,
            actions: [{ clickText: email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), optional: true }, { wait: 6000 }]
        }, 60000);
        return true;
    } catch {
        return false;
    }
}

/** 前台准备：环境窗口没开就先拉起来（脚本要跑就必须有能操作的真实窗口）。 */
async function ensureProfileRunning(rpc, profileId) {
    const probe = async () => {
        try {
            const info = await rpc('debug_inspect_profile', { profileId }, 30000);
            return info && Array.isArray(info.pages) ? info : null;
        } catch (err) {
            if (String(err?.code || err?.message || '').includes('no_pwContext')) return null;
            throw err;
        }
    };
    if (await probe()) return;
    console.log(`[verify-auto] 环境 ${profileId} 未运行，正在拉起…`);
    await rpc('launch', { profileId, force: true }, 240000).catch((err) => {
        throw new Error(`拉起环境失败：${String(err?.message || err).split('\n')[0]}`);
    });
    for (let i = 0; i < 40; i += 1) {
        await sleep(3000);
        if (await probe()) {
            console.log('[verify-auto] 环境已就绪');
            return;
        }
    }
    throw new Error('环境拉起超时（120s 内没拿到可操作的页面）');
}

/** 页面里抽 g.co/verify 短链（二维码页正文里写着）。 */
async function extractVerifyLink(rpc, profileId) {
    const pages = await rpc('debug_inspect_profile', { profileId });
    const list = pages?.pages || [];
    const qr = list.find((p) => String(p.url || '').includes('/challenge/iap/qrcode'));
    if (!qr) return null;
    const action = await rpc('profile.pageAction', {
        profileId,
        pageIndex: qr.pageIndex,
        maxText: 2500,
        actions: [{ wait: 800 }]
    });
    const text = String(action?.text || '');
    const m = text.match(/g\.co\/verify\/[A-Za-z0-9_-]+/);
    return m ? `https://${m[0]}` : null;
}

/** 打开一个账号页/短链并抽出二维码短链。 */
async function resolveLinkToShortUrl(rpc, profileId, url) {
    if (/^https:\/\/g\.co\/verify\//i.test(url)) return url;
    await rpc('profile.pageAction', {
        profileId,
        maxText: 1200,
        actions: [{ goto: url }, { wait: 9000 }]
    });
    for (let i = 0; i < 6; i += 1) {
        const link = await extractVerifyLink(rpc, profileId);
        if (link) return link;
        await sleep(2000);
    }
    return null;
}

/** 兜底：真把深链交给了系统「信息」App 时，把草稿窗口区域截下来给人核对。 */
async function captureMessagesDraft() {
    const out = path.join(os.tmpdir(), `verify-draft-${Date.now()}.png`);
    const crop = out.replace(/\.png$/, '-crop.png');
    try {
        await execFileAsync('osascript', ['-e', 'tell application "Messages" to activate'], { timeout: 8000 }).catch(() => {});
        await sleep(1200);
        await execFileAsync('screencapture', ['-x', out], { timeout: 15000 });
        // 草稿输入框大致位置（覆盖信息窗口右侧下半部）
        await execFileAsync('sips', ['-c', '520', '1500', '--cropOffset', '780', '980', out, '--out', crop], { timeout: 15000 }).catch(() => {});
        return fs.existsSync(crop) ? crop : out;
    } catch {
        return null;
    }
}

function report({ stage, number, message, url, extra }) {
    const lines = [];
    lines.push('──────────────── 谷歌验证自动化 ────────────────');
    lines.push(`阶段: ${stage}`);
    if (number) lines.push(`目标号码: ${number}`);
    if (message) lines.push(`短信内容: ${message}`);
    if (url) lines.push(`当前页面: ${url}`);
    if (extra) lines.push(`备注: ${extra}`);
    if (number && message) {
        lines.push('');
        lines.push('→ 把上面这条短信原样发出去（不要改任何字符），发完回一句，我继续盯着页面状态。');
    }
    lines.push('───────────────────────────────────────────────');
    console.log(lines.join('\n'));
}

async function runOnce(rpc, profileId, inputUrl, timeoutMs, account = null) {
    await chooseAccountIfNeeded(rpc, profileId, account);
    const shortUrl = await resolveLinkToShortUrl(rpc, profileId, inputUrl);
    if (!shortUrl) {
        report({ stage: 'no-challenge', extra: '当前没有二维码页/短链：先让客户端弹出验证页，或确认链接是这类页面' });
        return { ok: false, stage: 'no-challenge' };
    }
    console.log(`[verify-auto] 使用短链 ${shortUrl}`);
    const result = await rpc(
        'profile.openDeviceVerifySms',
        { profileId, url: shortUrl, timeoutMs },
        timeoutMs + 60000
    );
    if (result?.ok) {
        report({ stage: 'sms-ready', number: result.number, message: result.message, url: result.url });
        return { ok: true, ...result };
    }
    // 钩子没捕到 → 系统「信息」App 里已有草稿，截图给人核对
    const shot = await captureMessagesDraft();
    report({
        stage: 'draft-opened',
        url: result?.url,
        extra: shot
            ? `深链已被交给「信息」App，草稿截图：${shot}（号码/正文以草稿为准）`
            : `未捕获深链，页面片段：${String(result?.snippet || '').slice(0, 160)}`
    });
    return { ok: false, shot, ...result };
}

async function watch(rpc, profileId, timeoutMs) {
    console.log(`[verify-auto] watch 模式，profile=${profileId}`);
    const seen = new Set();
    const deadline = Date.now() + 30 * 60 * 1000;
    while (Date.now() < deadline) {
        try {
            const info = await rpc('debug_inspect_profile', { profileId });
            for (const page of info?.pages || []) {
                const url = String(page.url || '');
                if (!url.includes('/challenge/iap/qrcode')) continue;
                const tl = (url.match(/TL=[A-Za-z0-9_-]+/) || [''])[0];
                if (!tl || seen.has(tl)) continue;
                seen.add(tl);
                console.log(`[verify-auto] 发现新挑战 ${tl.slice(3, 15)}…`);
                const outcome = await runOnce(rpc, profileId, url, timeoutMs);
                if (outcome.ok) return outcome;
            }
        } catch (err) {
            console.error(`[verify-auto] ${String(err?.message || err).split('\n')[0]}`);
        }
        await sleep(4000);
    }
    report({ stage: 'timeout', extra: '30 分钟内没等到新二维码页' });
    return { ok: false, stage: 'timeout' };
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    const { port } = await discoverStudioPort(args.port);
    const rpc = makeRpc(port);
    console.log(`[verify-auto] studio=127.0.0.1:${port} profile=${args.profile}`);
    let link = args.url;
    if (args.account) {
        const matched = await resolveProfileForAccount(rpc, args.account);
        if (matched) {
            args.profile = matched;
            console.log(`[verify-auto] 账号 ${args.account} → 环境 ${matched}`);
        } else {
            console.log(`[verify-auto] 没找到 ${args.account} 对应的浏览器环境，沿用 ${args.profile}`);
        }
    }
    if (args.account || args.home) {
        const resolved = await antigravityValidationUrl({ account: args.account, home: args.home });
        if (!resolved.url) {
            console.error(`[verify-auto] 没有拿到验证链接${resolved.reason ? `：${resolved.reason}` : ''}`);
            for (const row of resolved.rows || []) {
                console.error('  -', JSON.stringify({ hash: row.hash, email: row.email, needsVerification: row.needsVerification, error: row.error }));
            }
            process.exit(1);
        }
        console.log(`[verify-auto] 账号 ${resolved.account || args.account || args.home} 的验证链接：${resolved.url.slice(0, 120)}…`);
        link = resolved.url;
        if (args.linkOnly) {
            console.log(link);
            process.exit(0);
        }
    }
    if (!link) {
        console.error('用法: node scripts/verify-auto.mjs "<谷歌验证链接>" | --watch | --account <email> [--link-only]');
        process.exit(2);
    }
    await ensureProfileRunning(rpc, args.profile);
    const outcome = await runOnce(rpc, args.profile, link, args.timeoutMs, args.account);
    process.exit(outcome.ok ? 0 : 1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
    main().catch((err) => {
        console.error(`[verify-auto] ${String(err?.message || err).split('\n')[0]}`);
        process.exit(1);
    });
}
