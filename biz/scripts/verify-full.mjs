#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// 谷歌设备验证「一条命令跑完」——带容错版。
//
//   node scripts/verify-full.mjs "<谷歌验证链接>"
//   node scripts/verify-full.mjs "<链接>" --profile camoufox-xxx --dry-run --verbose
//
// 设计要点（每一处容错都对应这几轮实测踩到的真实故障）：
//   · studio 端口不固定        → 自动探测 /api/health 的 camoufox-studio-ui
//   · 环境起不来 / pages=0     → launch 重试 + stop→launch 兜底
//   · phone-edge 502（knock）  → 自动 systemctl restart 并等 healthz=200
//   · 挑战分支两种(qrcode/crossflow) → 都处理；页面还在 loading 时轮询等待
//   · sms: 需要 user activation → 真实鼠标点击；无弹窗依赖 user.js prefs 固化
//   · 点击可能落在 loading 遮罩 → 三种点法（selector / eval click / boundingBox 坐标）轮换
//   · 抓不到深链              → 重新 arm 处理程序 + 重新点击，最多 N 轮
//   · 短信 smc_unreachable    → 换国家、换设备重试，直到任务里出现 sent_sms
//   · 建批被拒(no_sendable_devices/invalid_body) → 去掉国家约束重试
//   · 验证页可能换 tab/换 URL → 按 URL 找标签，而不是写死 pageIndex
//   · 挑战过期(400/idvphonecontinue) → 立刻报 challenge_expired，不做无意义等待

import { execFile, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const CFG = {
    profile: process.env.VERIFY_PROFILE || 'camoufox-cd14f6df-0ee',
    sshKey: process.env.EDGE_SSH_KEY || path.join(os.homedir(), '.ssh/central-2.pem'),
    edgeHost: process.env.EDGE_HOST || 'ubuntu@54.251.38.194',
    uriLog: process.env.SMS_URI_LOG || path.join(os.homedir(), '.cache/sms-uri.log'),
    captureBin: process.env.SMS_CAPTURE_BIN
        || (fs.existsSync(path.join(os.homedir(), '.local/bin/set_sms_handler'))
            ? path.join(os.homedir(), '.local/bin/set_sms_handler')
            : '/tmp/set_handler'),
    captureBundle: 'com.local.smscapture',
    iphoneUA: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
    countries: (process.env.SEND_COUNTRIES || 'ID,PH,KH,TH,AR,VN').split(',').map((c) => c.trim()).filter(Boolean),
    // 实测能真正把短信送达 Google 网关的设备（SN）；优先用它，失败再退回国家轮换
    preferredDevice: process.env.SEND_DEVICE || 'FYNDR0M6HG7Y',
    maxSendAttempts: Number(process.env.SEND_ATTEMPTS || 8),
    watchSeconds: Number(process.env.WATCH_SECONDS || 210),
    resultFile: process.env.VERIFY_RESULT_FILE || '/tmp/verify-full-result.json'
};

const T0 = Date.now();
const elapsed = () => `${((Date.now() - T0) / 1000).toFixed(0)}s`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let VERBOSE = false;
function log(...a) {
    console.log(`[verify ${elapsed()}]`, ...a);
}
function vlog(...a) {
    if (VERBOSE) console.log(`[verify ${elapsed()}]`, ...a);
}

class VerifyError extends Error {
    constructor(message, code = 'error', extra = {}) {
        super(message);
        this.code = code;
        Object.assign(this, extra);
    }
}

async function withRetry(label, fn, { tries = 3, delayMs = 1500, fatal = true } = {}) {
    let lastErr;
    for (let i = 1; i <= tries; i += 1) {
        try {
            return await fn(i);
        } catch (err) {
            lastErr = err;
            vlog(`${label} 第 ${i}/${tries} 次失败: ${String(err?.message || err).split('\n')[0]}`);
            if (i < tries) await sleep(delayMs * i);
        }
    }
    if (fatal) throw lastErr;
    return null;
}

// ------------------------------------------------------------------ ssh / edge
function sshArgs() {
    // 选项 → 主机 → 命令；主机放到命令后面会被 ssh 当成命令参数。
    return [
        '-i', CFG.sshKey,
        '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
        '-o', 'StrictHostKeyChecking=no', '-o', 'ConnectTimeout=15',
        '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=8',
        CFG.edgeHost
    ];
}

async function ssh(cmd, timeoutMs = 120000, { tries = 3 } = {}) {
    return withRetry(`ssh(${cmd.slice(0, 24)}…)`, async () => {
        const { stdout } = await execFileAsync('ssh', [...sshArgs(), cmd], {
            timeout: timeoutMs,
            maxBuffer: 8 * 1024 * 1024
        });
        return String(stdout || '');
    }, { tries });
}

async function edgeHealth() {
    const out = await ssh('curl -s -m 8 -o /dev/null -w "%{http_code}" http://127.0.0.1:18080/healthz', 40000, { tries: 2 }).catch(() => '');
    return out.trim();
}

async function ensureEdge() {
    for (let round = 1; round <= 4; round += 1) {
        const code = await edgeHealth();
        if (code === '200') return true;
        log(`phone-edge healthz=${code || '?'}（第 ${round} 轮），重启客户端…`);
        await ssh('sudo systemctl restart phone-edge 2>/dev/null || sudo systemctl start phone-edge', 90000, { tries: 1 }).catch(() => {});
        for (let i = 0; i < 6; i += 1) {
            await sleep(6000);
            if ((await edgeHealth()) === '200') return true;
        }
    }
    return false;
}

// --------------------------------------------------------------------- studio
async function discoverPort(explicit) {
    const probe = async (port) => {
        try {
            const r = await fetch(`http://127.0.0.1:${port}/api/health`, { signal: AbortSignal.timeout(1500) });
            const j = await r.json().catch(() => null);
            return j && j.service === 'camoufox-studio-ui' ? port : null;
        } catch {
            return null;
        }
    };
    if (explicit && (await probe(explicit))) return explicit;
    const { stdout } = await execFileAsync('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN'], { timeout: 8000 }).catch(() => ({ stdout: '' }));
    const ports = new Set();
    for (const line of String(stdout).split('\n')) {
        const m = /:(\d{4,5})\s+\(LISTEN\)/.exec(line);
        if (m) ports.add(Number(m[1]));
    }
    for (const p of ports) if (await probe(p)) return p;
    throw new VerifyError('没找到 Camoufox Studio（先启动 App）', 'studio_not_found');
}

function makeRpc(port) {
    return async function rpc(method, params = {}, timeoutMs = 180000) {
        const payload = await withRetry(
            `rpc(${method})`,
            async () => {
                const r = await fetch(`http://127.0.0.1:${port}/rpc`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', Origin: `http://127.0.0.1:${port}` },
                    body: JSON.stringify({ method, params }),
                    signal: AbortSignal.timeout(timeoutMs)
                });
                const j = await r.json().catch(() => null);
                if (!j) throw new Error(`RPC ${method} 无响应`);
                if (j.ok === false) throw new VerifyError(j.message || `RPC ${method} 失败`, j.code || 'rpc_error', { payload: j });
                return j.result;
            },
            { tries: 3, delayMs: 1200 }
        );
        return payload;
    };
}

async function pageInfo(rpc, profileId) {
    const info = await rpc('debug_inspect_profile', { profileId }, 30000).catch(() => null);
    return info?.pages || [];
}

async function ensureProfile(rpc, profileId) {
    if ((await pageInfo(rpc, profileId)).length) return;

    log('环境未运行，拉起…');
    await rpc('launch', { profileId, force: true }, 240000).catch((e) => vlog(`launch: ${e.message}`));
    for (let i = 0; i < 20; i += 1) {
        await sleep(3000);
        if ((await pageInfo(rpc, profileId)).length) return;
    }

    log('拉起后仍无页面，stop→launch 再试一次…');
    await rpc('stop', { profileId }, 120000).catch(() => {});
    await sleep(3000);
    await rpc('launch', { profileId, force: true }, 240000).catch((e) => vlog(`launch#2: ${e.message}`));
    for (let i = 0; i < 20; i += 1) {
        await sleep(3000);
        if ((await pageInfo(rpc, profileId)).length) return;
    }
    throw new VerifyError('环境拉起失败（无可用页面）', 'profile_launch_failed');
}

/**
 * 前置自检：浏览器必须真的走代理出网。
 * 隧道/代理没挂上时页面会是 net_error（"Problem loading page"），
 * 后面所有步骤都会白跑，所以这里先断言出口 IP。
 */
async function verifyGoogle(rpc, profileId) {
    // 出口能出网 ≠ 能开 Google：隧道抖动时常出现 ipify 通、accounts.google.com 直接
    // "Problem loading page"。抓链前必须确认 Google 可打开，否则整轮白跑。
    const res = await rpc('profile.pageAction', {
        profileId, pageIndex: 0, maxText: 60,
        actions: [
            { goto: 'https://accounts.google.com/' },
            { wait: 6000 },
            { eval: "document.title.slice(0,60)+'|'+location.pathname" }
        ]
    }, 120000).catch(() => null);
    const text = String(((res?.done || []).map((d) => d.value).filter(Boolean).pop()) || '');
    if (/Problem loading page/i.test(text) || !text) return false;
    return true;
}

async function verifyEgress(rpc, profileId) {
    const res = await rpc('profile.pageAction', {
        profileId, pageIndex: 0, maxText: 60,
        actions: [
            { goto: 'https://api.ipify.org' },
            { wait: 4000 },
            { eval: "document.body.innerText.trim().slice(0,40)" }
        ]
    }, 120000).catch(() => null);
    // 取值要读最后一个 eval 动作的 value，goto/wait 本身不带返回
    const ip = String(
        ((res?.done || []).map((d) => d.value).filter(Boolean).pop()) || ''
    ).trim();
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
        throw new VerifyError('浏览器出网失败（出口 IP 拿不到）——隧道/代理没挂上，页面会 net_error', 'egress_down');
    }
    return ip;
}

function armCapture() {
    try {
        execFileSync(CFG.captureBin, [CFG.captureBundle], { timeout: 15000 });
        vlog(`sms: 处理程序 → ${CFG.captureBundle}`);
    } catch (err) {
        log(`切换 sms: 处理程序失败（继续）: ${String(err?.message || err).split('\n')[0]}`);
    }
    // 两个路径都要清：SmsCapture 固定写 /tmp/sms-uri.log，脚本可能读另一个路径；
    // 只要有一个残留旧串，就会把上一条挑战的 token 当成新的发出去（实测踩过）。
    for (const f of new Set([CFG.uriLog, '/tmp/sms-uri.log'])) {
        try { fs.rmSync(f, { force: true }); } catch {}
    }
}

function readCaptured() {
    // SmsCapture 固定写到 /tmp/sms-uri.log；CFG.uriLog 可能是别的路径，两个都看
    const candidates = [CFG.uriLog, '/tmp/sms-uri.log'].filter((v, i, a) => a.indexOf(v) === i);
    const existing = candidates.filter((f) => { try { return fs.existsSync(f); } catch { return false; } });
    const target = existing.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs)[0] || CFG.uriLog;
    try {
        const lines = fs
            .readFileSync(target, 'utf8')
            .trim()
            .split('\n')
            .filter((l) => /^sms:/i.test(l.trim()));
        return lines.length ? lines[lines.length - 1].trim() : '';
    } catch {
        return '';
    }
}

export function parseSmsUri(uri) {
    const m = /^sms:\/\/([^/&?]+).*?body=([^&]*)/i.exec(uri);
    if (!m) return null;
    let body;
    try {
        body = decodeURIComponent(m[2]);
    } catch {
        body = m[2];
    }
    return { number: m[1], body, uri };
}

async function evalInPage(rpc, profileId, expression, pageIndex = undefined) {
    const res = await rpc('profile.pageAction', {
        profileId,
        ...(pageIndex === undefined ? {} : { pageIndex }),
        maxText: 80,
        actions: [{ eval: expression }]
    }, 90000).catch(() => null);
    const done = res?.done || [];
    return String(done.map((d) => d.value ?? '').filter(Boolean).join(' '));
}

const STATE_EXPR =
    "location.href.slice(0,180)+'@@'+document.body.innerText.replace(/\\s+/g,' ').slice(0,700)";

/** 走到 consent 页：二维码分支取短链、crossflow 分支点 Continue，页面没渲染完就继续等。 */
async function walkToConsent(rpc, profileId, url) {
    await rpc('profile.pageAction', { profileId, maxText: 600, actions: [{ goto: url }, { wait: 8000 }] }, 200000).catch((e) => {
        throw new VerifyError(`打开链接失败：${e.message}`, 'goto_failed');
    });

    for (let i = 0; i < 12; i += 1) {
        const state = await evalInPage(rpc, profileId, STATE_EXPR);
        const [href = '', text = ''] = state.split('@@');
        vlog(`state#${i} ${href.slice(0, 90)}`);

        // consent 页正文本身就以 "Loading ..." 开头，不能用 Loading 当否定条件；
        // 只要 URL 落在 consent 且不是 error 页就算到了。
        if (href.includes('devicephoneverification/consent') && !href.includes('/error')) return true;

        const short = /g\.co\/verify\/[A-Za-z0-9_-]+/.exec(state);
        if (short && href.includes('/challenge/iap/qrcode')) {
            log(`二维码分支 → ${short[0]}`);
            await rpc('profile.pageAction', {
                profileId,
                userAgent: CFG.iphoneUA,
                maxText: 200,
                actions: [
                    { goto: `https://${short[0]}` },
                    { wait: 7000 },
                    { eval: "(()=>{const b=[...document.querySelectorAll('button,[role=button],a')].find(e=>/^continue$/i.test((e.innerText||'').trim()));if(!b)return 'no';b.click();return 'ok';})()" },
                    { wait: 8000 }
                ]
            }, 200000).catch((e) => vlog(`短链流程: ${e.message}`));
            continue;
        }
        if (href.includes('crossflowstart') || href.includes('idvphonecontinue')) {
            log('device-check 分支 → Continue');
            // 注意：这里不要切 iPhone UA —— 换成移动布局后按钮结构不同，Continue 点不动
            await rpc('profile.pageAction', {
                profileId,
                maxText: 200,
                actions: [
                    { eval: "(()=>{const b=[...document.querySelectorAll('button,[role=button],a')].find(e=>/continue/i.test((e.innerText||'').trim()));if(!b)return 'no';b.click();return 'ok';})()" },
                    { wait: 6000 },
                    { clickText: 'Continue', optional: true },
                    { wait: 6000 }
                ]
            }, 200000).catch((e) => vlog(`crossflow: ${e.message}`));
            continue;
        }
        if (/signin\/identifier|challenge\/pwd|ServiceLogin/.test(href)) {
            throw new VerifyError(`账号未登录（${href.slice(0, 60)}），需要先登录该环境`, 'signin_required');
        }
        if (/That.s an error|idvphonecontinue\?plt/.test(text) && /\b400\b/.test(text)) {
            throw new VerifyError('挑战已作废（400）', 'challenge_expired');
        }
        await sleep(4000);
    }
    return false;
}

/** 三种点法轮换 + 每轮重新 arm 处理程序；只要出现深链就走。 */
async function clickSendSms(rpc, profileId) {
    const clickers = [
        { clickSelector: "button:has-text('Send SMS')" },
        {
            eval:
                "(()=>{const b=[...document.querySelectorAll('button,[role=button]')].find(e=>/send sms/i.test(e.innerText||''));" +
                "if(!b)return 'no-button';b.click();return 'eval-click';})()"
        },
        {
            eval:
                "(()=>{const b=[...document.querySelectorAll('button,[role=button]')].find(e=>/send sms/i.test(e.innerText||''));" +
                "if(!b)return 'no-button';const r=b.getBoundingClientRect();return JSON.stringify({x:r.x+r.width/2,y:r.y+r.height/2});})()"
        }
    ];

    for (let round = 1; round <= 6; round += 1) {
        if (round > 1) armCapture();
        for (const action of clickers) {
            if (action.eval && round === 1) continue; // 第一轮先用最"原生"的 selector 点击
            let act = action;
            if (action.eval && round >= 3) {
                const box = await evalInPage(rpc, profileId, action.eval);
                if (box && box.startsWith('{')) {
                    const { x, y } = JSON.parse(box);
                    act = { clickAt: { x, y } };
                }
            }
            await rpc('profile.pageAction', {
                profileId,
                userAgent: CFG.iphoneUA,
                maxText: 60,
                actions: [act, { wait: 4500 }]
            }, 120000).catch((e) => vlog(`点击失败: ${e.message}`));
            const captured = readCaptured();
            if (captured) {
                log(`第 ${round} 轮抓到深链`);
                return captured;
            }
        }
        await sleep(2000);
    }
    return '';
}

// ---------------------------------------------------------------- sms sending
export function buildCampaign({ number, body, cc, attempt, deviceIds = [] }) {
    return {
        name: `verify-${number}-${attempt}`,
        group_ids: [],
        device_ids: deviceIds,
        country_codes: cc ? [cc] : [],
        to_numbers_raw: number,
        default_country_code: cc || '',
        text_variants: [body],
        sender_mode: 'distribute',
        text_mode: 'rotate',
        service_center: 'SMS',
        hide_mode: 0,
        hide_wait_min: 1,
        send_gap_sec: 0
    };
}

async function createCampaign(payload) {
    // 关键：JSON 绝不能直接拼进 ssh 命令行 —— 引号/括号/加号会被 shell 层层吃掉，
    // 后台只会看到 "请求体不是合法 JSON"（厂商日志里 7 次 400 就是这个原因）。
    // 统一 base64 传输，服务器端解码写文件。
    const b64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
    await ssh(`printf %s '${b64}' | base64 -d > /tmp/vpay.json && wc -c < /tmp/vpay.json`, 30000, { tries: 2 });
    const out = await ssh(
        'T=$(cat $HOME/.cache/sms.token); curl -s -m 40 -X POST http://127.0.0.1:18080/api/v1/sms/campaigns ' +
        '-H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @/tmp/vpay.json',
        90000
    ).catch((e) => String(e?.message || e));
    return out;
}

async function latestTask() {
    // 读「发送回执」：status 落到终态 + result_code 才可信；
    // sent_sms 只是交到电台，国际号常在 30~90 秒后翻成 failed(smc_unreachable)。
    const out = await ssh(
        'T=$(cat $HOME/.cache/sms.token); curl -s -m 30 "http://127.0.0.1:18080/api/v1/sms/tasks?limit=1" -H "Authorization: Bearer $T"',
        60000
    ).catch(() => '');
    const status = String(/"status":"([^"]+)"/.exec(out)?.[1] || '').toLowerCase();
    const codeMatch = /"result_code":\s*(\d+)/.exec(out);
    const code = codeMatch ? Number(codeMatch[1]) : null;
    const reason = /"reason":"([^"]+)"/.exec(out)?.[1] || null;
    const failed = ['failed', 'error', 'rejected'].includes(status) || code === 1 ||
        /smc_unreachable|fail_sms_not_sent/.test(out);
    const ok = ['delivered', 'sent', 'success'].includes(status) && (code === 0 || code === null) && !failed;
    return {
        raw: out,
        status,
        resultCode: code,
        reason,
        terminal: ok || failed,
        sent: ok,
        failed,
        device: /"device_number":"([^"]+)"/.exec(out)?.[1] || null
    };
}

export async function resolveDeviceId(sn) {
    if (!sn) return null;
    const out = await ssh(
        'T=$(cat $HOME/.cache/sms.token); curl -s -m 30 "http://127.0.0.1:18080/api/v1/frontend/devices?limit=200" -H "Authorization: Bearer $T"',
        60000
    ).catch(() => '');
    const m = new RegExp('"device_id":"(\\d+)"[^}]*?"device_number":"' + sn + '"').exec(out);
    return m ? m[1] : null;
}

export async function sendSms({ number, body }) {
    const plan = [...CFG.countries, null]; // 最后一轮不限制国家（交给平台全网选设备）
    const pinned = await resolveDeviceId(CFG.preferredDevice).catch(() => null);
    if (pinned) log(`优先设备 ${CFG.preferredDevice} (id=${pinned})`);
    for (let attempt = 1; attempt <= CFG.maxSendAttempts; attempt += 1) {
        const cc = plan[(attempt - 1) % plan.length];
        const deviceIds = attempt === 1 && pinned ? [pinned] : [];
        const created = await createCampaign(buildCampaign({ number, body, cc, attempt, deviceIds }));
        if (!/"id"/.test(created)) {
            log(`attempt ${attempt} (${cc || 'any'}) 建批被拒：${created.slice(0, 110)}`);
            await sleep(2500);
            continue;
        }
        // 30 秒内没回执就换设备（4 次轮询：6+8+8+8）
        for (let wait = 0; wait < 4; wait += 1) {
            await sleep(wait === 0 ? 6000 : 8000);
            const task = await latestTask();
            if (task.sent) {
                // 复核：运营商回执会 delivered → failed(smc_unreachable) 二次翻转
                await sleep(15000);
                const confirmed = await latestTask();
                if (confirmed.failed) {
                    log(`attempt ${attempt} (${cc || 'any'}) → 回执复核转 failed（${confirmed.reason || confirmed.status}），换设备`);
                    break;
                }
                log(`attempt ${attempt} (${cc || 'any'}) → 回执 delivered 且稳定，设备 ${task.device}（result_code=${task.resultCode}）`);
                return { ok: true, device: task.device, attempts: attempt, receipt: task.status, resultCode: task.resultCode };
            }
            if (task.failed) {
                log(`attempt ${attempt} (${cc || 'any'}) → 回执 failed（${task.reason || task.status}），换设备`);
                break;
            }
        }
    }
    return { ok: false, attempts: CFG.maxSendAttempts };
}

// -------------------------------------------------------------------- watching
async function findVerifyPageIndex(rpc, profileId) {
    const pages = await pageInfo(rpc, profileId);
    const hit = pages.find((p) => /devicephoneverification|idvphonecontinue|challenge\/iap/.test(p.url || ''));
    return hit ? hit.pageIndex : null;
}

async function watchPage(rpc, profileId, seconds, continueTarget = null) {
    const deadline = Date.now() + seconds * 1000;
    let last = '';
    while (Date.now() < deadline) {
        const index = await findVerifyPageIndex(rpc, profileId);
        if (index === null) return { ok: false, reason: 'tab_closed', page: last };
        const state = await evalInPage(rpc, profileId, "location.pathname+'|'+document.body.innerText.replace(/\\s+/g,' ').slice(0,120)", index);
        last = state;
        if (/devicephoneverification\/success/.test(state) || /Return to your other device/i.test(state)) {
            return { ok: true, page: state };
        }
        if (/idvphonecontinue/.test(state) || /\b400\b|That.s an error/.test(state)) {
            // Google 在验证通过后会跳 /challenge/idvphonecontinue，这个 hop 常因参数不全报 400。
            // 真正的判据是 continue 目标页：出现 "Authentication successful" 即验证通过。
            if (continueTarget) {
                const probe = await rpc('profile.pageAction', {
                    profileId, pageIndex: index, maxText: 400,
                    actions: [{ goto: continueTarget }, { wait: 8000 },
                        { eval: "location.href.slice(0,120)+' || '+document.body.innerText.replace(/\\s+/g,' ').slice(0,200)" }]
                }, 120000).catch(() => null);
                const text = String(((probe?.done || []).map((d) => d.value).filter(Boolean).pop()) || '');
                if (/Authentication successful|authentication was successful/i.test(text)) {
                    return { ok: true, page: text, via: 'continue_target' };
                }
                return { ok: false, reason: 'idv400_and_continue_not_confirmed', page: text || state };
            }
            return { ok: false, reason: 'challenge_expired_400', page: state };
        }
        await sleep(9000);
    }
    return { ok: false, reason: 'timeout', page: last };
}

// ------------------------------------------------------------------------ main
function parseArgs(argv) {
    const args = { url: null, profile: CFG.profile, port: null, dryRun: false };
    const rest = [];
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (a === '--profile') args.profile = argv[++i];
        else if (a === '--port') args.port = Number(argv[++i]);
        else if (a === '--dry-run') args.dryRun = true;
        else if (a === '--verbose') VERBOSE = true;
        else rest.push(a);
    }
    args.url = rest[0] || null;
    try {
        args.continueTarget = new URL(args.url || '').searchParams.get('continue') || null;
    } catch {
        args.continueTarget = null;
    }
    return args;
}

function writeResult(result) {
    try {
        fs.writeFileSync(CFG.resultFile, JSON.stringify(result, null, 2));
    } catch {}
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    if (!args.url) {
        console.error('用法: node scripts/verify-full.mjs "<谷歌验证链接>" [--profile id] [--port n] [--dry-run] [--verbose]');
        process.exit(2);
    }
    const result = { startedAt: new Date().toISOString(), profile: args.profile, url: args.url.slice(0, 80) };

    const port = await discoverPort(args.port);
    const rpc = makeRpc(port);
    log(`studio=127.0.0.1:${port} profile=${args.profile}`);

    armCapture();
    await ensureProfile(rpc, args.profile);
    // 前置自检 + 自动换代理：设备隧道会掉线（同一 SN 前一轮还在、下一轮 rep=1），
    // 拿不到出口就换一条同地区代理重启再试，最多 3 次。
    let egress = '';
    for (let attempt = 1; attempt <= 3 && !egress; attempt += 1) {
        try {
            egress = await verifyEgress(rpc, args.profile);
            if (!(await verifyGoogle(rpc, args.profile))) {
                throw new VerifyError('出口能出网但打不开 accounts.google.com', 'google_unreachable');
            }
        } catch (err) {
            log(`出口不可用（第 ${attempt}/3 次）：${err.message}`);
            if (attempt === 3) throw err;
            const region = process.env.VERIFY_REGION || 'VN';
            await rpc('profile.setProxyRegion', { profileId: args.profile, region }, 60000).catch(() => {});
            await rpc('stop', { profileId: args.profile }, 120000).catch(() => {});
            await sleep(3000);
            await rpc('launch', { profileId: args.profile, force: true }, 240000).catch(() => {});
            for (let i = 0; i < 12; i += 1) {
                await sleep(3000);
                if ((await pageInfo(rpc, args.profile)).length) break;
            }
        }
    }
    log(`浏览器出口 IP ${egress}`);
    result.egress = egress;
    const edgeOk = await ensureEdge();
    log(`phone-edge ${edgeOk ? 'ready' : '不可用'}`);
    result.edgeReady = edgeOk;

    if (!(await walkToConsent(rpc, args.profile, args.url))) {
        writeResult({ ...result, ok: false, stage: 'consent' });
        throw new VerifyError('没能走到 consent 页（挑战可能已过期）', 'consent_failed');
    }
    log('已到 consent，点 Send SMS…');

    const uri = await clickSendSms(rpc, args.profile);
    if (!uri) {
        writeResult({ ...result, ok: false, stage: 'capture' });
        throw new VerifyError('没抓到 sms: 深链（SmsCapture 未接管或点击未触发）', 'capture_failed');
    }
    const parsed = parseSmsUri(uri);
    // 新鲜度校验：文件 mtime 必须晚于本轮启动，否则是上一轮的残留 token
    try {
        const mtime = Math.max(
            ...[CFG.uriLog, '/tmp/sms-uri.log'].filter((f) => fs.existsSync(f)).map((f) => fs.statSync(f).mtimeMs),
            0
        );
        if (mtime && mtime < T0) {
            throw new VerifyError('抓到的是上一轮残留的 sms 深链（非本轮挑战），已拒绝发送', 'stale_capture');
        }
    } catch (err) {
        if (err instanceof VerifyError) throw err;
    }
    if (!parsed) {
        writeResult({ ...result, ok: false, stage: 'parse', uri: uri.slice(0, 120) });
        throw new VerifyError(`深链解析失败: ${uri.slice(0, 120)}`, 'parse_failed');
    }
    log(`号码 ${parsed.number} / 正文 ${JSON.stringify(parsed.body)}（${parsed.body.length} 字符）`);
    Object.assign(result, { number: parsed.number, body: parsed.body });

    if (args.dryRun) {
        log('--dry-run：到此为止，不发短信');
        writeResult({ ...result, ok: true, stage: 'dry-run' });
        return 0;
    }
    if (!edgeOk) throw new VerifyError('phone-edge 不可用，无法代发短信', 'edge_down');

    const sent = await sendSms(parsed);
    result.sent = sent;
    if (!sent.ok) {
        writeResult({ ...result, ok: false, stage: 'send' });
        throw new VerifyError(`短信 ${CFG.maxSendAttempts} 次都没发出去（smc_unreachable）`, 'send_failed');
    }
    log('短信已发出，盯验证页…');
    const watched = await watchPage(rpc, args.profile, CFG.watchSeconds, args.continueTarget);
    result.watch = watched;

    writeResult({ ...result, ok: watched.ok });
    console.log('──────────────── 结果 ────────────────');
    console.log(`号码: ${parsed.number}`);
    console.log(`正文: ${parsed.body}`);
    console.log(`发送: sent_sms（设备 ${sent.device}，第 ${sent.attempts} 次）`);
    console.log(`验证: ${watched.ok ? 'SUCCESS' : `未通过（${watched.reason}）`}`);
    console.log(`耗时: ${elapsed()}`);
    console.log(`结果文件: ${CFG.resultFile}`);
    return watched.ok ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
    main()
        .then((code) => process.exit(code ?? 0))
        .catch((err) => {
            console.error(`[verify ${elapsed()}] 失败: ${String(err?.message || err).split('\n')[0]}`);
            if (VERBOSE && err?.stack) console.error(err.stack);
            process.exit(1);
        });
}
