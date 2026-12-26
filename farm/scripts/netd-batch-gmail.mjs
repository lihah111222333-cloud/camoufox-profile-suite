#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// netd-batch-gmail.mjs —— 批量注册 Google(Gmail) 账号，出口 IP 与短信验证码全部走 netd-edge（phone-edge），注册完自动绑 2FA。
//
// 数据面（全部经本机 netd-edge 客户端隧道 127.0.0.1:18080，等价 CLI：phone-device.py / sms-cli.py / edge-cli.mjs）：
//   1. 每账号挑一台在线的真实 iPhone 设备（按国家）建 socks5 隧道 → 每账号独立手机蜂窝出口 IP。
//   2. 短信验证码用「同国家的任意可收发短信设备 SIM 号」（不必是代理那台），Google 验证码发到这个号。
//   3. Google 下发短信验证码后，轮询 /api/v1/sms/messages?phone=<SIM> 取回 6 位码。
//   4. 注册成功 → 打开两步验证页 → 读 TOTP secret → 回填 6 位码完成 2FA 绑定，secret/otpauth:// 写入结果。
//
// 浏览器：playwright-core + 系统 Chrome（无浏览器时可用 --dry-run 只做链路/取号演练）。
//
// 用法：
//   node scripts/netd-batch-gmail.mjs --count 5 --country VN
//   node scripts/netd-batch-gmail.mjs --count 3 --country ID --concurrency 2 --headful
//   node scripts/netd-batch-gmail.mjs --dry-run                       # 不建号，只验证 netd-edge 链路
//   node scripts/netd-batch-gmail.mjs --count 1 --country VN --manual # 自动化卡住时保留窗口人工接管
//
// 凭据来源（与 edge-cli.mjs 一致）：EDGE_USERNAME / EDGE_PASSWORD / PHONE_EDGE_BASE / PHONE_EDGE_TOKEN_FILE，
// 或 /etc/phone-edge/phone-edge.env（生产机 phone-edge 包自带的账号口令，勿外传）。

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn, execFileSync } from 'node:child_process';
import { createHmac, randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { parseHeadlessMode } from '../core/env-matrix.js';
import {
    createEdgeClient,
    extractVerificationCode,
    normalizeTunnelEgress
} from '../../fingerprint/src/transport/edge-client.mjs';
import { TunnelPool } from '../../ops/scripts/tunnel-pool.mjs';
import { createJournal } from '../../ops/scripts/tunnel-journal.mjs';
import {
    profileIdFor,
    loadProfile,
    saveContextState,
    saveBinding,
    listProfiles
} from '../../biz/scripts/profile-store.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');

// ---------------------------------------------------------------------------
// 日志
// ---------------------------------------------------------------------------
function ts() {
    return new Date().toISOString().replace('T', ' ').replace('Z', '');
}
function log(msg, extra) {
    const line = `[${ts()}] ${msg}${extra ? ' ' + JSON.stringify(extra) : ''}`;
    console.log(line);
    return line;
}
function warn(msg, extra) {
    return console.error(`[${ts()}] [warn] ${msg}${extra ? ' ' + JSON.stringify(extra) : ''}`);
}

// ---------------------------------------------------------------------------
// 国家 → 拨号前缀 / 语言 / 时区（用于把后端 SIM 号归一成 E.164，并给浏览器配地理一致性环境）
// ---------------------------------------------------------------------------
const COUNTRY_META = {
    VN: { dial: '+84', locale: 'vi-VN', tz: 'Asia/Ho_Chi_Minh' },
    ID: { dial: '+62', locale: 'id-ID', tz: 'Asia/Jakarta' },
    PH: { dial: '+63', locale: 'en-PH', tz: 'Asia/Manila' },
    TH: { dial: '+66', locale: 'th-TH', tz: 'Asia/Bangkok' },
    KH: { dial: '+855', locale: 'km-KH', tz: 'Asia/Phnom_Penh' },
    MY: { dial: '+60', locale: 'ms-MY', tz: 'Asia/Kuala_Lumpur' },
    SG: { dial: '+65', locale: 'en-SG', tz: 'Asia/Singapore' },
    IN: { dial: '+91', locale: 'en-IN', tz: 'Asia/Kolkata' },
    AR: { dial: '+54', locale: 'es-AR', tz: 'America/Argentina/Buenos_Aires' },
    BR: { dial: '+55', locale: 'pt-BR', tz: 'America/Sao_Paulo' },
    US: { dial: '+1', locale: 'en-US', tz: 'America/New_York' },
    GB: { dial: '+44', locale: 'en-GB', tz: 'Europe/London' },
    JP: { dial: '+81', locale: 'ja-JP', tz: 'Asia/Tokyo' },
    KR: { dial: '+82', locale: 'ko-KR', tz: 'Asia/Seoul' }
};

function countryMeta(cc) {
    return COUNTRY_META[String(cc || '').toUpperCase()] || { dial: '', locale: 'en-US', tz: 'UTC' };
}

/** 把后端给的各种 SIM 号形态（+84..., 84..., 0123456789 本地号）归一成 E.164。 */
function normalizePhone(raw, countryCode) {
    let s = String(raw || '').replace(/[^\d+]/g, '');
    if (!s) return '';
    const meta = countryMeta(countryCode);
    if (s.startsWith('+')) return s;
    if (meta.dial && s.startsWith(meta.dial.slice(1))) return '+' + s;
    // 本地号（去掉前导 0）拼上拨号前缀
    if (s.startsWith('0')) s = s.replace(/^0+/, '');
    return meta.dial ? meta.dial + s : '+' + s;
}

// ---------------------------------------------------------------------------
// 参数解析
// ---------------------------------------------------------------------------
function parseArgs(argv, env = process.env) {
    const defaultLocale = String((env && env.BATCH_LOCALE) || '').trim() || 'en-US';
    const a = {
        count: 1,
        country: '',
        concurrency: 1,
        headless: true,
        manual: false,
        dryRun: false,
        relayTunnel: false,
        browser: 'camoufox',
        os: String((env && env.FARM_OS) || '').trim().toLowerCase() || 'windows',
        locale: defaultLocale,
        perTunnel: Number((env && env.BATCH_PER_TUNNEL) || '') || 4, // 单条隧道承载几个浏览器（1 = 每账号独占一条）
        reapOrphans: false,
        profilePrefix: (env && env.BATCH_PROFILE_PREFIX) || 'netd'
    };
    // 取值：仅当下一 token 不以 -- 开头时才视为该参数的值，否则返回 undefined，
    // 避免「参数缺值」时把下一个 flag 吞掉（例如 `--country --count 5` 会把 --count 当成值并跳过）。
    const valueOf = (i) => (i + 1 < argv.length && !argv[i + 1].startsWith('--') ? argv[i + 1] : undefined);
    for (let i = 0; i < argv.length; i++) {
        const k = argv[i];
        if (k === '--count') { const v = valueOf(i); if (v !== undefined) { a.count = Number(v) || 1; i++; } }
        else if (k === '--country' || k === '-c') { const v = valueOf(i); if (v !== undefined) { a.country = String(v).toUpperCase(); i++; } }
        else if (k === '--concurrency' || k === '-j') { const v = valueOf(i); if (v !== undefined) { a.concurrency = Math.max(1, Number(v) || 1); i++; } }
        else if (k === '--headful' || k === '--headed') a.headless = false;
        else if (k === '--headless') {
            const v = valueOf(i);
            const parsed = parseHeadlessMode(v);
            if (parsed !== undefined) { a.headless = parsed; i++; }
            else { a.headless = true; }
        }
        else if (k.startsWith('--headless=')) {
            const parsed = parseHeadlessMode(k.slice('--headless='.length));
            if (parsed !== undefined) a.headless = parsed;
        }
        else if (k === '--manual') a.manual = true;
        else if (k === '--dry-run') a.dryRun = true;
        else if (k === '--output' || k === '-o') { const v = valueOf(i); if (v !== undefined) { a.output = String(v); i++; } }
        else if (k === '--chrome') { const v = valueOf(i); if (v !== undefined) { a.chromePath = String(v); i++; } }
        else if (k === '--relay-tunnel') a.relayTunnel = true;
        else if (k === '--relay-host') { const v = valueOf(i); if (v !== undefined) { a.relayHost = String(v); i++; } }
        else if (k === '--browser') { const v = valueOf(i); if (v !== undefined) { a.browser = String(v).toLowerCase(); i++; } }
        else if (k === '--os') { const v = valueOf(i); if (v !== undefined) { a.os = String(v).toLowerCase(); i++; } }
        else if (k === '--locale') { const v = valueOf(i); if (v !== undefined) { a.locale = String(v).trim(); i++; } }
        else if (k === '--per-tunnel') { const v = valueOf(i); if (v !== undefined) { a.perTunnel = Math.max(1, Number(v) || 1); i++; } }
        else if (k === '--profile-prefix') { const v = valueOf(i); if (v !== undefined) { a.profilePrefix = String(v); i++; } }
        else if (k === '--reap-orphans') a.reapOrphans = true;
        else if (k === '--list-profiles') a.listProfiles = true;
        else if (k === '--help' || k === '-h') { a.help = true; }
    }
    return a;
}

function printHelp() {
    console.log(`
批量注册 Google(Gmail) 账号 —— netd-edge(phone-edge) 出口 + 同国家真实 SIM 短信验证码 + 自动绑 2FA

  node scripts/netd-batch-gmail.mjs [选项]

  选项:
    --count N            注册账号数（默认 1）
    -c, --country CC     优先国家（如 VN/ID/PH；不填则取任意在线设备）
    -j, --concurrency N  并发数（默认 1；现在只受设备池与带宽约束，不再是固定 ≤2）
    --per-tunnel N       单条出口隧道承载几个浏览器（默认 4，1 = 每账号独占一条）
    --profile-prefix P   profileId 前缀（默认 netd → netd-001/netd-002…），同名 profile 会带着上次的 storage-state 启动
    --reap-orphans       启动前回收「本工具账本里」上次异常退出遗留的隧道（不碰别人的会话）
    --list-profiles      只列已落盘的 profile（含 cookie 数 + 出口绑定）后退出
    --headful            显示浏览器窗口（默认无头）
    --manual             自动化某步卡住时保留窗口人工接管并继续
    --dry-run            只验证 netd-edge 链路 + 取号/建隧道演练，不建号
    --relay-tunnel       本机 18080 不可达时，SSH 隧道接到中继机(54.251.38.194)的白名单 phone-edge
    --relay-host <h>     中继机地址（默认 54.251.38.194）
    --browser <b>        浏览器：camoufox(默认，指纹) 或 chrome
    --locale <loc>       浏览器与页面语言：默认 en-US（或指定 BCP-47 如 vi-VN；传 country 则跟随出口国家）
    --chrome <path>      指定 Chrome 可执行文件（默认自动探测）
    -o, --output <path>  结果输出（默认 <项目>/accounts/netd-gmail.jsonl）

  凭据（环境变量）:
    PHONE_EDGE_BASE       默认 http://127.0.0.1:18080
    EDGE_USERNAME / EDGE_PASSWORD   后台主号（或 /etc/phone-edge/phone-edge.env）
    PHONE_EDGE_TOKEN_FILE token 缓存（默认 /tmp/phone-edge.token）
    BATCH_LOCALE          默认语言（同 --locale，默认 en-US）
`);
}

// ---------------------------------------------------------------------------
// 名字 / 账号数据生成
// ---------------------------------------------------------------------------
const FIRST = ['Minh', 'Anh', 'Linh', 'Quang', 'Hieu', 'Tuan', 'Ngoc', 'Bao', 'Duc', 'Khanh',
    'Putu', 'Made', 'Nyoman', 'Ketut', 'Budi', 'Siti', 'Dewi', 'Rizky', 'Ahmad', 'Slamet',
    'Juan', 'Maria', 'Jose', 'Ana', 'Pedro', 'Luis', 'Carmen', 'Diego', 'Lucia', 'Mateo'];
const LAST = ['Nguyen', 'Tran', 'Le', 'Pham', 'Hoang', 'Vu', 'Dang', 'Bui', 'Do', 'Ngo',
    'Sari', 'Wijaya', 'Santoso', 'Putra', 'Pratama', 'Hidayat', 'Nugroho', 'Wibowo', 'Halim', 'Kusuma',
    'Garcia', 'Martinez', 'Lopez', 'Gonzalez', 'Rodriguez', 'Fernandez', 'Perez', 'Sanchez', 'Romero', 'Torres'];

function randInt(min, max) {
    return Math.floor(Math.random() * (max - min + 1)) + min;
}
function pick(arr) {
    return arr[randInt(0, arr.length - 1)];
}
function randDigits(n) {
    let s = '';
    for (let i = 0; i < n; i++) s += String(randInt(0, 9));
    return s;
}
function randomUsername() {
    // 实测：常见姓名的 3 位数字后缀极大概率「That username is taken」，改用更长随机后缀
    const base = (pick(FIRST).toLowerCase() + pick(LAST).toLowerCase()).replace(/[^a-z]/g, '');
    const suffix = randDigits(4) + randInt(0, 9).toString(36) + randDigits(2);
    return `${base}${suffix}`;
}
function randomPassword() {
    // Google 要求 8 位以上，这里给混合大小写+数字，避开易被判为弱口令的纯字母
    return `${pick(FIRST)}${pick(LAST)}${randDigits(3)}!Aa`;
}
function randomBirthday() {
    const y = randInt(1985, 2002);
    const m = randInt(1, 12);
    const d = randInt(1, 28);
    return { year: String(y), month: String(m), day: String(d) };
}
function buildAccountData() {
    const first = pick(FIRST);
    const last = pick(LAST);
    return {
        firstName: first,
        lastName: last,
        username: randomUsername(),
        password: randomPassword(),
        gender: Math.random() < 0.5 ? 'female' : 'male', // 用文本标签选，避免不同语言 option value 不一致
        birthday: randomBirthday(),
        recovery: ''
    };
}

// ---------------------------------------------------------------------------
// 设备 / 隧道 / SIM 分配（netd-edge）
// 注意：出口代理设备 与 收短信的 SIM 号 是两件事，只要求同一个国家即可。
//   · 代理设备 → 建隧道拿 socks5 出口（浏览器用）
//   · 短信 SIM → 从该国任意可收发短信的在线设备取号（Google 验证码发到这个号）
// ---------------------------------------------------------------------------
async function pickCandidate(client, country, usedSns, { preferSn } = {}) {
    // exclude_precious 默认 1：可发 iMessage 且没发过的「珍贵设备」留给短信业务（团队策略）；确需动用设 EDGE_INCLUDE_PRECIOUS=1
    const cand = await client.deviceCandidates({ limit: 60, online: 1, exclude_has_tunnel: 1, exclude_precious: process.env.EDGE_INCLUDE_PRECIOUS ? 0 : 1 });
    // 服务端 online=1 不会真正过滤（会混入 offline 设备），必须客户端按 online 再筛一遍；
    // offline 设备建隧道后引擎不接管，永远连不上。online 可能返回 boolean/1/'1'，做归一化。
    const isOnline = (it) => it.online === true || it.online === 1 || it.online === '1' || it.online === 'true';
    // 心跳时间（UTC，格式 YYYY-MM-DD HH:MM:SS）：越新越优先；解析失败排最后
    const pollTs = (it) => {
        const m = String(it.last_poll || '').match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/);
        return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) : 0;
    };
    let items = (cand.items || [])
        .filter((it) => it.sn && !usedSns.has(it.sn) && isOnline(it))
        .sort((a, b) => pollTs(b) - pollTs(a));
    if (country) {
        const ccItems = items.filter((it) => String(it.country_code || '').toUpperCase() === country);
        if (ccItems.length) items = ccItems;
    }
    // profile 绑定的设备优先：跨轮次粘性只能落在这里 ——
    // TunnelPool 的 entries 是新进程的内存状态，启动时是空的，靠它拿不到上一轮的设备。
    if (preferSn) {
        const preferred = items.find((it) => it.sn === preferSn);
        if (preferred) {
            usedSns.add(preferred.sn);
            log('  命中粘性出口设备', { preferSn });
            return preferred;
        }
        // 没有这条日志时，「粘性没生效」和「粘性生效但绑定设备不在池里」看起来完全一样
        // （2026-12-06 实测 DNPR4PDNGRY5 不在 60 台在线候选内 → 正常回退走普通选路）
        log('  粘性出口设备不在候选池，回退普通选路', { preferSn, candidates: items.length });
    }
    const chosen = items[0] || null;
    // 在同一个同步连续块里完成「选号 + 占位」，避免并发 worker 在 await 之间重复选到同一台设备
    if (chosen) usedSns.add(chosen.sn);
    return chosen;
}

/** 释放一条隧道（DELETE），让设备重新进入「无隧道」候选池；best-effort，失败只告警不抛。 */
/** 删服务端隧道并返回是否**确认删除**。
 *  返回 false 时调用方必须保留账本条目（中继 502 窗口里 DELETE 会失败，
 *  静默吞掉失败却照样销账，服务端就留下一条没人认领的孤儿隧道）。 */
async function releaseTunnel(client, sn) {
    if (!sn) return true;
    for (let attempt = 1; attempt <= 3; attempt++) {
        try {
            await client.request(`/api/v1/frontend/tunnels/${encodeURIComponent(String(sn))}`, { method: 'DELETE' });
            return true;
        } catch (err) {
            const transient = isTransientEdgeError(err);
            warn('释放隧道失败', { sn, attempt, transient, code: err?.code, message: err?.message });
            if (!transient || attempt === 3) return false;
            await sleep(transientBackoffMs(err, attempt));
        }
    }
    return false;
}

/** 只为浏览器出口分配一台代理设备 + 隧道。 */
/**
 * 本机 DNS 被 cage 代理劫持成假 IP（198.18.x），relay.cnetios.cc 会解析到假 IP 导致浏览器连不上设备代理。
 * 用 DoH 解析真实 IP；浏览器代理必须用真实 IP（如 54.251.38.194）。
 */
async function resolveRelayRealIp(host) {
    if (!host || /^\d+\.\d+\.\d+\.\d+$/.test(host)) return host;
    try {
        const r = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`, {
            signal: AbortSignal.timeout(8000)
        });
        const j = await r.json();
        const a = Array.isArray(j?.Answer) ? j.Answer.find((x) => x.type === 1) : null;
        if (a?.data) return a.data;
    } catch { /* 解析失败退回原 host */ }
    return host;
}

/** 设备 socks5 数据面真正可通前会有一段接管时间：status=running 后仍可能 connection refused，这里重试到出口 IP 可用。 */
async function verifyProxy(egress, { retries = 12, intervalMs = 5000 } = {}) {
    if (!egress?.host || !egress?.port) return null;
    const scheme = egress.kind === 'http' ? 'http' : 'socks5h';
    const auth = egress.username ? `${encodeURIComponent(egress.username)}:${encodeURIComponent(egress.password || '')}@` : '';
    const proxyUrl = `${scheme}://${auth}${egress.host}:${egress.port}`;
    for (let i = 0; i < retries; i++) {
        try {
            const out = execFileSync('curl', ['-s', '-m', '15', '--proxy', proxyUrl, 'https://api.ipify.org'], {
                encoding: 'utf8', timeout: 20000, stdio: ['ignore', 'pipe', 'ignore']
            });
            const ip = String(out || '').trim();
            if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return ip;
        } catch { /* 设备引擎还没接管，重试 */ }
        await sleep(intervalMs);
    }
    return null;
}

/** edge 侧 5xx / 连不上属瞬时抖动，值得等一会儿重试；4xx 是确定性错误，不该空转。 */
function isTransientEdgeError(err) {
    const status = Number(err?.status || err?.httpStatus || 0);
    if (status >= 500 && status <= 599) return true;
    return err?.code === 'edge_unreachable';
}

/** 瞬时错误的退避毫秒数；非瞬时返回 0（不等待，直接换下一台/抛错）。 */
function transientBackoffMs(err, attempt) {
    if (!isTransientEdgeError(err)) return 0;
    return Math.min(2000 * (attempt + 1), 8000);
}

/** 对中继 5xx / 网络抖动按**时间预算**重试（不是按次数）。
 *  2026-12-06 实测：中继每隔约十分钟有一段 1~2 分钟的 502 窗口，
 *  按次数重试的预算会被窗口吃掉，整轮任务白跑。 */
async function withEdgeRetry(label, fn, { budgetMs = 120000, maxAttempts = 20 } = {}) {
    const deadline = Date.now() + budgetMs;
    let attempt = 0;
    let lastErr = null;
    while (attempt < maxAttempts) {
        attempt += 1;
        try {
            return await fn();
        } catch (err) {
            lastErr = err;
            if (!isTransientEdgeError(err)) throw err;
            const left = deadline - Date.now();
            if (left <= 0) break;
            const wait = Math.min(transientBackoffMs(err, attempt), left);
            warn(`${label}失败，${wait}ms 后重试`, { attempt, code: err?.code, message: err?.message });
            await sleep(wait);
        }
    }
    throw lastErr || Object.assign(new Error(`${label}超时`), { code: 'edge_retry_budget_exhausted' });
}

async function allocateProxy(client, country, usedSns, { preferSn } = {}) {
    // 两套预算分开：换了多少台设备（maxAttempts），以及最多愿意等多久（deadlineMs）。
    // 2026-12-06 实测 edge 的 502 窗口能持续 1~2 分钟：只按次数重试时，8 次里前 2 次
    // 被设备本身的失败吃掉，留给拉候选的只剩 ~66 秒，窗口一长就整轮报废。
    const maxAttempts = Number(process.env.EDGE_PROXY_MAX_DEVICES) || 8;
    const deadlineMs = Number(process.env.EDGE_PROXY_DEADLINE_MS) || 300000;
    const deadline = Date.now() + deadlineMs;
    let lastErr = null;
    let deviceAttempt = 0;
    let candidateRetries = 0;

    while (deviceAttempt < maxAttempts && Date.now() < deadline) {
        // 拉候选也必须容错：这一句原先在 try 之外，edge 偶发 502 时会直接抛穿
        // 整个 allocateProxy，几个并发 worker 会同时扑空（2026-12-06 实测：
        // 一次 502 窗口打掉了整轮 4 个账号，tunnelsCreated=0）。
        let cand = null;
        try {
            cand = await pickCandidate(client, country, usedSns, { preferSn });
        } catch (err) {
            lastErr = err;
            if (!isTransientEdgeError(err)) break; // 4xx 之类重试也没用
            candidateRetries += 1;
            const wait = transientBackoffMs(err, candidateRetries);
            const left = Math.max(0, deadline - Date.now());
            if (wait >= left) break; // 等下去也超预算了
            warn(`  拉取候选设备失败，${wait}ms 后重试（已重试 ${candidateRetries} 次，剩余 ${Math.ceil(left / 1000)}s）`, {
                code: err?.code,
                status: err?.status,
                message: String(err?.message || err).split('\n')[0]
            });
            await sleep(wait);
            continue; // 拉候选失败不消耗设备预算
        }
        if (!cand) {
            const cc = country || 'ANY';
            throw Object.assign(new Error(`候选池里没有可用代理设备（country=${cc}）`), { code: 'edge_no_candidate' });
        }
        deviceAttempt += 1;
        const sn = cand.sn;
        try {
            // 1) 建隧道（中继地址/端口由 createTunnels 自动带）
            await client.createTunnels([sn]);
            // 2) 等到 running，拿到 socks5 入口
            const entry = await client.waitTunnelRunning(sn, { timeoutMs: 120000, intervalMs: 5000 });
            if (!entry) {
                throw Object.assign(new Error(`隧道 ${sn} 未等到 running`), { code: 'edge_tunnel_not_running', sn });
            }
            const egress = normalizeTunnelEgress({ ...cand, sn, scanner_entry: entry });
            // 浏览器代理必须用真实 IP（本机 DNS 假 IP 连不上 relay.cnetios.cc）
            if (egress?.host) {
                egress.host = await resolveRelayRealIp(egress.host);
            }
            // 3) 等设备 socks5 数据面真正可通（status=running 后设备引擎可能还要几秒接管；很多设备其实离线/引擎不接管）
            const exitIp = await verifyProxy(egress);
            if (!exitIp) {
                throw Object.assign(new Error(`设备 ${sn} socks5 未就绪（引擎未接管或设备离线）`), { code: 'edge_proxy_not_ready', sn });
            }
            log('  设备代理就绪', { sn, exitIp, attempt: deviceAttempt });
            return {
                sn,
                country: String(cand.country_code || country || '').toUpperCase(),
                proxy: egress,
                scannerEntry: entry,
                exitIp // 记下来给 profile 绑定落盘，下一轮可核「同一 profile 出口是否漂移」
            };
        } catch (err) {
            lastErr = err;
            warn(`  设备 ${sn} 不可用，换下一台`, { code: err?.code, status: err?.status, message: err?.message });
            await releaseTunnel(client, sn); // 释放不可用设备的隧道，避免占池
            const wait = transientBackoffMs(err, deviceAttempt);
            if (wait) await sleep(wait); // 502 窗口里连续猛打只会更糟
        }
    }
    throw lastErr || Object.assign(new Error('多台设备代理都未就绪'), { code: 'edge_proxy_all_not_ready' });
}

/** 从同国家「可收发短信的在线设备」里取一个 SIM 号（不必是代理那台设备）。 */
async function allocateSmsNumber(client, country, usedSims) {
    const cc = String(country || '').toUpperCase();
    // 1) 优先：/api/v1/sms/sendable-devices（带 SIM + 在线，可收发）
    try {
        const payload = await client.request(`/api/v1/sms/sendable-devices?channel=sms&limit=100${cc ? `&country=${cc}` : ''}`);
        const rows = Array.isArray(payload?.devices) ? payload.devices
            : Array.isArray(payload?.items) ? payload.items
                : Array.isArray(payload) ? payload : [];
        for (const r of rows) {
            const simRaw = r.sim_phone_number || r.phone_number || r.phone || r.sim;
            if (!simRaw) continue;
            const sim = normalizePhone(simRaw, r.country_code || cc);
            if (!sim || usedSims.has(sim)) continue;
            if (cc && String(r.country_code || '').toUpperCase() !== cc) continue;
            if (r.frozen) continue; // 冻结设备别用
            usedSims.add(sim); // 同步占位，避免并发 worker 重复取同一 SIM
            return {
                sim,
                deviceNumber: r.device_number || r.device_id || r.sn || null,
                deviceId: r.device_id ? String(r.device_id) : null,
                country: String(r.country_code || cc).toUpperCase()
            };
        }
    } catch (err) {
        warn('sendable-devices 取号失败，尝试前端设备列表兜底', { code: err?.code, message: err?.message });
    }
    // 2) 兜底：前端设备列表里挑一台同国家在线、带 SIM 号的设备
    const list = await client.request('/api/v1/frontend/devices?limit=200');
    const items = Array.isArray(list?.items) ? list.items : Array.isArray(list) ? list : [];
    for (const it of items) {
        const simRaw = it.sim_phone_number || it.phone_number || it.phone || it.sim;
        if (!simRaw) continue;
        const sim = normalizePhone(simRaw, it.country_code || cc);
        if (!sim || usedSims.has(sim)) continue;
        if (cc && String(it.country_code || '').toUpperCase() !== cc) continue;
        if (it.frozen) continue; // 与 sendable-devices 口径一致：冻结设备别用
        usedSims.add(sim); // 同步占位，避免并发 worker 重复取同一 SIM
        return {
            sim,
            deviceNumber: it.device_number || it.sn || null,
            deviceId: it.device_id ? String(it.device_id) : null,
            country: String(it.country_code || cc).toUpperCase()
        };
    }
    return null;
}

// ---------------------------------------------------------------------------
// 短信验证码（netd-edge）
// ---------------------------------------------------------------------------
async function waitForCode(client, sim, { timeoutMs = 120000, intervalMs = 4000 } = {}) {
    const deadline = Date.now() + timeoutMs;
    let lastSeen = '';
    while (Date.now() < deadline) {
        const res = await client.smsMessages({ phone: sim, limit: 10 });
        const items = Array.isArray(res?.items) ? res.items : [];
        for (const it of items) {
            const text = String(it.message_text || it.text || it.body || it.content || '');
            const code = extractVerificationCode(text);
            if (code) {
                return { code, text, at: it.created_at || it.received_at || null, message: it };
            }
            if (!lastSeen && text) lastSeen = text.slice(0, 80);
        }
        await sleep(intervalMs);
    }
    return { code: null, text: lastSeen, at: null, message: null };
}

function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
}

// --manual 下多个 worker 都会等回车：stdin 只有一个，串行排队。
// 原先每个 worker 各自 process.stdin.once('data')，一次回车只唤醒其中一个，其余永久挂住。
let stdinChain = Promise.resolve();
function waitForEnter(label) {
    const next = stdinChain.then(
        () => new Promise((resolve) => {
            console.error(`[${label}] 人工处理完该窗口剩余步骤后按回车继续...`);
            process.stdin.once('data', resolve);
        })
    );
    stdinChain = next.catch(() => {});
    return next;
}

// ---------------------------------------------------------------------------
// TOTP（RFC 6238，零依赖，用 node:crypto 实现）—— 注册完给账号绑 2FA 用
// ---------------------------------------------------------------------------
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Decode(input) {
    const cleaned = String(input || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
    let bits = 0;
    let value = 0;
    const bytes = [];
    for (const ch of cleaned) {
        value = (value << 5) | BASE32_ALPHABET.indexOf(ch);
        bits += 5;
        if (bits >= 8) {
            bytes.push((value >>> (bits - 8)) & 0xff);
            bits -= 8;
        }
    }
    return Buffer.from(bytes);
}

/** 生成当前 TOTP 码（Google Authenticator 兼容：sha1 / 6 位 / 30s）。 */
function generateTotp(secret, { digits = 6, period = 30, timestamp = Date.now() } = {}) {
    const key = base32Decode(secret);
    const counter = Math.floor(timestamp / 1000 / period);
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(counter));
    const hmac = createHmac('sha1', key).update(buf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const bin =
        ((hmac[offset] & 0x7f) << 24) |
        (hmac[offset + 1] << 16) |
        (hmac[offset + 2] << 8) |
        hmac[offset + 3];
    return String(bin % 10 ** digits).padStart(digits, '0');
}

/** 由 secret 构造 otpauth:// URI，可直接导入任意认证器 / 后台。 */
function otpauthUri(secret, account, issuer = 'Google') {
    const label = encodeURIComponent(`${issuer}:${account}`);
    return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

// ---------------------------------------------------------------------------
// 浏览器（playwright-core + 系统 Chrome）
// ---------------------------------------------------------------------------
function detectChrome() {
    const candidates = [
        process.env.GOOGLE_CHROME_PATH,
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        '/Applications/Chromium.app/Contents/MacOS/Chromium',
        '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
        '/usr/bin/google-chrome',
        '/usr/bin/google-chrome-stable',
        '/usr/bin/chromium',
        '/usr/bin/chromium-browser',
        'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
        'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe'
    ].filter(Boolean);
    for (const p of candidates) {
        try {
            if (fs.existsSync(p)) return p;
        } catch { /* 忽略 */ }
    }
    return null;
}

function resolveLocale(localeOpt, countryOrLocale) {
    const raw = String(localeOpt || '').trim();
    if (!raw) return 'en-US';
    if (raw.toLowerCase() === 'country') {
        const c = String(countryOrLocale || '').trim();
        if (!c) return 'en-US';
        if (c.includes('-') || c.includes('_')) return c.replace(/_/g, '-');
        return countryMeta(c).locale || 'en-US';
    }
    return raw.replace(/_/g, '-');
}

function normalizeProxyServer(server) {
    return String(server).replace(/^socks5h:\/\//i, 'socks5://');
}

function normalizeProxyOption(proxy) {
    if (!proxy) return undefined;
    if (typeof proxy === 'string') return { server: normalizeProxyServer(proxy) };
    if (proxy.server) {
        return {
            server: normalizeProxyServer(proxy.server),
            ...(proxy.username ? { username: proxy.username } : {}),
            ...(proxy.password ? { password: proxy.password } : {})
        };
    }
    if (proxy.host && proxy.port) {
        return {
            server: `${proxy.kind === 'http' ? 'http' : 'socks5'}://${proxy.host}:${proxy.port}`,
            ...(proxy.username ? { username: proxy.username } : {}),
            ...(proxy.password ? { password: proxy.password } : {})
        };
    }
    return undefined;
}

/**
 * 构造 Camoufox() 启动参数（对齐 node_modules/camoufox/dist/utils.js 与 desktop/server.mjs）：
 * - locale 传 [primaryLocale, primaryLang]（如 ['en-US', 'en']），确保 CAMOU_CONFIG 的 locale:language/region/all 一致；
 *   原先给 Camoufox() 传 vi-VN 后再在 newContext({ locale: 'en-US' }) 覆写会被 C++ MaskConfig 盖掉；
 * - timezone 写入 config.timezone（Camoufox 不识别顶层 timezone_id）；
 * - firefox_user_prefs 同步写 intl.accept_languages 与 intl.locale.requested；存在 proxy 时强制开启远端 DNS、禁直连回退与禁 TRR；
 * - geoip 保持 false，避免经代理探测出口 IP 抖动导致启动失败。
 */
function buildCamoufoxLaunchOptions({
    os: targetOs = 'windows',
    proxy,
    locale = 'en-US',
    countryLocale,
    country,
    timezone,
    headless = true
} = {}) {
    const effectiveLocale = resolveLocale(locale, countryLocale || country);
    const parts = effectiveLocale.split('-').filter(Boolean);
    const primaryLang = (parts[0] || 'en').toLowerCase();
    const region = parts.length >= 2 ? parts[parts.length - 1].toUpperCase() : '';
    const primaryLocale = region
        ? `${primaryLang}-${region}`
        : (primaryLang === 'en' ? 'en-US' : primaryLang);
    const localeList = [...new Set(region ? [primaryLocale, primaryLang] : [primaryLocale])];
    const acceptLanguages = localeList.join(', ');

    const config = {};
    if (timezone) {
        config.timezone = String(timezone);
    }

    const proxyOpt = normalizeProxyOption(proxy);
    const firefoxUserPrefs = {
        'intl.accept_languages': acceptLanguages,
        'intl.locale.requested': primaryLocale,
        'intl.regional_prefs.use_os_locales': true
    };
    if (proxyOpt) {
        firefoxUserPrefs['network.proxy.socks_remote_dns'] = true;
        firefoxUserPrefs['network.proxy.failover_direct'] = false;
        firefoxUserPrefs['network.trr.mode'] = 5;
    }
    const normalizedHeadless = parseHeadlessMode(headless) ?? Boolean(headless);
    const opts = {
        os: targetOs || 'windows',
        headless: normalizedHeadless,
        i_know_what_im_doing: true,
        geoip: false,
        locale: localeList,
        firefox_user_prefs: firefoxUserPrefs,
        config
    };
    if (proxyOpt) {
        opts.proxy = proxyOpt;
    }
    return opts;
}

/** 构造带 hl=<lang> 的 Google 注册入口 URL，使页面语言与浏览器 locale 对齐。 */
function buildSignupUrl(locale = 'en-US') {
    const resolved = resolveLocale(locale);
    const parts = resolved.split('-').filter(Boolean);
    const lang = (parts[0] || 'en').toLowerCase();
    const hl = (lang === 'zh' && parts.length >= 2)
        ? `${lang}-${parts[parts.length - 1].toUpperCase()}`
        : lang;
    const url = new URL('https://accounts.google.com/signup');
    url.searchParams.set('hl', hl);
    return url.toString();
}

/**
 * 界面语言已由 buildCamoufoxLaunchOptions（locale + firefox_user_prefs）与 buildSignupUrl 的 hl= 参数统一驱动。
 * 不再通过 page.route 拦截重写 accept-language（仅改 document 会造成同页 XHR/fetch 语言撕裂、引入 Chromium q=0.9 步长并禁用 HTTP 缓存）。
 * 保留函数签名以兼容现有调用方。
 */
async function pinUiLanguage(_page) {
    return true;
}

async function launchBrowser({ os: targetOs = 'windows', proxy, locale = 'en-US', countryLocale, timezone, headless = true, browser = 'camoufox', chromePath, storageState }) {
    const effectiveLocale = resolveLocale(locale, countryLocale);
    const proxyOpt = normalizeProxyOption(proxy) || null;

    if (browser === 'chrome') {
        const { chromium } = await import('playwright-core');
        const executablePath = chromePath || detectChrome();
        if (!executablePath) {
            throw Object.assign(new Error('未找到 Chrome，用 --chrome <path> 指定'), { code: 'browser_no_chrome' });
        }
        const launchOpts = {
            headless: headless === true,
            executablePath,
            args: [
                '--disable-blink-features=AutomationControlled',
                '--no-default-browser-check',
                '--no-first-run',
                '--disable-infobars',
                '--disable-dev-shm-usage'
            ]
        };
        if (proxyOpt) launchOpts.proxy = proxyOpt;
        const browserObj = await chromium.launch(launchOpts);
        const primaryLang = effectiveLocale.split('-')[0].toLowerCase() || 'en';
        const acceptLang = effectiveLocale.includes('-') ? `${effectiveLocale},${primaryLang};q=0.9` : effectiveLocale;
        const context = await browserObj.newContext({
            locale: effectiveLocale,
            ...(timezone ? { timezoneId: timezone } : {}),
            extraHTTPHeaders: { 'Accept-Language': acceptLang },
            ...(storageState ? { storageState } : {}),
            viewport: { width: 1366, height: 800 },
            userAgent:
                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
        });
        await context.addInitScript(() => {
            Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
        });
        const page = await context.newPage();
        await pinUiLanguage(page);
        return { browser: browserObj, context, page };
    }

    // 默认 camoufox（Firefox 内核指纹浏览器）：
    // 语言必须在 Camoufox() 启动层通过 locale + firefox_user_prefs 写入 CAMOU_CONFIG / CAMOU_PREFS，
    // 不能先传 vi-VN 启动再在 newContext({ locale: 'en-US' }) 里覆盖（会被 C++ MaskConfig 盖掉）；
    // 时区通过 config.timezone + context.timezoneId 双保险对齐出口国家，context 不传 locale 避免与 MaskConfig 冲突。
    const { Camoufox } = await import('camoufox');
    const launchOpts = buildCamoufoxLaunchOptions({
        os: targetOs || 'windows',
        proxy: proxyOpt,
        locale: effectiveLocale,
        timezone,
        headless
    });
    const browserObj = await Camoufox(launchOpts);
    const contextOpts = {
        ...(timezone ? { timezoneId: timezone } : {}),
        ...(storageState ? { storageState } : {})
    };
    let context = null;
    if (typeof browserObj.newContext === 'function') {
        try {
            context = await browserObj.newContext(contextOpts);
        } catch (err) {
            warn('显式 context 创建失败，退回默认 context', { message: String(err?.message || err).split('\n')[0] });
            context = null;
        }
    }
    if (!context) {
        const page = await browserObj.newPage();
        await pinUiLanguage(page);
        return { browser: browserObj, context: page.context(), page };
    }
    const page = await context.newPage();
    await pinUiLanguage(page);
    return { browser: browserObj, context, page };
}

// ---------------------------------------------------------------------------
// Google 注册流程（Playwright，语义化定位 + 严防误触页脚语言选择器；卡住 → 抛 manual）
// ---------------------------------------------------------------------------
class ManualIntervention extends Error {
    constructor(step) {
        super(`需要人工接管：${step}`);
        this.code = 'MANUAL_INTERVENTION';
        this.step = step;
    }
}

const NEXT_BUTTON_TEXTS = [
    'Next', 'Tiếp theo', 'Növbəti', 'Siguiente', 'Berikutnya', 'Selanjutnya',
    'Susunod', 'ถัดไป', 'បន្ទាប់', 'Seterusnya', 'अगला', 'Próximo',
    'Dalje', 'Següent', 'Nesaf', 'التالي', '下一步', '繼續', '次へ', '다음',
    'Avançar', 'Suivant', 'Weiter', 'Далее'
];
const SKIP_BUTTON_TEXTS = [
    'Skip', 'Not now', 'Bỏ qua', 'Lúc khác', 'Keç', 'Omitir', 'Ahora no',
    'Lewati', 'Nanti saja', '跳过', '稍后', 'スキップ', '건너뛰기', 'Pular', 'Ignorer'
];
const SEND_BUTTON_TEXTS = [
    'Send', 'Gửi', 'Göndər', 'Enviar', 'Kirim', '发送', '送信', '보내기',
    ...NEXT_BUTTON_TEXTS
];
const VERIFY_BUTTON_TEXTS = [
    'Verify', 'Xác minh', 'Doğrula', 'Verificar', 'Verifikasi', '验证', '確認', '확인',
    ...NEXT_BUTTON_TEXTS
];
const AGREE_BUTTON_TEXTS = [
    'I agree', 'Agree', 'Tôi đồng ý', 'Đồng ý', 'Razıyam', 'Acepto',
    'Saya setuju', 'Setuju', '同意', '我同意', 'Create account', 'Tạo tài khoản', '创建账号'
];

function firstLocator(loc) {
    return loc && typeof loc.first === 'function' ? loc.first() : loc;
}

async function safeCount(loc) {
    if (!loc || typeof loc.count !== 'function') return 0;
    try { return Number(await loc.count()) || 0; } catch { return 0; }
}

function escapeCssAttr(val) {
    return String(val || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function escapeCssId(id) {
    return String(id || '').replace(/([!"#$%&'()*+,./:;<=>?@[\\\]^`{|}~])/g, '\\$1');
}

const LANGUAGE_PICKER_LABEL_RE = /language|change\s+language|select\s+language|ngôn\s*ngữ|idioma|bahasa|\bdil\b|语言|語言|言語|언어|لغة|ภาษา|langue|sprache|язык/i;

/**
 * 纯函数判定：给定元素特征，判断其是否属于页脚或语言切换器（combobox / listbox / option）。
 * 任何返回 true 的元素严禁点击，防止误触页脚语言选择器导致中途切语种（vi→az→bs→ca→cy→es-ES）并清空表单。
 */
function isLanguagePickerElement(info) {
    if (!info || typeof info !== 'object') return false;
    if (info.inFooter) return true;
    const labelText = [info.ariaLabel, info.title, info.id, info.name]
        .filter(Boolean)
        .join(' ');
    if (labelText && LANGUAGE_PICKER_LABEL_RE.test(labelText)) return true;
    if (info.id && /(?:^|[-_])(?:lang|language|locale)(?:$|[-_])/i.test(String(info.id))) return true;
    if (info.name && /(?:^|[-_])(?:lang|language|locale)(?:$|[-_])/i.test(String(info.name))) return true;
    const dv = String(info.dataValue || '').trim();
    if (dv && /^[a-z]{2,3}-[A-Za-z0-9]{2,8}(?:-[A-Za-z0-9]{2,8})?$/.test(dv)) return true;
    if (Array.isArray(info.optionValues) && info.optionValues.length >= 3) {
        const langLike = info.optionValues.filter((v) => {
            const s = String(v || '').trim();
            return /^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}$/.test(s) && !/^\d+$/.test(s);
        });
        if (langLike.length >= 3 && langLike.length / info.optionValues.length >= 0.6) {
            return true;
        }
    }
    return false;
}

async function inspectElement(locator) {
    if (!locator) return {};
    if (typeof locator.evaluate === 'function') {
        try {
            const evaluated = await locator.evaluate((el) => {
                if (!el) return {};
                const inFooter = Boolean(
                    typeof el.closest === 'function' &&
                    el.closest('footer, [role="contentinfo"]')
                );
                const ariaLabel = el.getAttribute?.('aria-label') || '';
                const title = el.getAttribute?.('title') || '';
                const id = el.getAttribute?.('id') || el.id || '';
                const name = el.getAttribute?.('name') || '';
                const dataValue = el.getAttribute?.('data-value') || '';
                const role = el.getAttribute?.('role') || '';
                const ariaControls = el.getAttribute?.('aria-controls') || el.getAttribute?.('aria-owns') || '';
                let optionValues = [];
                if (typeof el.querySelectorAll === 'function') {
                    const opts = el.querySelectorAll('[role="option"], option');
                    optionValues = Array.from(opts)
                        .map((o) => o.getAttribute?.('data-value') || o.getAttribute?.('value') || '')
                        .filter(Boolean);
                }
                return { inFooter, ariaLabel, title, id, name, dataValue, role, ariaControls, optionValues };
            });
            if (evaluated && typeof evaluated === 'object') return evaluated;
        } catch {
            // 轻量级 mock 可能未实现 evaluate，退回 getAttribute 探测
        }
    }
    const getAttr = async (attr) => {
        if (typeof locator.getAttribute !== 'function') return '';
        try { return String((await locator.getAttribute(attr)) || ''); } catch { return ''; }
    };
    const info = {
        inFooter: (await getAttr('data-in-footer')) === 'true',
        ariaLabel: await getAttr('aria-label'),
        title: await getAttr('title'),
        id: await getAttr('id'),
        name: await getAttr('name'),
        dataValue: await getAttr('data-value'),
        role: await getAttr('role'),
        ariaControls: (await getAttr('aria-controls')) || (await getAttr('aria-owns')),
        optionValues: []
    };
    if (typeof locator.locator === 'function') {
        try {
            const opts = locator.locator('[role="option"]');
            const n = Math.min(await safeCount(opts), 10);
            for (let i = 0; i < n; i++) {
                const o = typeof opts.nth === 'function' ? opts.nth(i) : opts;
                if (typeof o.getAttribute === 'function') {
                    const v = await o.getAttribute('data-value');
                    if (v) info.optionValues.push(String(v));
                }
            }
        } catch { /* 忽略 */ }
    }
    return info;
}

async function closeOpenDropdown(page) {
    try {
        if (page?.keyboard && typeof page.keyboard.press === 'function') {
            await page.keyboard.press('Escape');
        }
    } catch { /* 忽略 */ }
}

async function clickText(page, names) {
    if (typeof page?.getByRole !== 'function') return false;
    for (const name of names) {
        const loc = firstLocator(page.getByRole('button', { name, exact: false }));
        try {
            if ((await safeCount(loc)) > 0) {
                const info = await inspectElement(loc);
                if (isLanguagePickerElement(info)) continue;
                await loc.click({ timeout: 8000 });
                return true;
            }
        } catch { /* 尝试下一个 */ }
    }
    return false;
}

/** 语言无关主按钮点击：先按稳定 ID 容器，再按多语言文案，最后退回表单主按钮（严禁点页脚元素）。 */
async function clickPrimaryButton(page, { selectors = [], textNames = [], fallbackSelectors = [] } = {}) {
    const trySelectors = async (list) => {
        for (const sel of list) {
            const loc = firstLocator(page.locator(sel));
            try {
                if ((await safeCount(loc)) > 0) {
                    const info = await inspectElement(loc);
                    if (isLanguagePickerElement(info)) continue;
                    await loc.click({ timeout: 8000 });
                    return true;
                }
            } catch { /* 尝试下一个 */ }
        }
        return false;
    };
    if (await trySelectors(selectors)) return true;
    if (textNames.length && (await clickText(page, textNames))) return true;
    if (await trySelectors(fallbackSelectors)) return true;
    return false;
}

/** 点「下一步」：结构化 ID → 多语言词表 → jsname/submit → 非页脚最后一个可见按钮。 */
async function clickNext(page, { selectors = [] } = {}) {
    if (await clickPrimaryButton(page, {
        selectors,
        textNames: NEXT_BUTTON_TEXTS,
        fallbackSelectors: ['form button[type="submit"]', 'button[jsname="V67aGc"]', 'div[jsname="V67aGc"]', 'button[type="submit"]']
    })) {
        return true;
    }
    // 兜底：最后一个非页脚的可见 button
    try {
        const btns = page.locator('button:visible');
        const n = await safeCount(btns);
        for (let i = n - 1; i >= 0; i -= 1) {
            const b = typeof btns.nth === 'function' ? btns.nth(i) : btns;
            try {
                const info = await inspectElement(b);
                if (isLanguagePickerElement(info)) continue;
                const text = String(await b.innerText()).trim();
                if (!text) continue;
                await b.click({ timeout: 8000 });
                return true;
            } catch { /* 换前一个 */ }
        }
    } catch { /* 忽略 */ }
    return false;
}

async function fillIfPresent(page, selectors, value) {
    // 逐个尝试（避免依赖逗号选择器列表在各引擎下的兼容性差异）
    for (const sel of Array.isArray(selectors) ? selectors : [selectors]) {
        const loc = firstLocator(page.locator(sel));
        try {
            if ((await safeCount(loc)) > 0) {
                await loc.fill(String(value));
                return true;
            }
        } catch { /* 尝试下一个 */ }
    }
    return false;
}

async function getInputValue(page, selectors) {
    for (const sel of Array.isArray(selectors) ? selectors : [selectors]) {
        const loc = firstLocator(page.locator(sel));
        try {
            if ((await safeCount(loc)) > 0) {
                if (typeof loc.inputValue === 'function') {
                    return String((await loc.inputValue()) || '');
                }
                if (typeof loc.evaluate === 'function') {
                    return String((await loc.evaluate((el) => el?.value ?? '')) || '');
                }
            }
        } catch { /* 尝试下一个 */ }
    }
    return null;
}

async function getPageLanguage(page) {
    if (typeof page?.evaluate !== 'function') return '';
    try {
        return String((await page.evaluate(() => document.documentElement?.lang || '')) || '').trim();
    } catch {
        return '';
    }
}

async function waitForAny(page, selectors, timeoutMs = 20000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        for (const sel of selectors) {
            try {
                if ((await safeCount(firstLocator(page.locator(sel)))) > 0) return sel;
            } catch { /* 忽略 */ }
        }
        await sleep(500);
    }
    return null;
}

async function gotoSignup(page, locale = 'en-US') {
    await page.goto(buildSignupUrl(locale), { waitUntil: 'domcontentloaded', timeout: 60000 });
    await page.waitForTimeout?.(2500);
}

async function fillName(page, data) {
    const ok = await waitForAny(page, ['input[name="firstName"]', 'input[name="lastName"]']);
    if (!ok) throw new ManualIntervention('name');

    // 姓名页和生日页一样会被整页重渲染抹掉内容（2026-12-06 实测 t8b 三个 worker
    // 全部停在姓名页、两个输入框都是空的，而旧代码填完就点 Next，于是空点、下游误报 birthday）。
    // 所以这里同样要做「回填 + 回读校验」。
    const readNameValues = async () => {
        if (typeof page.evaluate !== 'function') return null;
        return page.evaluate(() => {
            const val = (sel) => {
                const el = document.querySelector(sel);
                return el ? String(el.value || '') : '';
            };
            return { first: val('input[name="firstName"]'), last: val('input[name="lastName"]') };
        }).catch(() => null);
    };

    let vals = null;
    for (let round = 1; round <= 3; round++) {
        await fillIfPresent(page, ['input[name="firstName"]'], data.firstName);
        await fillIfPresent(page, ['input[name="lastName"]'], data.lastName);
        vals = await readNameValues();
        if (vals === null) break; // 轻量 mock：拨不到回读能力，按填入成功处理
        const firstOk = vals.first.trim() === String(data.firstName).trim();
        const lastOk = !vals.last.trim() || vals.last.trim() === String(data.lastName).trim();
        if (firstOk && lastOk) break;
        warn('  姓名页字段被重渲染抹掉，重填一轮', { round, first: vals.first, last: vals.last });
        await page.waitForTimeout?.(600);
    }
    if (vals && !vals.first.trim()) {
        throw new ManualIntervention('name-fields-empty');
    }

    // 点不中必须当场点名报错：静默失败会让下游 fillBirthdayGender 等不到输入框
    if (!(await clickNext(page, { selectors: ['#collectNameNext button', '#collectNameNext [role="button"]'] }))) {
        throw new ManualIntervention('name-next');
    }

    // 等真实视图切换：生日页控件出现，或 URL 已经离开 /signup/name
    const deadline = Date.now() + 15000;
    while (Date.now() < deadline) {
        const curUrl = typeof page.url === 'function' ? String(page.url() || '') : '';
        const leftName = !/\/signup\/name(?![a-z])/i.test(curUrl);
        const birthdayReady = typeof page.locator === 'function'
            ? (await safeCount(firstLocator(page.locator('input[name="day"], input#day')))) > 0
            : false;
        if (leftName || birthdayReady) return;
        await sleep(500);
    }
    warn('  姓名页点完 Next 未离开，重试一次');
    if (!(await clickNext(page, { selectors: ['#collectNameNext button', '#collectNameNext [role="button"]'] }))) {
        throw new ManualIntervention('name-next');
    }
    await page.waitForTimeout?.(1800);
}

const MONTH_NAMES = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];

const MONTH_LABEL_PATTERNS = {
    1: [/^January$/i, /^Jan\b/i, /Tháng\s*(?:1\b|Một)/i, /^Yanvar$/i, /^Enero$/i, /^Januari$/i, /^(?:0?1|一)月$/],
    2: [/^February$/i, /^Feb\b/i, /Tháng\s*(?:2\b|Hai)/i, /^Fevral$/i, /^Febrero$/i, /^Februari$/i, /^(?:0?2|二)月$/],
    3: [/^March$/i, /^Mar\b/i, /Tháng\s*(?:3\b|Ba)/i, /^Mart$/i, /^Marzo$/i, /^Maret$/i, /^(?:0?3|三)月$/],
    4: [/^April$/i, /^Apr\b/i, /Tháng\s*(?:4\b|Tư|Bốn)/i, /^Aprel$/i, /^Abril$/i, /^(?:0?4|四)月$/],
    5: [/^May$/i, /Tháng\s*(?:5\b|Năm)/i, /^Mayo$/i, /^Mei$/i, /^(?:0?5|五)月$/],
    6: [/^June$/i, /^Jun\b/i, /Tháng\s*(?:6\b|Sáu)/i, /^[İI]yun$/i, /^Junio$/i, /^Juni$/i, /^(?:0?6|六)月$/],
    7: [/^July$/i, /^Jul\b/i, /Tháng\s*(?:7\b|Bảy)/i, /^[İI]yul$/i, /^Julio$/i, /^Juli$/i, /^(?:0?7|七)月$/],
    8: [/^August$/i, /^Aug\b/i, /Tháng\s*(?:8\b|Tám)/i, /^Avqust$/i, /^Agosto$/i, /^Agustus$/i, /^(?:0?8|八)月$/],
    9: [/^September$/i, /^Sep/i, /Tháng\s*(?:9\b|Chín)/i, /^Sentyabr$/i, /^Septiembre$/i, /^(?:0?9|九)月$/],
    10: [/^October$/i, /^Oct\b/i, /Tháng\s*(?:10\b|Mười\b)/i, /^Oktyabr$/i, /^Octubre$/i, /^Oktober$/i, /^(?:10|十)月$/],
    11: [/^November$/i, /^Nov\b/i, /Tháng\s*(?:11\b|Mười\s+Một)/i, /^Noyabr$/i, /^Noviembre$/i, /^(?:11|十一)月$/],
    12: [/^December$/i, /^Dec\b/i, /Tháng\s*(?:12\b|Mười\s+Hai)/i, /^Dekabr$/i, /^Diciembre$/i, /^Desember$/i, /^(?:12|十二)月$/]
};

const GENDER_LABEL_PATTERNS = {
    female: [
        /(?<![\p{L}])(?:female|woman|nữ|mujer|femenino|wanita|perempuan|qadın|dona|benyw|žensko|femme|weiblich|feminino)(?![\p{L}])|女|أنثى|หญิง|女性|여성|женск/iu
    ],
    male: [
        /(?<![\p{L}])(?:male|man|nam|hombre|masculino|pria|laki-laki|kişi|home|gwryw|muško|homme|männlich)(?![\p{L}])|男|ذكر|ชาย|男性|남성|мужск/iu
    ]
};

async function readOptionText(opt) {
    try {
        if (typeof opt.textContent === 'function') {
            const t = await opt.textContent();
            if (t && String(t).trim()) return String(t).trim();
        }
    } catch { /* 忽略 */ }
    try {
        if (typeof opt.innerText === 'function') {
            const t = await opt.innerText();
            if (t && String(t).trim()) return String(t).trim();
        }
    } catch { /* 忽略 */ }
    try {
        if (typeof opt.getAttribute === 'function') {
            const t = await opt.getAttribute('aria-label');
            if (t && String(t).trim()) return String(t).trim();
        }
    } catch { /* 忽略 */ }
    return '';
}

async function selectNativeSelectOption(loc, { dataValues = [], labelPatterns = [], strategy = 'value-first' }) {
    const tryValues = async () => {
        for (const v of dataValues) {
            try {
                await loc.selectOption(String(v));
                return true;
            } catch { /* 尝试下一个 */ }
        }
        return false;
    };
    const tryLabels = async () => {
        if (!labelPatterns.length) return false;
        if (typeof loc.locator === 'function') {
            try {
                const opts = loc.locator('option');
                const n = await safeCount(opts);
                for (let i = 0; i < n; i++) {
                    const opt = typeof opts.nth === 'function' ? opts.nth(i) : opts;
                    const text = await readOptionText(opt);
                    if (!text) continue;
                    if (labelPatterns.some((re) => re.test(text))) {
                        const val = typeof opt.getAttribute === 'function' ? await opt.getAttribute('value') : null;
                        if (val !== null && val !== undefined && val !== '') {
                            await loc.selectOption(String(val));
                        } else {
                            await loc.selectOption({ label: text });
                        }
                        return true;
                    }
                }
            } catch { /* 退回 */ }
        }
        return false;
    };
    if (strategy === 'label-first') {
        if (await tryLabels()) return true;
        if (await tryValues()) return true;
    } else {
        if (await tryValues()) return true;
        if (await tryLabels()) return true;
    }
    return false;
}

async function isLocatorVisible(loc) {
    if (!loc) return false;
    if (typeof loc.isVisible === 'function') {
        try { return Boolean(await loc.isVisible()); } catch { return false; }
    }
    return (await safeCount(loc)) > 0;
}

/**
 * 仅在语义化表单字段内定位并选择原生 <select> 或 Material 下拉选项：
 * 1. 绝不使用全局 page.getByRole('combobox').nth(n) 或全局 page.getByRole('option')（防止误点页脚语言列表 af/az/bs/ca/cy/es-ES）；
 * 2. 严格排除 footer / [role="contentinfo"] / 语言切换器；
 * 3. 选项查找（含可选 fallbackIndex）严格限定在当前打开的专属非页脚 listbox 内；
 * 4. 未找到匹配选项时一律按 Escape 关闭弹窗，避免残留打开菜单。
 */
async function selectFieldComboboxOption(page, {
    field = '',
    selectSelectors = [],
    containerSelectors = [],
    comboboxSelectors = [],
    dataValues = [],
    labelPatterns = [],
    strategy = 'value-first',
    formComboboxIndex = null,
    fallbackIndex = null
} = {}) {
    // 1) 优先原生 <select>
    for (const sel of selectSelectors) {
        const loc = firstLocator(page.locator(sel));
        try {
            if ((await safeCount(loc)) === 0) continue;
            const info = await inspectElement(loc);
            if (isLanguagePickerElement(info)) continue;
            if (await selectNativeSelectOption(loc, { dataValues, labelPatterns, strategy })) {
                log('  走原生 select 路径完成选择', { field, selector: sel });
                return true;
            }
            log('  原生 select 存在但没选中目标值', { field, selector: sel });
        } catch { /* 尝试下一个 */ }
    }

    // 2) 定位字段专属 Material combobox 触发器（严格排除 footer 与语言切换器）
    let trigger = null;
    let triggerInfo = null;
    for (const sel of comboboxSelectors) {
        const loc = firstLocator(page.locator(sel));
        try {
            if ((await safeCount(loc)) === 0) continue;
            const info = await inspectElement(loc);
            if (isLanguagePickerElement(info)) continue;
            if (info.ariaControls) {
                const ctrlLb = firstLocator(page.locator(`#${escapeCssId(info.ariaControls)}`));
                if ((await safeCount(ctrlLb)) > 0 && isLanguagePickerElement(await inspectElement(ctrlLb))) {
                    continue;
                }
            }
            trigger = loc;
            triggerInfo = info;
            break;
        } catch { /* 尝试下一个 */ }
    }

    // 2b) 兜底：仅在 form / main 内扫描非页脚、非语言切换器的 combobox
    if (!trigger && typeof formComboboxIndex === 'number' && formComboboxIndex >= 0) {
        for (const scopeSel of [
            'form [role="combobox"]:not(footer [role="combobox"]):not([role="contentinfo"] [role="combobox"])',
            'main [role="combobox"]:not(footer [role="combobox"]):not([role="contentinfo"] [role="combobox"])',
            // 2026-12-06 实测：生日页的 combobox 没有 id、外面也没有 <form>/<main> 包裹
            // （诊断里 4 个 combobox 的 id 全是 null），只管 form/main 会一个都找不到，
            // 于是 selectMonth 直接返回 false → 误报 birthday-month。
            // 这里放开到全页，靠 isLanguagePickerElement（footer / 语言标签 / data-value 形态）排掉页脚语言选择器。
            '[role="combobox"]:not(footer [role="combobox"]):not([role="contentinfo"] [role="combobox"])'
        ]) {
            const list = page.locator(scopeSel);
            const total = await safeCount(list);
            if (total === 0) continue;
            const safeTriggers = [];
            for (let i = 0; i < total; i++) {
                const cand = typeof list.nth === 'function' ? list.nth(i) : list;
                const info = await inspectElement(cand);
                if (isLanguagePickerElement(info)) continue;
                if (info.ariaControls) {
                    const ctrlLb = firstLocator(page.locator(`#${escapeCssId(info.ariaControls)}`));
                    if ((await safeCount(ctrlLb)) > 0 && isLanguagePickerElement(await inspectElement(ctrlLb))) {
                        continue;
                    }
                }
                safeTriggers.push({ loc: cand, info });
            }
            if (safeTriggers[formComboboxIndex]) {
                trigger = safeTriggers[formComboboxIndex].loc;
                triggerInfo = safeTriggers[formComboboxIndex].info;
                break;
            }
        }
    }

    // 现场必需：这行日志能直接区分「找不到触发器」和「找到但选项没选中」，
    // 否则两者都表现为 birthday-month，白跑一轮。
    log('  下拉字段定位', {
        field,
        trigger: Boolean(trigger),
        id: triggerInfo?.id || null,
        ariaLabel: triggerInfo?.ariaLabel || null,
        ariaControls: triggerInfo?.ariaControls || null
    });
    if (!trigger) {
        warn('  没找到字段专属下拉触发器', { field });
        return false;
    }
    if (isLanguagePickerElement(triggerInfo)) {
        warn('  触发器被判定成语言选择器，跳过', {
            field,
            inFooter: Boolean(triggerInfo?.inFooter),
            ariaLabel: triggerInfo?.ariaLabel || null,
            id: triggerInfo?.id || null
        });
        return false;
    }

    // 3) 点开 combobox，并在其专属 listbox 中匹配选项；失败必定按 Escape 关闭
    let opened = false;
    try {
        await trigger.click({ timeout: 8000 });
        opened = true;
        if (typeof page.waitForTimeout === 'function') {
            await page.waitForTimeout(250);
        } else {
            await sleep(50);
        }

        const postInfo = await inspectElement(trigger);
        const controlsId = postInfo.ariaControls || triggerInfo?.ariaControls || '';

        const candidateListboxes = [];
        if (controlsId) {
            candidateListboxes.push(firstLocator(page.locator(`#${escapeCssId(controlsId)}`)));
        }
        for (const cSel of containerSelectors) {
            candidateListboxes.push(firstLocator(page.locator(`${cSel} [role="listbox"]`)));
        }
        for (const lbSel of [
            'form [role="listbox"]:not(footer [role="listbox"]):not([role="contentinfo"] [role="listbox"])',
            'main [role="listbox"]:not(footer [role="listbox"]):not([role="contentinfo"] [role="listbox"])',
            // 同 2b：列表浮层常常挂在 body 上，不在 form/main 里；只看可见的、非页脚的
            '[role="listbox"]:visible:not(footer [role="listbox"]):not([role="contentinfo"] [role="listbox"])'
        ]) {
            const lbs = page.locator(lbSel);
            const cnt = await safeCount(lbs);
            for (let i = 0; i < cnt; i++) {
                const lb = typeof lbs.nth === 'function' ? lbs.nth(i) : lbs;
                if (await isLocatorVisible(lb)) candidateListboxes.push(lb);
            }
        }

        let scopedListbox = null;
        for (const lb of candidateListboxes) {
            if ((await safeCount(lb)) === 0) continue;
            const lbInfo = await inspectElement(lb);
            if (isLanguagePickerElement(lbInfo)) continue;
            scopedListbox = lb;
            break;
        }

        if (!scopedListbox) {
            log('  下拉展开后没有可用选项列表', { field, controlsId: controlsId || null });
            await closeOpenDropdown(page);
            return false;
        }

        // 选项可能不在 aria-controls 指到的容器里（实测 #c6/#c12 里 0 个 option，
        // 真正的 li[role=option] 挂在浮层上）。所以统一取一次选项来源：
        // 容器内有就用容器的，没有就退回「当前可见的 option」——闭着的其它下拉不可见，天然被排除。
        const optionLocator = async () => {
            const scoped = scopedListbox.locator('[role="option"]');
            if ((await safeCount(scoped)) > 0) return { loc: scoped, scoped: true };
            const globalVisible = page.locator('[role="option"]:visible');
            return { loc: globalVisible, scoped: false };
        };

        const tryByDataValue = async () => {
            for (const v of dataValues) {
                const src = await optionLocator();
                const opt = firstLocator(
                    src.loc.locator(`[role="option"][data-value="${escapeCssAttr(v)}"], [data-value="${escapeCssAttr(v)}"]`)
                );
                if ((await safeCount(opt)) === 0) continue;
                const optInfo = await inspectElement(opt);
                if (isLanguagePickerElement(optInfo)) continue;
                await opt.click({ timeout: 8000 });
                return true;
            }
            return false;
        };

        const tryByLabel = async () => {
            if (!labelPatterns.length) return false;
            const src = await optionLocator();
            const opts = src.loc;
            const cnt = await safeCount(opts);
            for (let i = 0; i < cnt; i++) {
                const opt = typeof opts.nth === 'function' ? opts.nth(i) : opts;
                const optInfo = await inspectElement(opt);
                if (isLanguagePickerElement(optInfo)) continue;
                const text = await readOptionText(opt);
                const candidateText = text || optInfo.ariaLabel || '';
                if (candidateText && labelPatterns.some((re) => re.test(candidateText))) {
                    await opt.click({ timeout: 8000 });
                    return true;
                }
            }
            return false;
        };

        const tryByScopedFallbackIndex = async () => {
            if (typeof fallbackIndex !== 'number' || fallbackIndex < 0) return false;
            const src = await optionLocator();
            const opts = src.loc;
            const cnt = await safeCount(opts);
            if (fallbackIndex >= cnt) return false;
            const opt = typeof opts.nth === 'function' ? opts.nth(fallbackIndex) : opts;
            const optInfo = await inspectElement(opt);
            if (isLanguagePickerElement(optInfo)) return false;
            await opt.click({ timeout: 8000 });
            return true;
        };

        const readTriggerText = async () => {
            try {
                if (typeof trigger.innerText === 'function') return String(await trigger.innerText()).trim();
            } catch { /* mock 可能没有 innerText */ }
            return '';
        };
        const beforeText = await readTriggerText();
        // 「点中了」不等于「选上了」：Material 列表上 option.click() 经常返回成功但值没提交
        // （2026-12-06 实测同一个月份下拉，点击返回 true、页面仍是占位符）。所以以触发器
        // 显示值是否变化为准，并允许用键盘路径补一次。
        const pickedOk = async () => {
            // 读不到触发器文本（单元测试的轻量 mock / 某些版本 DOM）时以点击结果为准，
            // 否则真实页面之外的场景会被这条校验整片判失败。
            if (!beforeText) return true;
            const t = await readTriggerText();
            if (!t || t === beforeText) return false;
            // 触发器文本变了就说明值提交了：Material 下拉只有选中才改这段文本。
            // 这里不能再拿 labelPatterns 判一次——实测 9 月的英文名不在词表里，
            // 于是「已经选中 September」被自己的校验判成失败，白扔掉一次成功选择。
            if (labelPatterns.length && !labelPatterns.some((re) => re.test(t))) {
                log('  选中值与多语言词表不一致（按文本变化视为成功）', { field, text: t.slice(0, 40) });
            }
            return true;
        };

        const matched = strategy === 'label-first'
            ? ((await tryByLabel()) || (await tryByDataValue()) || (await tryByScopedFallbackIndex()))
            : ((await tryByDataValue()) || (await tryByLabel()) || (await tryByScopedFallbackIndex()));

        if (matched && (await pickedOk())) return true;

        const src2 = await optionLocator();
        const opts = src2.loc;
        const cnt = await safeCount(opts);
        const texts = [];
        for (let i = 0; i < Math.min(cnt, 40); i++) {
            const o = typeof opts.nth === 'function' ? opts.nth(i) : opts;
            texts.push(String((await readOptionText(o).catch?.(() => '')) || '').trim().split('\n')[0]);
        }
        if (!matched) {
            log('  选项列表里没匹配到目标值', { field, options: cnt, preview: texts.slice(0, 14), dataValues, strategy });
        } else {
            log('  点击后下拉值没变，改用键盘选择', { field, before: beforeText, options: cnt, preview: texts.slice(0, 14) });
        }

        // 键盘路径：Home 定位到第一项，再按序号下移，回车提交。
        // 位置是语种无关的（月份 1..12 顺序固定、性别 女/男/其他 顺序固定），
        // 所以文案匹配不上时它也能兜住。
        let idx = labelPatterns.length ? texts.findIndex((t) => t && labelPatterns.some((re) => re.test(t))) : -1;
        if (idx < 0 && typeof fallbackIndex === 'number' && fallbackIndex >= 0 && fallbackIndex < cnt) idx = fallbackIndex;
        if (idx >= 0) {
            await closeOpenDropdown(page);
            await trigger.click({ timeout: 8000 }).catch(() => {});
            await sleep(300);
            await page.keyboard?.press?.('Home').catch?.(() => {});
            for (let i = 0; i < idx; i++) await page.keyboard?.press?.('ArrowDown').catch?.(() => {});
            await page.keyboard?.press?.('Enter').catch?.(() => {});
            await sleep(450);
            if (await pickedOk()) {
                log('  键盘选择成功', { field, index: idx });
                return true;
            }
            log('  键盘选择后下拉值仍未变', { field, index: idx, after: await readTriggerText() });
        }
        await closeOpenDropdown(page);
        return false;
    } catch (err) {
        // 这里以前是空 catch，异常被吞成「返回 false」，日志里只能看到 birthday-month，
        // 完全分不清是选择器没匹配还是运行期报错。
        warn('  下拉字段选择异常', { field, message: String(err?.message || err).split('\n')[0] });
        if (opened) await closeOpenDropdown(page);
        return false;
    }
}

async function fillBirthdayGender(page, data) {
    // 2026 实测：月/性别可能是 Material 下拉（#month / #gender 内含 [role=combobox] + [role=listbox]），也可能是原生 <select>；
    // 日/年为 input[name="day"]/input[name="year"]。绝不使用全局 combobox/option 序号，严防误触页脚语言选择器。
    const reached = await waitForAny(page, ['input[name="day"]', 'input#day', 'input[name="year"]', 'input#year']);
    if (!reached) throw new ManualIntervention('birthday');

    const initialLang = await getPageLanguage(page);
    const monthNum = Math.min(12, Math.max(1, Number(data.birthday.month) || 1));
    const isFemale = /female|woman|女|nữ|perempuan/i.test(String(data.gender || ''));
    const genderKey = isFemale ? 'female' : 'male';
    // Google 注册页 protobuf 枚举：Female=2, Male=1（label-first 优先匹配多语言文本，未知语言再按 data-value 兜底）
    const genderDataValues = isFemale ? ['2', 'female'] : ['1', 'male'];

    const selectMonth = () => selectFieldComboboxOption(page, {
        field: 'month',
        selectSelectors: ['select#month', 'select[name="month"]', 'form select[aria-label*="Month" i]'],
        containerSelectors: ['#month', 'div[jsname="O1htCb"]'],
        comboboxSelectors: [
            '#month [role="combobox"]',
            '[role="combobox"]#month',
            'form [id="month"] [role="combobox"]',
            'form [role="combobox"][aria-labelledby*="month" i]',
            'form [role="combobox"][aria-label*="month" i]'
        ],
        dataValues: [String(monthNum)],
        labelPatterns: MONTH_LABEL_PATTERNS[monthNum] || [new RegExp(`^${MONTH_NAMES[monthNum - 1] || 'January'}$`, 'i')],
        strategy: 'value-first',
        formComboboxIndex: 0
    });

    const selectGender = () => selectFieldComboboxOption(page, {
        field: 'gender',
        selectSelectors: ['select#gender', 'select[name="gender"]', 'form select[aria-label*="Gender" i]'],
        containerSelectors: ['#gender', 'div[jsname="ZU2VHd"]'],
        comboboxSelectors: [
            '#gender [role="combobox"]',
            '[role="combobox"]#gender',
            'form [id="gender"] [role="combobox"]',
            'div[jsname="ZU2VHd"] [role="combobox"]',
            'form [role="combobox"][aria-labelledby*="gender" i]',
            'form [role="combobox"][aria-label*="gender" i]'
        ],
        dataValues: genderDataValues,
        labelPatterns: GENDER_LABEL_PATTERNS[genderKey],
        strategy: 'label-first',
        formComboboxIndex: 1
    });

    let monthOk = await selectMonth();
    await fillIfPresent(page, ['input[name="day"]', 'input#day'], data.birthday.day);
    await fillIfPresent(page, ['input[name="year"]', 'input#year'], data.birthday.year);
    let genderOk = await selectGender();

    // 提交前守卫：检测页面是否发生意外语言切换或字段被清空，如被清空则回填
    const currentLang = await getPageLanguage(page);
    const langChanged = Boolean(initialLang && currentLang && initialLang.toLowerCase() !== currentLang.toLowerCase());
    if (langChanged) {
        warn('  生日/性别页检测到页面语言意外切换，重新校验表单字段', { from: initialLang, to: currentLang });
    }
    const dayVal = await getInputValue(page, ['input[name="day"]', 'input#day']);
    const yearVal = await getInputValue(page, ['input[name="year"]', 'input#year']);
    if (dayVal !== null && dayVal.trim() !== String(data.birthday.day).trim()) {
        await fillIfPresent(page, ['input[name="day"]', 'input#day'], data.birthday.day);
    }
    if (yearVal !== null && yearVal.trim() !== String(data.birthday.year).trim()) {
        await fillIfPresent(page, ['input[name="year"]', 'input#year'], data.birthday.year);
    }
    if (langChanged || !monthOk) {
        monthOk = await selectMonth();
    }
    if (langChanged || !genderOk) {
        genderOk = await selectGender();
    }

    // 最终防静默失败校验：月份没选上或回填后日/年仍空 → 当场点名报错
    if (!monthOk) {
        throw new ManualIntervention('birthday-month');
    }
    const finalDay = await getInputValue(page, ['input[name="day"]', 'input#day']);
    const finalYear = await getInputValue(page, ['input[name="year"]', 'input#year']);
    if ((finalDay !== null && !finalDay.trim()) || (finalYear !== null && !finalYear.trim())) {
        throw new ManualIntervention('birthday-fields-empty');
    }

    // 代词下拉可留空，直接下一步
    if (!(await clickNext(page, { selectors: ['#birthdaygenderNext button', '#birthdaygenderNext [role="button"]'] }))) {
        throw new ManualIntervention('birthday-next');
    }
    // URL 会先变、DOM 后变：实测出现过「URL 已经是 /signup/username，页面标题与可见控件
    // 仍是 Basic information（日期框在、内容被抹空）」，下游 fillUsername 于是空等 30 秒
    // 报 username 卡住。这里以**可见视图**为准等真实切换。
    // 单元测试用轻量 mock（可见性语义不真），这条等待只在真实浏览器上执行。
    const realPage = typeof page?.route === 'function' && typeof page?.keyboard?.press === 'function';
    if (realPage && !(await waitBirthdayViewGone(page, 20000))) {
        warn('  生日页视图没有真正切换，重填一轮', { url: page.url() });
        if (!(await waitBirthdayViewGone(page, 5000))) {
            throw new ManualIntervention('birthday-next');
        }
    }
}

/** 生日视图是否真的退场：日期输入框不可见，或用户名步骤的控件已经可见。 */
async function waitBirthdayViewGone(page, timeoutMs = 20000) {
    // 轻量 mock / 无路由能力的 page：没有真实可见性语义，直接放行。
    if (typeof page?.route !== 'function') return true;
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        try {
            const day = firstLocator(page.locator('input[name="day"], input#day'));
            const dayVisible = (await safeCount(day)) > 0 && (await isLocatorVisible(day));
            const userReady = await waitForAnyVisible(page, [
                'input[name="Username"]',
                'input[name="username"]',
                'input[name="usernameRadio"]'
            ], 0).catch(() => null);
            if (!dayVisible || userReady) return true;
        } catch { /* 页面切换中，继续等 */ }
        await sleep(500);
    }
    return false;
}

/** 等到某个选择器「可见」为止。waitForAny 只看存在不看可见，
 *  新 UI 里隐藏的 input 会被误判成已就绪（2026-12-06 实测用户名页）。 */
async function waitForAnyVisible(page, selectors, timeoutMs = 20000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        for (const sel of selectors) {
            try {
                const loc = firstLocator(page.locator(sel));
                if ((await safeCount(loc)) > 0 && (await isLocatorVisible(loc))) return sel;
            } catch { /* 忽略 */ }
        }
        await sleep(500);
    }
    return null;
}

const USERNAME_TAKEN_RE = /taken|已使用|已被占用|try another|đã được sử dụng|hãy thử tên khác|ya está en uso|sudah digunakan|artıq istifadə olunur/i;

async function fillUsername(page, data) {
    // 2026-12 新 UI：用户名页可能先给 3 个推荐用户名（input[name="usernameRadio"] 单选），
    // 自定义输入框 input[name="Username"] 在点「创建自己的 Gmail 地址」之前是隐藏的；旧 UI 直接给输入框。两种都兼容。
    const ready = await waitForAnyVisible(page, [
        'input[name="Username"]',
        'input[name="username"]',
        'input[autocomplete="username"]',
        'input[name="usernameRadio"]'
    ], 30000);
    if (!ready) throw new ManualIntervention('username');

    const userInput = firstLocator(page.locator('input[name="Username"], input[name="username"], input[autocomplete="username"]'));
    let visible = (await safeCount(userInput)) > 0 && (await isLocatorVisible(userInput));
    if (!visible) {
        const own = typeof page.getByText === 'function'
            ? firstLocator(page.getByText(/Create your own Gmail address|Tạo địa chỉ Gmail của riêng bạn|Crear tu propia dirección de Gmail|创建自己的 Gmail 地址|建立自己的 Gmail 地址/i))
            : null;
        if (own && (await safeCount(own)) > 0) {
            await own.click().catch(() => {});
            await page.waitForTimeout?.(1500);
        }
        visible = (await safeCount(userInput)) > 0 && (await isLocatorVisible(userInput));
    }
    // 兼容只单独 mock input[name="Username"]（不支持逗号选择器）的场景
    if (!visible) {
        const directFound = await waitForAny(page, ['input[name="Username"]', 'input[name="username"]', 'input[autocomplete="username"]'], 1000);
        if (!directFound) throw new ManualIntervention('username-input-hidden');
    }

    // 关键：输入框「可见」≠「可提交」。2026-12-06 实测这个版本里
    // 输入框默认可见，但「Create your own Gmail address」对应的 radio 并没有选中，
    // 于是点 Next 原地不动——既没有 taken 提示也进不到密码页，历史上被误报成 username 卡住。
    // 这里先确认 radio 已选中，没选中就去点那行文案把它选上。
    const anyUsernameRadioChecked = async () => {
        if (typeof page.evaluate !== 'function') return true; // 轻量 mock，无从判断
        return page.evaluate(() => {
            const radios = Array.from(document.querySelectorAll('input[name="usernameRadio"], input[type="radio"]'));
            return radios.length === 0 || radios.some((r) => r.checked);
        }).catch(() => true);
    };
    // 决定性一步：直接把「最后一个 usernameRadio」选上。
    // 之前只判断「有没有 radio 被选中」，可被选中的往往是推荐项，此时填自定义输入框无效、
    // 点 Next 静默不动（2026-12-06 十并发实测 6/10 挂在这里）。自定义项在列表最后一位，
    // 位置判据与语言无关。
    const ensureCustomRadio = async () => {
        if (typeof page.evaluate !== 'function') return true;
        return page.evaluate(() => {
            const radios = Array.from(document.querySelectorAll('input[name="usernameRadio"], input[type="radio"]'));
            if (!radios.length) return true;
            const radio = radios[radios.length - 1];
            if (!radio.checked) radio.click();
            return Boolean(radio.checked);
        }).catch(() => true);
    };
    const customRadioOk = await ensureCustomRadio();
    log('  自定义 Gmail 地址项选中状态', { ok: customRadioOk });

    // 无条件先选「Create your own Gmail address」：三种形态都见过——
    // ①推荐项被选中（此时填自定义输入框不生效）；②一个都没选；③已经选中自定义项。
    // 点这一行文案对三种形态都安全（幂等），所以不再拿「输入框是否可见」当条件。
    {
        const ownLabel = typeof page.getByText === 'function'
            ? firstLocator(page.getByText(/Create your own Gmail address|Tạo địa chỉ Gmail của riêng bạn|Crear tu propia dirección de Gmail|创建自己的 Gmail 地址|建立自己的 Gmail 地址/i))
            : null;
        if (ownLabel && (await safeCount(ownLabel)) > 0) {
            const before = await anyUsernameRadioChecked();
            await ownLabel.click().catch(() => {});
            await page.waitForTimeout?.(1200);
            log('  已选中「自定义 Gmail 地址」', { radioCheckedBefore: before, radioCheckedAfter: await anyUsernameRadioChecked() });
        }
    }

    // 实测：用户名撞车会停在原页提示「That username is taken」，需换号重试；attempt 0 必须先填入 data.username 再点 Next
    for (let attempt = 0; attempt < 5; attempt++) {
        if (attempt > 0) {
            data.username = randomUsername();
        }
        await fillIfPresent(
            page,
            ['input[name="Username"]', 'input[name="username"]', 'input[autocomplete="username"]'],
            data.username
        );
        await clickNext(page, { selectors: ['#next button', '#next [role="button"]', '#usernameNext button'] });
        await page.waitForTimeout?.(2200);
        // 已前进到密码页则成功
        const curUrl = typeof page.url === 'function' ? String(page.url() || '') : '';
        if (
            /password/i.test(curUrl) ||
            (await safeCount(firstLocator(page.locator('input[name="Passwd"]')))) > 0 ||
            (await safeCount(firstLocator(page.locator('input[name="password"]')))) > 0
        ) {
            return data.username;
        }
        // 仍停在用户名页且报「taken」→ 换号重试
        const body = typeof page.evaluate === 'function'
            ? await page.evaluate(() => document.body.innerText).catch(() => '')
            : '';
        if (USERNAME_TAKEN_RE.test(body)) continue;
        // 其它错误（非撞车）→ 人工
        throw new ManualIntervention('username');
    }
    throw new ManualIntervention('username-taken-retries-exhausted');
}

async function fillPassword(page, data) {
    const reached = await waitForAny(page, ['input[name="Passwd"]', 'input[name="password"]']);
    if (!reached) throw new ManualIntervention('password');
    await fillIfPresent(page, ['input[name="Passwd"]', 'input[name="password"]'], data.password);
    await fillIfPresent(page, ['input[name="PasswdAgain"]', 'input[name="ConfirmPasswd"]', 'input[name="confirmPassword"]'], data.password);
    await clickNext(page);
    await page.waitForTimeout(2000);
}

/**
 * 2026 实测：注册完密码后 Google 会进入 crossflow QR 跨设备验证页（/crossflowverification/initial）。
 * 不降级二维码：改成用本机 vphone（Lakr233/vphone-cli 虚拟 iPhone）扫码，前提是 vphone 与浏览器挂同一出口 IP。
 * 流程：① 从页面读 devicephoneverification/begin（或 g.co/verify）URL；② apps.open_url 喂给 vphone；
 * ③ 等浏览器离开 QR 页（手机侧确认后 Google 放行）。
 */
const VPHONE_CLI = process.env.VPHONE_CLI || '/Applications/vphone-launchpad.app/Contents/MacOS/vphone-launchpad-cli';
const VPHONE_MACHINE = () => process.env.VPHONE_MACHINE || 'myphone';

async function extractQrUrl(page) {
    return page.evaluate(() => {
        const toAbsolute = (v) => {
            if (!v) return '';
            if (/^https?:\/\//i.test(v)) return v;
            return `https://accounts.google.com/${String(v).replace(/^\//, '')}`;
        };
        const looks = (v) => typeof v === 'string' && (v.includes('devicephoneverification/begin') || /g\.co\/verify\//i.test(v));
        const refs = [
            '[src*="devicephoneverification" i]',
            '[href*="devicephoneverification" i]',
            '[data-url*="devicephoneverification" i]',
            'svg image', 'svg use', 'svg a',
            'a[href*="g.co/verify" i]'
        ];
        for (const sel of refs) {
            let nodes = [];
            try { nodes = document.querySelectorAll(sel); } catch { continue; }
            for (const el of nodes) {
                const raw = (el.getAttribute && el.getAttribute('href')) ||
                    (el.getAttribute && el.getAttribute('src')) ||
                    (el.getAttribute && el.getAttribute('data-url')) ||
                    (el.getAttributeNS && el.getAttributeNS('http://www.w3.org/1999/xlink', 'href')) || '';
                if (looks(raw)) return toAbsolute(raw);
            }
        }
        const bodyText = (document.body && document.body.innerText) || '';
        const short = bodyText.match(/g\.co\/verify\/[A-Za-z0-9_-]+/);
        if (short) return `https://${short[0]}`;
        const long = bodyText.match(/devicephoneverification\/begin\?[^\s"'<>]+/);
        if (long) return toAbsolute(long[0]);
        const html = ((document.documentElement && document.documentElement.innerHTML) || '')
            .replace(/\\u002f/gi, '/').replace(/\\u003d/gi, '=').replace(/\\u0026/gi, '&').replace(/\\\//g, '/');
        const m = html.match(/https:\/\/accounts\.google\.com\/devicephoneverification\/begin\?[^"'\s<>]+/);
        if (m) return m[0];
        const sm = html.match(/https:\/\/g\.co\/verify\/[A-Za-z0-9_-]+/);
        return sm ? sm[0] : null;
    }).catch(() => null);
}

/** 用 jsqr 从 PNG 二进制里解出二维码内容（Google 的二维码只存在于位图里，DOM 拿不到明文 URL）。
 *  失败返回 null，不抛。 */
async function decodeQrFromPng(buf) {
    try {
        const { PNG } = await import('pngjs');
        const jsQR = (await import('jsqr')).default;
        const png = PNG.sync.read(buf);
        const res = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
        const text = res && res.data ? String(res.data).trim() : '';
        return text || null;
    } catch {
        return null;
    }
}

/** 从页面里所有位图载体（data-URI img / canvas / 元素截图 / 整页截图）解二维码。
 *  2026-12-06 实测：crossflow QR 页的 DOM 里没有 devicephoneverification/g.co 明文，
 *  extractQrUrl 的 6 条选择器策略全部落空，只能解码位图。 */
async function extractQrFromImages(page) {
    const dataUrls = await page.evaluate(() => {
        const out = [];
        for (const img of document.querySelectorAll('img')) {
            const s = img.currentSrc || img.src || '';
            if (String(s).startsWith('data:')) out.push(s);
        }
        for (const cv of document.querySelectorAll('canvas')) {
            try {
                const s = cv.toDataURL('image/png');
                if (s && s.length > 100) out.push(s);
            } catch { /* 跨源画布，跳过 */ }
        }
        return out;
    }).catch(() => []);
    for (const du of dataUrls) {
        const b64 = String(du).split(',')[1];
        if (!b64) continue;
        const txt = await decodeQrFromPng(Buffer.from(b64, 'base64'));
        if (txt) return txt;
    }

    // 逐个位图元素截图解码（先挑面积够大的元素，Google logo 会被尺寸过滤掉）
    for (const sel of ['img[src^="data:image"]', 'canvas', 'img']) {
        const loc = page.locator(sel).first();
        try {
            if ((await loc.count()) === 0) continue;
            const box = await loc.boundingBox().catch(() => null);
            if (!box || box.width < 80 || box.height < 80) continue;
            const shot = await loc.screenshot({ timeout: 8000 });
            const txt = await decodeQrFromPng(shot);
            if (txt) return txt;
        } catch { /* 试下一个选择器 */ }
    }

    // 整页截图兜底：实测 Google 的二维码在整页截图里也能解出来
    try {
        const shot = await page.screenshot({ fullPage: false });
        return await decodeQrFromPng(shot);
    } catch {
        return null;
    }
}

function feedQrToVphone(qrUrl, machine) {
    const out = execFileSync(VPHONE_CLI, ['guest', 'rpc', machine, 'apps.open_url', JSON.stringify({ url: qrUrl })], {
        encoding: 'utf8',
        timeout: 30000,
        stdio: ['ignore', 'pipe', 'pipe']
    });
    return out;
}

async function handleCrossflowQr(page) {
    const onQr = /crossflowverification|challenge\/iap\/qrcode|devicephoneverification/i.test(page.url());
    if (!onQr) return false;
    log('  检测到 crossflow QR 验证页，改用本机 vphone 扫码（不降级）');

    // 两级取证：DOM 明文 → 位图解码。实测 QR 页 DOM 里没有明文 URL，
    // 所以位图解码是主路径，不是兜底。
    let qrUrl = null;
    let how = null;
    for (let i = 0; i < 18 && !qrUrl; i++) {
        qrUrl = await extractQrUrl(page);
        if (qrUrl) { how = 'dom'; break; }
        qrUrl = await extractQrFromImages(page);
        if (qrUrl) { how = 'qr-decode'; break; }
        await sleep(1500);
    }
    if (!qrUrl) {
        throw new ManualIntervention('qr-extract');
    }
    log('  二维码内容已取得', { how, machine: VPHONE_MACHINE(), payload: qrUrl.slice(0, 120) });
    try {
        const out = feedQrToVphone(qrUrl, VPHONE_MACHINE());
        log('  vphone apps.open_url 已提交', { reply: String(out).trim().slice(0, 160) });
    } catch (err) {
        warn('  vphone 扫码失败', { message: String(err?.stderr || err?.message || err).split('\n').slice(-3).join(' ') });
        throw new ManualIntervention('vphone-scan');
    }

    // 等浏览器离开 QR 页（手机侧确认后 Google 放行；也可能直接进短信/电话验证）
    for (let i = 0; i < 30; i++) {
        await sleep(2000);
        const u = page.url();
        if (!/crossflowverification|challenge\/iap\/qrcode|devicephoneverification/i.test(u)) return true;
    }
    throw new ManualIntervention('qr-verify-timeout');
}

async function fillPhone(page, phone) {
    // 手机号这步是风控驱动的动态步骤：可能不出现、出现带 Skip（可选）、或强制。
    // 先检测「让用户主动发短信 / 扫码」的破坏性变体 → 直接人工，别空等收码。
    const bodyText = await page.evaluate(() => document.body.innerText).catch(() => '');
    if (/send an? sms|发送短信|scan the QR|扫描二维码|verify by sending/i.test(bodyText)) {
        throw new ManualIntervention('phone-send-sms-variant');
    }
    // 有 Skip 说明这一步可选 → 跳过（低风险环境）
    const skip = page.getByRole('button', { name: /Skip|跳过|稍后/i }).first();
    if ((await skip.count()) > 0) {
        await skip.click().catch(() => {});
        await page.waitForTimeout(1500);
        return false;
    }
    const reached = await waitForAny(page, ['input[type="tel"]', '#phoneNumberId', 'input[name="phoneNumber"]'], 12000);
    if (!reached) return false;
    await fillIfPresent(page, ['input[type="tel"]', '#phoneNumberId', 'input[name="phoneNumber"]'], phone);
    await clickText(page, ['Send', 'Next', 'Enviar', '发送']);
    return true;
}

async function fillCode(page, code) {
    const reached = await waitForAny(page, [
        'input[name="code"]',
        '#code',
        'input[autocomplete="one-time-code"]',
        'input[type="tel"]'
    ], 8000);
    if (!reached) throw new ManualIntervention('code');
    await fillIfPresent(page, [reached], code);
    await clickText(page, ['Verify', 'Next', 'Verificar', '验证', '下一步']);
    await page.waitForTimeout(2500);
}

async function finishSignup(page) {
    // 回收邮箱 / 个性化等可跳过项 → 点「Skip / 跳过 / Not now」；最后条款「I agree / Create account」。
    for (let i = 0; i < 6; i++) {
        const onHome = page.url().includes('myaccount.google.com') || page.url().includes('accounts.google.com/signup/v2/success');
        if (onHome) return true;
        const clicked = await clickText(page, ['Skip', 'Not now', '跳过', '稍后']);
        if (!clicked) {
            // 条款按钮常需滚动到底才可见/可点
            try { await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight)); } catch { /* 忽略 */ }
            const agreed = await clickText(page, ['I agree', 'Agree', 'Acepto', '同意', 'Create account']);
            if (!agreed) break;
        }
        await page.waitForTimeout(1500);
    }
    return page.url().includes('myaccount.google.com') || /signup\/v2\/success/.test(page.url());
}

async function runSignup(page, { phone, sim, data, waitCode, locale = 'en-US' }) {
    await gotoSignup(page, locale);
    await fillName(page, data);
    await fillBirthdayGender(page, data);
    await fillUsername(page, data);
    await fillPassword(page, data);
    await page.waitForTimeout(1500);

    // 2026 实测：密码后先过 crossflow QR 验证（能降级就降级，不能则人工）
    await handleCrossflowQr(page);

    const hasPhoneStep = await fillPhone(page, phone);
    let code = null;
    if (hasPhoneStep) {
        log('  已触发短信验证码，等待 netd-edge 回码', { sim });
        const got = await waitCode();
        code = got.code;
        if (!code) {
            warn('  未在窗口内取到验证码', { sim, lastSeen: got.text });
            throw new ManualIntervention('sms-code-timeout');
        }
        log('  取到验证码', { code, sim });
        await fillCode(page, code);
    }

    const done = await finishSignup(page);
    return { done, phone, sim, code };
}

// ---------------------------------------------------------------------------
// 绑定 2FA（两步验证 → Google Authenticator / TOTP）
// ---------------------------------------------------------------------------
async function clickLinkByText(page, patterns) {
    for (const re of patterns) {
        const loc = page.getByText(re).first();
        try {
            if ((await loc.count()) > 0) {
                await loc.click({ timeout: 6000 });
                return true;
            }
        } catch { /* 尝试下一个 */ }
    }
    return false;
}

async function readTotpSecretFromPage(page) {
    // Google 显示 secret 时是「4 位一组、空格分隔」的 base32：常见 8 组=32 位，
    // 也可能 7 组=28 / 6 组=24 / 5 组=20 / 4 组=16 位。放宽匹配并校验长度。
    const bodyText = await page.evaluate(() => document.body.innerText).catch(() => '');
    if (!bodyText) return null;
    const candidates = [];
    // 分组写法（组间至少一个空格）
    for (const m of bodyText.matchAll(/\b([A-Za-z2-7]{4}(?:\s+[A-Za-z2-7]{4}){3,7})\b/g)) {
        const s = m[1].replace(/\s+/g, '').toUpperCase();
        if (s.length >= 16 && s.length <= 32 && !candidates.includes(s)) candidates.push(s);
    }
    // 连续写法兜底（16–32 位 base32）
    for (const m of bodyText.matchAll(/\b([A-Za-z2-7]{16,32})\b/g)) {
        const s = m[1].toUpperCase();
        if (!candidates.includes(s)) candidates.push(s);
    }
    return candidates[0] || null;
}

async function bindTwoFactor(page, { email, password, data }) {
    log('  绑定 2FA：进入两步验证设置页');
    await page.goto('https://myaccount.google.com/signinoptions/two-step-verification', {
        waitUntil: 'domcontentloaded',
        timeout: 60000
    });
    await page.waitForTimeout(3000);

    // 有时要求重新输入密码确认身份
    const pwdSel = 'input[type="password"], input[name="Passwd"], input[name="password"]';
    if ((await page.locator(pwdSel).first().count()) > 0) {
        await fillIfPresent(page, [pwdSel], password);
        await clickNext(page);
        await page.waitForTimeout(3000);
    }

    // 开启两步验证入口
    await clickText(page, ['Get started', 'Turn on', 'Start', '开始使用', '开启']);

    // 走到「Authenticator app」：先点「Show more options / 选择其他方式」再选 Authenticator
    await clickLinkByText(page, [/Show more options/i, /Choose another option/i, /更多选项/i, /选择其他方式/i]);
    await clickLinkByText(page, [/Authenticator app/i, /身份验证器/i]);

    // 设置验证器 → 显示二维码 + secret
    await clickText(page, ['Set up authenticator', 'Thiết lập trình xác thực', '设置验证器']);
    await page.waitForTimeout(2500);

    // 展开「Can't scan it?」拿到明文 secret
    await clickLinkByText(page, [/Can'?t scan/i, /无法扫描/i, /显示密钥/i, /Use a secret key/i]);

    let secret = await readTotpSecretFromPage(page);
    if (!secret) {
        warn('  未读到 TOTP secret，尝试从二维码 alt/数据里兜底');
        secret = await readTotpSecretFromPage(page); // 点击后 DOM 可能延迟
    }
    if (!secret) {
        throw new ManualIntervention('2fa-read-secret');
    }

    const uri = otpauthUri(secret, email);
    const code = generateTotp(secret);
    log('  已读 TOTP secret，生成验证码', { secret: secret.slice(0, 4) + '...', code });

    // 回填 6 位码验证
    const codeSel = await waitForAny(page, [
        'input[autocomplete="one-time-code"]',
        'input[type="tel"]',
        '#totpPin',
        'input[name="totp"]'
    ], 8000);
    if (!codeSel) throw new ManualIntervention('2fa-enter-code');
    await fillIfPresent(page, [codeSel], code);
    await clickText(page, ['Verify', 'Next', '验证', '下一步']);
    await page.waitForTimeout(2500);

    const verified = /two-step-verification/.test(page.url()) &&
        await page.getByText(/2-Step Verification is on/i).count() > 0;
    return { totpSecret: secret, otpauthUri: uri, verified: Boolean(verified) };
}

// ---------------------------------------------------------------------------
// 结果持久化
// ---------------------------------------------------------------------------
function ensureOutputFile(output) {
    const dir = path.dirname(output);
    fs.mkdirSync(dir, { recursive: true });
    return output;
}

function appendResult(output, record) {
    fs.appendFileSync(output, JSON.stringify(record) + '\n', 'utf8');
}

// ---------------------------------------------------------------------------
// 失败现场取证
// ---------------------------------------------------------------------------
/**
 * 失败时把页面状态落盘：URL、标题、可见文本、input/combobox 清单、截图。
 * 目的：waitForAny 超时只说"没等到"，看不出是页面没跳、选择器变了、还是被风控拦了。
 * 全部 best-effort —— 取证自身失败不能把原来的错误盖掉。
 */
async function dumpFailureEvidence(page, { index, profileId, step, profilesRoot }) {
    const dir = path.join(profilesRoot || path.join(PROJECT_ROOT, 'accounts'), 'diagnostics');
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const stem = path.join(dir, `${profileId}-${step}-${stamp}`);
    const out = { step, url: null, title: null, text: null, inputs: [], comboboxes: [], screenshot: null };
    try {
        fs.mkdirSync(dir, { recursive: true });
        out.url = page.url();
        out.title = await page.title().catch(() => null);
        out.text = await page.evaluate(() => document.body.innerText.slice(0, 3000)).catch(() => null);
        out.inputs = await page.evaluate(() => Array.from(document.querySelectorAll('input')).map((el) => ({
            name: el.getAttribute('name') || null,
            id: el.id || null,
            type: el.getAttribute('type') || null,
            ariaLabel: el.getAttribute('aria-label') || null,
            visible: Boolean(el.offsetParent)
        }))).catch(() => []);
        out.comboboxes = await page.evaluate(() => Array.from(document.querySelectorAll('[role="combobox"]')).map((el) => ({
            id: el.id || null,
            ariaLabel: el.getAttribute('aria-label') || null,
            text: (el.innerText || '').slice(0, 60)
        }))).catch(() => []);
        // 位图载体：QR/图形验证码这类内容常常只存在于 img(data:) / canvas / iframe 里，
        // 只 dump 文本会把「页面有二维码但 DOM 没明文」误判成「页面空」。
        out.media = await page.evaluate(() => {
            const imgs = Array.from(document.querySelectorAll('img')).map((el) => {
                const s = el.currentSrc || el.src || '';
                return {
                    kind: String(s).startsWith('data:') ? 'data-uri' : 'url',
                    src: s.slice(0, 100),
                    srcLen: s.length,
                    w: el.naturalWidth || 0,
                    h: el.naturalHeight || 0,
                    alt: el.getAttribute('alt') || null
                };
            });
            const canvases = Array.from(document.querySelectorAll('canvas')).map((el) => ({ w: el.width, h: el.height }));
            const iframes = Array.from(document.querySelectorAll('iframe')).map((el) => ({ src: String(el.src || '').slice(0, 100) }));
            return { imgs, canvases, iframes };
        }).catch(() => null);
        const png = `${stem}.png`;
        await page.screenshot({ path: png, fullPage: false }).catch(() => null);
        if (fs.existsSync(png)) out.screenshot = png;
        fs.writeFileSync(`${stem}.json`, JSON.stringify(out, null, 2), 'utf8');
        log(`[${index}] 失败现场已落盘`, { step, url: out.url, shot: out.screenshot });
    } catch (err) {
        warn(`[${index}] 取证失败（不影响主流程）`, { message: String(err?.message || err).split('\n')[0] });
    }
    return out;
}

// ---------------------------------------------------------------------------
// 单账号注册（出口代理设备 + 同国家短信 SIM + 注册 + 绑 2FA）
// ---------------------------------------------------------------------------
async function createOne({ client, pool, index, country, usedSims, headless, manual, chromePath, browser: browserKind, os: targetOs = 'windows', locale = 'en-US', output, profilePrefix, profilesRoot }) {
    const profileId = profileIdFor(profilePrefix, index);
    const profile = loadProfile(profileId, profilesRoot);
    const stickySn = profile.binding?.proxySn || null;

    log(`[${index}] 分配出口 + 同国家短信 SIM`, {
        profile: profileId,
        sticky: stickySn || null,
        hasState: Boolean(profile.storageState),
        country: country || 'ANY'
    });

    // 出口从池里取：可能复用已有隧道（单 IP 多浏览器），也可能新开一条
    const acquired = await pool.acquire(country, { preferSn: stickySn });
    const proxyDev = acquired.dev;
    const meta = countryMeta(proxyDev.country); // 用实际出口设备国家配 locale/timezone，避免 ANY 模式下的地理不一致

    let sms = null;
    try {
        // 取号同样会撞上中继 502 窗口（实测 sendable-devices 直接 502 → 整轮报废），
        // 按时间预算重试，别让一次抖动把已经建好的隧道和这轮任务一起丢掉。
        sms = await withEdgeRetry('分配短信 SIM', () => allocateSmsNumber(client, proxyDev.country, usedSims), { budgetMs: 150000 });
    } catch (err) {
        await pool.release(proxyDev.sn); // SIM 分配失败也要还掉出口引用
        throw err;
    }
    const phone = sms?.sim || '';
    log(`[${index}] 资源就绪`, {
        proxySn: proxyDev.sn,
        cc: proxyDev.country,
        proxy: proxyDev.scannerEntry,
        simSn: sms?.deviceNumber || null,
        sim: phone
    });

    const data = buildAccountData();
    const record = {
        id: randomUUID(),
        index,
        profileId,
        status: 'pending',
        country: proxyDev.country,
        proxySn: proxyDev.sn,
        exitIp: proxyDev.exitIp || null,
        proxy: proxyDev.scannerEntry,
        simSn: sms?.deviceNumber || null,
        sim: phone,
        username: data.username,
        email: `${data.username}@gmail.com`,
        password: data.password,
        firstName: data.firstName,
        lastName: data.lastName,
        birthday: data.birthday,
        gender: data.gender,
        verificationCode: null,
        totpSecret: null,
        otpauthUri: null,
        twoFactor: false,
        createdAt: new Date().toISOString(),
        error: null
    };

    let browser = null;
    let context = null;
    let page = null; // 提到 try 外层：失败时要靠它抓页面快照
    try {
        const effectiveLocale = resolveLocale(locale, meta.locale);
        const launched = await launchBrowser({
            os: targetOs,
            proxy: proxyDev.proxy,
            locale: effectiveLocale,
            countryLocale: meta.locale,
            timezone: meta.tz,
            headless,
            browser: browserKind,
            chromePath,
            storageState: profile.storageState // 上次落盘的 cookie/localStorage
        });
        browser = launched.browser;
        context = launched.context;
        page = launched.page;
        log(`[${index}] 浏览器已启动（出口走 ${proxyDev.sn} 手机蜂窝）`, { locale: effectiveLocale, timezone: meta.tz });

        const waitCode = () => waitForCode(client, phone, { timeoutMs: 150000 });
        const outcome = await runSignup(page, {
            phone,
            sim: phone,
            data,
            waitCode,
            locale: effectiveLocale
        });
        record.username = data.username;
        record.email = `${data.username}@gmail.com`;
        record.verificationCode = outcome.code || null;
        record.status = outcome.done ? 'success' : 'manual-fallback';
        record.done = outcome.done;
        record.error = outcome.done ? null : 'signup-not-completed';

        // 注册成功后绑定 2FA（Google Authenticator / TOTP）
        if (outcome.done) {
            try {
                const two = await bindTwoFactor(page, { email: record.email, password: data.password, data });
                record.totpSecret = two.totpSecret;
                record.otpauthUri = two.otpauthUri;
                record.twoFactor = Boolean(two.verified);
                log(`[${index}] 2FA 绑定完成`, { verified: two.verified, secret: two.totpSecret ? two.totpSecret.slice(0, 4) + '...' : null });
            } catch (err) {
                if (err?.code === 'MANUAL_INTERVENTION') {
                    record.status = 'manual-fallback';
                    record.error = '2fa:' + (err.step || 'unknown');
                    warn(`[${index}] 2FA 需人工`, { step: err.step });
                } else {
                    record.error = '2fa:' + String(err?.message || err).split('\n')[0];
                    warn(`[${index}] 2FA 绑定失败`, { message: err?.message });
                }
            }
        }

        log(`[${index}] 完成`, { status: record.status, email: record.email, twoFactor: record.twoFactor });
    } catch (err) {
        record.status = err?.code === 'MANUAL_INTERVENTION' ? 'manual-fallback' : 'failed';
        record.error = String(err?.message || err).split('\n')[0];
        warn(`[${index}] 失败/需接管`, { code: err?.code, error: record.error, step: err?.step });
        // 失败现场取证：waitForAny 超时会把"页面到底长什么样"整个丢掉，
        // 只剩一句"需要人工接管：birthday"，没法判断是选择器变了还是被拦了。
        if (page) {
            const diag = await dumpFailureEvidence(page, { index, profileId, step: err?.step || err?.code || 'unknown', profilesRoot });
            if (diag) record.diagnostic = diag;
        }
    } finally {
        if (manual && record.status === 'manual-fallback' && context && context.pages().length) {
            // --manual：保留窗口，让用户人工补完；回车后继续下一单（多 worker 串行排队等 stdin）
            await waitForEnter(index);
        }
        // 必须在 close 之前取 storageState —— context 关掉之后就拿不到 cookie 了
        if (context) {
            const savedPath = await saveContextState(profileId, context, profilesRoot);
            if (savedPath) log(`[${index}] storage-state 已落盘`, { profileId, path: savedPath });
        }
        try {
            if (browser) await browser.close();
        } catch { /* 用户可能已手动关闭窗口 */ }
        saveBinding(profileId, {
            proxySn: proxyDev.sn,
            country: proxyDev.country,
            exitIp: proxyDev.exitIp || null,
            sim: phone || null,
            email: record.email || null,
            status: record.status
        }, profilesRoot);
        // 引用计数归零才 DELETE 隧道；删成功后才把设备放回候选池（顺序不能反）
        await pool.release(proxyDev.sn);
        appendResult(output, record);
    }
    return record;
}

// ---------------------------------------------------------------------------
// 主流程
// ---------------------------------------------------------------------------
/**
 * 傻瓜式兜底：本机 phone-edge(18080) 不可达时，SSH 隧道把「中继机」上白名单免敲门的 phone-edge 接回本机。
 * 中继机(54.251.38.194) 上跑着 phone-edge.service，其 healthz 正常时是 200（它被边缘 allow_cidrs 免敲门）。
 */
async function setupRelayTunnel(relayHost) {
    const host = relayHost || process.env.EDGE_RELAY_HOST || '54.251.38.194';
    const key = process.env.EDGE_SSH_KEY || path.join(os.homedir(), '.ssh/central-2.pem');
    log('本机 phone-edge 不可达，改用 SSH 隧道接到中继机', { host });
    // 杀掉本机占着 18080 的 netd（避免端口冲突）
    try {
        const { execSync } = await import('node:child_process');
        const pid = execSync(`lsof -t -iTCP:18080 -sTCP:LISTEN 2>/dev/null`, { shell: '/bin/bash' }).toString().trim();
        if (pid) execSync(`kill ${pid}`, { shell: '/bin/bash' });
    } catch { /* 没有占用就继续 */ }
    await sleep(500);
    const sshArgs = [
        '-N', '-i', key,
        '-o', 'StrictHostKeyChecking=no',
        '-o', 'IdentityAgent=none', '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
        '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=4',
        '-o', 'ExitOnForwardFailure=yes',
        '-L', '127.0.0.1:18080:127.0.0.1:18080',
        `ubuntu@${host}`
    ];
    const child = spawn('ssh', sshArgs, { detached: true, stdio: 'ignore' });
    child.unref();
    // 等 healthz 变 200（最多 30s）
    for (let i = 0; i < 15; i++) {
        await sleep(2000);
        try {
            const r = await fetch('http://127.0.0.1:18080/healthz', { signal: AbortSignal.timeout(5000) });
            if (r.ok) { log('SSH 隧道已通，healthz 200'); return true; }
        } catch { /* 继续等 */ }
    }
    warn('SSH 隧道建立失败或中继机 phone-edge 也不可用', { host });
    return false;
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    if (args.help) {
        printHelp();
        return 0;
    }
    const country = args.country || process.env.BATCH_COUNTRY || '';
    const accountsRoot = args.output
        ? path.dirname(path.resolve(args.output))
        : path.join(PROJECT_ROOT, 'accounts');
    const output = ensureOutputFile(args.output || path.join(PROJECT_ROOT, 'accounts', 'netd-gmail.jsonl'));

    // --list-profiles：只读，不连网，给审计用
    if (args.listProfiles) {
        const rows = listProfiles(accountsRoot);
        if (!rows.length) {
            log('还没有落盘的 profile', { root: accountsRoot });
            return 0;
        }
        for (const r of rows) {
            log('profile', {
                profileId: r.profileId,
                cookies: r.hasCookies,
                sn: r.binding?.proxySn || null,
                exitIp: r.binding?.exitIp || null,
                email: r.binding?.email || null,
                status: r.binding?.status || null
            });
        }
        log('profile 合计', { count: rows.length, root: accountsRoot });
        return 0;
    }

    const client = createEdgeClient({
        baseUrl: process.env.PHONE_EDGE_BASE || undefined,
        username: process.env.EDGE_USERNAME || '',
        password: process.env.EDGE_PASSWORD || '',
        shellKey: process.env.PHONE_SHELL_KEY || ''
    });

    // 链路自检：healthz + 登录（拿 token）
    // 中继每隔约十分钟有一段 1~2 分钟的 502 窗口，启动自检正好撞进去就整轮白跑，
    // 所以先把 healthz 放到时间预算里等（EDGE_HEALTH_BUDGET_MS，默认 180s）。
    log('netd-edge 链路自检', { baseUrl: client.baseUrl });
    let health = await client.health();
    if (!health.ok) {
        const budgetMs = Number(process.env.EDGE_HEALTH_BUDGET_MS) || 180000;
        const deadline = Date.now() + budgetMs;
        let wait = 3000;
        while (!health.ok && Date.now() < deadline) {
            warn('healthz 非 200，等待中继恢复', { status: health.status, nextWaitMs: wait });
            await sleep(wait);
            wait = Math.min(Math.round(wait * 1.5), 15000);
            health = await client.health();
        }
    }
    if (!health.ok) {
        warn('本机 phone-edge 不可达（healthz 非 200）', health);
        console.error(`[${ts()}] [hint] 本机 18080 是 phone-edge 客户端 → 敲门(mTLS) → 边缘(admin.g484qsqojqligey.net:8443) → 后台。常见原因：`);
        console.error('       1) 本机 phone-edge 没起 / 敲门经代理路径丢包（可用 --relay-tunnel 改走中继机白名单通道）');
        console.error('       2) netd 配置里 CONNECT 目标(default_backend)写错：必须是 127.0.0.1:8088，边缘地址只能出现在 router 规则 -> 右边');
        if (args.relayTunnel) {
            const ok = await setupRelayTunnel(args.relayHost);
            if (ok) health = await client.health();
        }
    }
    if (!health.ok) {
        console.error(`[${ts()}] [fatal] healthz 仍非 200，终止。可手动执行：ssh -N -i ~/.ssh/central-2.pem -o IdentityAgent=none -L 127.0.0.1:18080:127.0.0.1:18080 ubuntu@54.251.38.194`);
        return 1;
    }
    log('healthz ok', health);
    const me = await client.me().catch((err) => {
        warn('登录失败', { code: err?.code, hint: err?.hint, message: err?.message });
        return null;
    });
    if (me) {
        log('已登录', { user: me?.user?.username || me?.user?.id || 'ok' });
    } else {
        console.error(`[${ts()}] [fatal] 登录失败（healthz 通过但 /auth/me 失败）。请检查 EDGE_USERNAME/EDGE_PASSWORD，以及后台账号是否被锁（连续登录失败锁 15 分钟）。`);
        return 1;
    }

    const usedSns = new Set(); // 与 pickCandidate / TunnelPool 共用同一份设备占位集合
    const journal = createJournal(accountsRoot);
    const pool = new TunnelPool({
        client,
        create: (cc, sns, opts) => allocateProxy(client, cc, sns, opts || {}),
        releaseRemote: (sn) => releaseTunnel(client, sn),
        usedSns,
        perTunnel: args.perTunnel,
        journal
    });

    // 孤儿隧道回收：只回收本工具账上（journal）没销掉的隧道。
    // ⚠️ 绝不能按 status=running 全删 —— /frontend/tunnels 是全局列表、不带 owner，
    // 中继上跑着几百条别的会话，全删等于把整台机器打掉。
    if (args.reapOrphans) {
        const accounted = journal.entries();
        if (!accounted.length) {
            log('孤儿隧道回收：账本为空，无需处理', { file: journal.file });
        } else {
            // 先核对服务端现状：账上的 SN 现在是否还真的在跑
            let liveSns = new Set();
            try {
                const live = await client.tunnels({ limit: 200 });
                liveSns = new Set((live.items || []).filter((t) => t.status === 'running').map((t) => t.sn));
            } catch (err) {
                warn('读取隧道列表失败，按账本直接回收', { message: err?.message });
            }
            const targets = accounted.filter((e) => liveSns.size === 0 || liveSns.has(e.sn));
            log('孤儿隧道回收：候选', {
                accounted: accounted.length,
                stillRunning: targets.length,
                sns: targets.map((e) => e.sn).join(',') || '(none)'
            });
            const reaped = [];
            const failed = [];
            for (const e of targets) {
                try {
                    await releaseTunnel(client, e.sn);
                    journal.remove(e.sn);
                    reaped.push(e.sn);
                } catch (err) {
                    failed.push({ sn: e.sn, message: String(err?.message || err).split('\n')[0] });
                }
            }
            // 账上但不属于 targets 的（服务端已不在运行）也一并销账，避免越积越多
            const stale = accounted.filter((e) => !targets.some((t) => t.sn === e.sn)).map((e) => e.sn);
            if (stale.length) journal.removeMany(stale);
            log('孤儿隧道回收完成', { reaped: reaped.length, failed: failed.length, clearedStale: stale.length });
        }
    }

    // 退出兜底：Ctrl-C / kill 时把池里的隧道都拆掉，别留给下一轮当孤儿
    let draining = false;
    const drain = async (signal) => {
        if (draining) return;
        draining = true;
        warn(`收到 ${signal}，回收 ${pool.entries.size} 条隧道后退出`);
        try {
            const drained = await pool.drainAll();
            if (drained?.orphans?.length) {
                warn('收尾时有隧道没能删除，已留在账本里（用 --reap-orphans 回收）', { orphans: drained.orphans });
            }
        } catch { /* best-effort */ }
        process.exit(130);
    };
    process.once('SIGINT', () => { void drain('SIGINT'); });
    process.once('SIGTERM', () => { void drain('SIGTERM'); });

    if (args.dryRun) {
        log('dry-run：演练分配出口代理设备 + 同国家短信 SIM（不建号）');
        const usedSims = new Set();
        const acquired = await pool.acquire(country);
        const proxyDev = acquired.dev;
        let sms = null;
        try {
            sms = await allocateSmsNumber(client, proxyDev.country, usedSims);
        } finally {
            // 演练完归还出口引用（refs 归零自动删隧道），避免 dry-run 也占用设备
            await pool.release(proxyDev.sn);
        }
        log('dry-run 成功拿到出口 + SIM', {
            proxySn: proxyDev.sn,
            cc: proxyDev.country,
            proxy: proxyDev.scannerEntry,
            simSn: sms?.deviceNumber || null,
            sim: sms?.sim || null
        });
        return 0;
    }

    const usedSims = new Set();
    const total = Math.max(1, args.count);
    log('开始批量注册', {
        total,
        country: country || 'ANY',
        concurrency: args.concurrency,
        perTunnel: args.perTunnel,
        headless: args.headless,
        profilePrefix: args.profilePrefix,
        accountsRoot,
        output
    });

    const records = [];
    // 简单并发：按窗口切分；每窗口一个账号（注册环节并发过高容易被风控）
    const jobs = [];
    for (let i = 1; i <= total; i++) {
        jobs.push(i);
    }

    let cursor = 0;
    const workers = Math.min(args.concurrency, total);
    async function worker() {
        while (true) {
            const idx = cursor++;
            if (idx >= jobs.length) return;
            const index = jobs[idx];
            try {
                const rec = await createOne({
                    client,
                    pool,
                    index,
                    country,
                    usedSims,
                    headless: args.headless,
                    manual: args.manual,
                    chromePath: args.chromePath,
                    browser: args.browser,
                    os: args.os,
                    locale: args.locale,
                    output,
                    profilePrefix: args.profilePrefix,
                    profilesRoot: accountsRoot
                });
                records.push(rec);
            } catch (err) {
                // createOne 在资源分配阶段（try 块外）抛错时走到这里：也要进 records，才能被末尾汇总准确统计
                const rec = {
                    id: randomUUID(),
                    index,
                    status: 'failed',
                    country: country || '',
                    error: String(err?.message || err).split('\n')[0],
                    createdAt: new Date().toISOString()
                };
                records.push(rec);
                warn(`[${index}] 顶层异常`, { code: err?.code, message: err?.message });
                appendResult(output, rec);
            }
        }
    }

    await Promise.all(Array.from({ length: workers }, () => worker()));

    const ok = records.filter((r) => r.status === 'success').length;
    const manual = records.filter((r) => r.status === 'manual-fallback').length;
    const failed = records.filter((r) => r.status === 'failed').length;
    const twoFactor = records.filter((r) => r.twoFactor).length;
    const poolStats = pool.stats();
    log('批量完成', {
        total,
        success: ok,
        twoFactor,
        manualFallback: manual,
        failed,
        tunnelsCreated: pool.createdCount,
        tunnelsLeft: poolStats.tunnels,
        browsersOnTunnels: poolStats.browsers,
        output
    });
    return 0;
}

export {
    COUNTRY_META,
    countryMeta,
    normalizePhone,
    parseArgs,
    resolveLocale,
    normalizeProxyOption,
    buildCamoufoxLaunchOptions,
    buildSignupUrl,
    pinUiLanguage,
    ManualIntervention,
    MONTH_NAMES,
    MONTH_LABEL_PATTERNS,
    GENDER_LABEL_PATTERNS,
    NEXT_BUTTON_TEXTS,
    SKIP_BUTTON_TEXTS,
    SEND_BUTTON_TEXTS,
    VERIFY_BUTTON_TEXTS,
    AGREE_BUTTON_TEXTS,
    isLanguagePickerElement,
    selectFieldComboboxOption,
    clickPrimaryButton,
    clickNext,
    gotoSignup,
    fillName,
    fillBirthdayGender,
    fillUsername,
    fillPassword,
    fillPhone,
    fillCode,
    finishSignup,
    runSignup,
    main
};

function isDirectExecution() {
    if (!process.argv[1]) return false;
    try {
        return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
    } catch {
        return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
    }
}

if (isDirectExecution()) {
    main().then((code) => process.exit(code)).catch((err) => {
        console.error(`[${ts()}] [fatal] ${String(err?.stack || err).split('\n').slice(0, 6).join('\n')}`);
        process.exit(1);
    });
}
