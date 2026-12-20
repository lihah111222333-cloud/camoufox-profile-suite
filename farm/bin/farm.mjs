#!/usr/bin/env node
/**
 * farm/bin/farm.mjs —— 批量注册 CLI
 *
 *   node farm/bin/farm.mjs list                      列出全部目标
 *   node farm/bin/farm.mjs list --sku exchange       按 SKU 过滤
 *   node farm/bin/farm.mjs plan --targets mexc --count 3
 *   node farm/bin/farm.mjs validate --targets mexc,gate
 *   node farm/bin/farm.mjs run --targets mexc --count 2 --dry-run
 *   node farm/bin/farm.mjs run --targets mexc --count 2 --countries US,GB --concurrency 2
 */

import fs from 'node:fs';
import { listTargets, listSkus } from '../core/registry.js';
import { runFarm, buildPlan, validateTargets } from '../core/runner.js';
import { EmailPool } from '../core/email-pool.js';
import { ProxyPool } from '../core/proxy-pool.js';
import { parseHeadlessMode } from '../core/env-matrix.js';

function loadProxyList(args) {
    const proxies = [];
    const fromArg = list(args.proxy);
    if (fromArg) proxies.push(...fromArg);
    const fromEnv = list(process.env.FARM_PROXIES);
    if (fromEnv) proxies.push(...fromEnv);
    const proxyFile = args['proxy-file'] || process.env.FARM_PROXY_FILE;
    if (proxyFile) {
        const raw = fs.readFileSync(proxyFile, 'utf8');
        for (const line of raw.split(/\r?\n/)) {
            const t = line.trim();
            if (t && !t.startsWith('#')) proxies.push(t);
        }
    }
    return proxies.length ? [...new Set(proxies)] : null;
}

function cmdPoolImport(args) {
    const file = args.file || args._[1];
    if (!file) {
        console.error('❌ 请指定导入文件：node farm/bin/farm.mjs pool-import --file accounts/netd-gmail.jsonl');
        return 1;
    }
    const pool = new EmailPool(args['email-pool'] || process.env.FARM_EMAIL_POOL_PATH || undefined);
    const res = pool.importFromFile(file);
    console.log(JSON.stringify({ ...res, pool: pool.stats() }, null, 2));
    return 0;
}

function cmdPoolStatus(args) {
    const pool = new EmailPool(args['email-pool'] || process.env.FARM_EMAIL_POOL_PATH || undefined);
    const st = pool.stats();
    console.log(JSON.stringify({
        ...st,
        accounts: pool.list().map((a) => ({
            email: a.email,
            provider: a.provider,
            country: a.country,
            status: a.status,
            hasState: Boolean(a.storageStatePath),
            usedBy: a.usedBy
        }))
    }, null, 2));
}

async function cmdCheckProxies(args) {
    const proxies = loadProxyList(args);
    if (!proxies || proxies.length === 0) {
        console.error('❌ 请通过 --proxy / --proxy-file / FARM_PROXIES 提供出口列表');
        return 1;
    }
    const pool = new ProxyPool({
        proxies,
        minHealthy: Number(args['min-healthy'] || 3),
        log: (m) => console.log(m)
    });
    const stats = await pool.checkAll({ concurrency: Number(args.concurrency || 4) });
    console.log(JSON.stringify(stats, null, 2));
    return stats.healthy > 0 ? 0 : 1;
}

function parseArgs(argv) {
    const out = { _: [] };
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (!a.startsWith('--')) { out._.push(a); continue; }
        const key = a.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('--')) { out[key] = next; i += 1; }
        else out[key] = true;
    }
    return out;
}

const list = (v) => (v ? String(v).split(',').map((s) => s.trim()).filter(Boolean) : null);

function cmdList(args) {
    const sku = args.sku;
    const rows = listTargets({ sku, tier: args.tier });
    console.log(`\n目标总数: ${rows.length}${sku ? `  (sku=${sku})` : ''}\n`);
    console.log('ID'.padEnd(14), 'SKU'.padEnd(10), 'TIER'.padEnd(9), '手机介入'.padEnd(11), '验证码'.padEnd(20), 'LOCALE');
    console.log('-'.repeat(92));
    for (const t of rows) {
        console.log(
            t.id.padEnd(14), String(t.sku).padEnd(10), String(t.tier).padEnd(9),
            String(t.phoneStage).padEnd(11), String(t.captcha).padEnd(20), t.label
        );
    }
    console.log('\n按 SKU 分布:');
    for (const [k, v] of Object.entries(listSkus())) console.log(`  ${String(k).padEnd(10)} ${v.length} 个: ${v.join(', ')}`);
    console.log('');
}

function cmdPlan(args) {
    const targets = list(args.targets) || ['mexc'];
    const plan = buildPlan({ targets, count: Number(args.count || 1), countries: list(args.countries) || ['US'] });
    console.log(JSON.stringify({ planned: plan.length, plan }, null, 2));
}

function cmdValidate(args) {
    const targets = list(args.targets) || ['mexc'];
    const problems = validateTargets(targets);
    if (problems.length === 0) { console.log(`✅ 校验通过: ${targets.join(', ')}`); return 0; }
    console.error('❌ 校验失败:');
    for (const p of problems) console.error('  - ' + p);
    return 1;
}

async function cmdContract(args) {
    const { checkContract } = await import('../core/contract.js');
    const targets = list(args.targets);
    const withList = list(args.with) || [];
    const deps = {
        sms: withList.includes('sms') || args.sms === 'netd' || process.env.FARM_SMS === 'netd',
        captcha: withList.includes('captcha') || Boolean(process.env.FARM_CAPTCHA),
        mailbox: withList.includes('mailbox') || Boolean(process.env.MAILBOX_WORKER_URL && process.env.MAILBOX_INGEST_SECRET)
    };
    const r = checkContract({ targets, deps });
    console.log('\n=== 契约预检（声明 × 注入） ===');
    console.log('依赖注入: ' + JSON.stringify(deps));
    for (const [kind, c] of Object.entries(r.coverage)) {
        if (typeof c !== 'object') continue;
        console.log(
            `  ${kind.padEnd(9)} 声明 ${String(c.declaredTargets).padStart(2)}/${c.totalTargets}  注入 ${c.injected ? 'Y' : 'N'}`
            + (c.sample.length ? `  示例: ${c.sample.slice(0, 3).join(',')}` : '')
        );
    }
    if (r.missingSelector.length) {
        console.log(`  \u672a\u5b9a\u4e49\u9009\u62e9\u5668\u952e: ${r.missingSelector.length}`);
        r.missingSelector.slice(0, 5).forEach((m) => console.log('    - ' + m));
    }
    if (r.blockers.length) {
        console.log('\n阻断项:');
        r.blockers.forEach((b) => console.log('  - ' + b));
    }
    if (r.warnings.length) {
        console.log('\n告警:');
        r.warnings.forEach((w) => console.log('  - ' + w));
    }
    console.log(r.blockers.length ? `\n结论: ${r.blockers.length} 项阻断，不允许启动\n` : '\n结论: 契约齐备\n');
    return r.blockers.length ? 1 : 0;
}

function resolveCliHeadless(args) {
    if (!args) return undefined;
    const parsed = parseHeadlessMode(args.headless);
    if (parsed !== undefined) return parsed;
    if (args.headful === true || args.headed === true) return false;
    return undefined;
}

/**
 * 统一的浏览器启动参数：trace/probe/run 必须完全一致，否则同一目标在不同命令下结论不同。
 * 关键三点：socks5h 改写为 socks5（Firefox 不认前者）、远端 DNS + 防直连泄漏、完整 locale 数组显式给定（由 Camoufox C++ 同步生成 Wire/DOM/Intl）。
 */
async function startProbeProfile(profileId, proxy, country, extra = {}) {
    const { createAndStartProfile } = await import('../../fingerprint/src/camoufox/profile.js');
    const { buildEnvSlice, normalizeLocaleList, resolveDefaultHeadless } = await import('../core/env-matrix.js');
    const {
        os: extraOs,
        headless: extraHeadless,
        locale: extraLocale,
        firefox_user_prefs: extraFirefoxPrefs,
        ...restExtra
    } = extra || {};
    const targetOs = extraOs || process.env.FARM_OS || null;
    const env = buildEnvSlice({ country, profileId, index: 0, locale: extraLocale || null, os: targetOs });
    const localeList = extraLocale ? normalizeLocaleList(extraLocale) : env.languages;
    const headless = resolveDefaultHeadless(extraHeadless);
    const p = proxy ? String(proxy).replace(/^socks5h:\/\//i, 'socks5://') : null;
    const mergedFirefoxPrefs = {
        ...(extraFirefoxPrefs || {}),
        'network.proxy.socks_remote_dns': true,
        'network.proxy.failover_direct': false,
        'network.trr.mode': 5,
    };
    const mgr = await createAndStartProfile(profileId, p, {
        os: env.os,
        headless,
        geoip: false,
        locale: localeList.length ? localeList : env.languages,
        timezoneId: env.timezone,
        humanize: false,
        ...restExtra,
        firefox_user_prefs: mergedFirefoxPrefs,
    });
    return mgr;
}

async function cmdTrace(args) {
    const { traceTarget, formatTrace } = await import('../core/trace.js');
    const { TARGETS } = await import('../core/registry.js');
    const { buildEnvSlice } = await import('../core/env-matrix.js');
    const { generateIdentity } = await import('../core/identity.js');
    const targets = list(args.targets) || ['figma'];
    const proxy = String(args.proxy || '').split(',')[0] || '';
    const country = String(args.countries || 'US').split(',')[0];
    console.log(`trace 开始  targets=${targets.join(',')}  country=${country}  出口=${proxy ? proxy.replace(/:[^:@/]+@/, ':***@') : '(直连)'}`);
    const mgr = await startProbeProfile(`trace-${Date.now()}`, proxy, country, {
        ...(args.os ? { os: args.os } : {}),
        ...(resolveCliHeadless(args) !== undefined ? { headless: resolveCliHeadless(args) } : {}),
    });
    const results = [];
    try {
        for (const [i, id] of targets.entries()) {
            const target = TARGETS[id];
            if (!target) { console.log(`  [${id}] 未知目标`); continue; }
            const env = buildEnvSlice({ country, profileId: `trace-${i}`, index: i });
            const identity = generateIdentity({ country, seed: `${id}-${i}` });
            identity.email = `${identity.localpart}@${args['email-domain'] || process.env.FARM_EMAIL_DOMAIN || 'example.com'}`;
            const page = await mgr.getPage();
            const tr = await traceTarget({ page, target, env, identity, deps: { log: () => {} } });
            console.log('\n' + formatTrace(tr));
            results.push(tr);
        }
        const summary = {};
        for (const r of results) summary[r.cls] = (summary[r.cls] || 0) + 1;
        console.log('\n=== trace 汇总 ===');
        console.log(JSON.stringify(summary));
        if (args.json) console.log(JSON.stringify(results, null, 2));
    } finally {
        await mgr.stop?.();
    }
}

async function cmdProbe(args) {
    const { probeAll, formatProbeTable } = await import('../core/probe.js');
    const targets = list(args.targets);
    const proxy = String(args.proxy || '').split(',')[0] || '';
    console.log(`探活开始  proxy=${proxy ? proxy.replace(/:[^:@/]+@/, ':***@') : '(直连)'}  targets=${targets ? targets.length : 'all'}`);
    const mgr = await startProbeProfile(`probe-${Date.now()}`, proxy, String(args.countries || 'US').split(',')[0], {
        ...(args.os ? { os: args.os } : {}),
        ...(resolveCliHeadless(args) !== undefined ? { headless: resolveCliHeadless(args) } : {}),
    });
    try {
        const page = await mgr.getPage();
        // 出口国别先校验：请求国家与实际出口不一致时，站点侧地域结论一律不可信
        const { checkExitCountry } = await import('../core/probe.js');
        const expected = String(args.countries || 'US').split(',')[0];
        const exitInfo = await checkExitCountry(page, expected);
        console.log('出口校验: ' + JSON.stringify(exitInfo));
        if (exitInfo.match === false) {
            console.log(`⚠️ 出口国家不符：请求 ${exitInfo.expectedCountry}，实际 ${exitInfo.actualCountry}（${exitInfo.ip}）—— 地域相关结论作废`);
        }
        const res = await probeAll({
            page, targets,
            log: (r) => console.log(`  ${String(r.target).padEnd(13)} ${String(r.cls).padEnd(18)} ${r.err || ''}`)
        });
        console.log('\n=== 结构分型汇总 ===');
        console.log(JSON.stringify(res.summary));
        console.log('\n' + formatProbeTable(res.rows));
        if (args.json) console.log('\n' + JSON.stringify(res, null, 2));
    } finally {
        await mgr.stop?.();
    }
}

/** 组装邮箱池：worker 取信通道 + SQLite 池状态。缺配置返回 undefined（下游 fail-fast 报缺注入） */
async function buildMailboxPool(args, log = () => {}) {
    const workerUrl = args['mailbox-url'] || process.env.MAILBOX_WORKER_URL;
    const secret = args['mailbox-secret'] || process.env.MAILBOX_INGEST_SECRET;
    if (!workerUrl || !secret) return undefined;
    const { createWorkerMailboxReader } = await import('../core/adapters/mailbox-reader.mjs');
    const { createMailboxPool } = await import('../core/adapters/mailbox-pool.mjs');
    const reader = createWorkerMailboxReader({ baseUrl: workerUrl, secret, log });
    return createMailboxPool({
        dbPath: args['mailbox-db'] || process.env.MAILBOX_DB,
        readMailbox: reader.readMailbox,
        reader, // 带上快照能力，取码时可排除发码前已存在的旧信
    });
}

/** 登录并落盘会话：farm login --target figma --email X [--password Y] [--proxy P] */
async function cmdLogin(args) {
    const { loginAndSaveSession, saveSessionState, sessionPathFor } = await import('../core/session.mjs');
    const { TARGETS } = await import('../core/registry.js');
    const targetId = String(args.target || '').toLowerCase();
    const target = TARGETS[targetId];
    if (!target) { console.error('未知目标: ' + targetId); return 1; }

    // 账号来源：命令行 > accounts/<target>.jsonl 的最新一条
    let email = args.email;
    let password = args.password;
    if (!email || !password) {
        try {
            const fs = await import('node:fs');
            const path = await import('node:path');
            const f = path.join(process.cwd(), 'accounts', `${targetId}.jsonl`);
            const rows = fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
            const last = rows.filter((r) => !email || r.email === email).pop();
            if (last) { email = email || last.email; password = password || last.password; }
        } catch { /* 没有账号文件 */ }
    }
    // 纯 OTP 登录的站（canva/perplexity）没有可用密码，只要邮箱就够
    if (!email) { console.error('缺账号：--email/--password，或先让注册成功写入 accounts/' + targetId + '.jsonl'); return 1; }

    const proxy = String(args.proxy || '').split(',')[0] || null;
    const country = String(args.countries || 'VN').split(',')[0];
    // 必须给足窗口尺寸：过小会触发站点的响应式布局，导航按钮被收进汉堡菜单，
    // 于是 button:has-text("Sign In") 匹配数为 0（perplexity 实测：同一选择器在
    // 1360x768 下命中、在默认小窗口下 0 匹配）。
    // 窗口给足 + 尊重 target.forceLocale：
    //  · 窗口过小会触发响应式布局，导航按钮被收进汉堡菜单（button:has-text("Sign In") 0 匹配）；
    //  · locale 会同时改 Accept-Language 与 navigator.language，站点据此渲染界面语言，
    //    越南出口默认给 vi-VN → 越南语界面 → 英文选择器全失配。
    //    run 流程早已用 options.locale || target.forceLocale，cmdLogin 之前漏了这层。
    const loginExtra = {
        window: [1360, 768],
        ...(args.os ? { os: args.os } : {}),
        ...(resolveCliHeadless(args) !== undefined ? { headless: resolveCliHeadless(args) } : {}),
    };
    if (target.forceLocale) loginExtra.locale = target.forceLocale;
    const mgr = await startProbeProfile(`login-${targetId}-${Date.now()}`, proxy, country, loginExtra);
    try {
        const page = await mgr.getPage();
        const loginUrl = args.url || target.loginUrl;
        if (!loginUrl) { console.error('该目标未声明 loginUrl，请用 --url 指定'); return 1; }
        // 取码通道：邮箱二次验证是这些站的常态（digitalocean 首次登录、canva/perplexity 纯 OTP），
        // 不注入 readMailbox 就只能停在验证步、拿不到可用会话。
        let readMailbox = null;
        let readLink = null;
        if (process.env.MAILBOX_WORKER_URL && process.env.MAILBOX_INGEST_SECRET) {
            const { createWorkerMailboxReader } = await import('../core/adapters/mailbox-reader.mjs');
            const reader = createWorkerMailboxReader({
                baseUrl: process.env.MAILBOX_WORKER_URL,
                secret: process.env.MAILBOX_INGEST_SECRET,
                log: (m) => console.log(m),
            });
            readMailbox = (opts) => reader.readMailbox(opts);
            // 邮件链接登录（notion）：站点不发码只发链接，需要 readLink
            readLink = (opts) => reader.readLink(opts);
        } else {
            console.log('[session] 未配置 MAILBOX_WORKER_URL/INGEST_SECRET，无法自动填码');
        }
        const r = await loginAndSaveSession({
            page, loginUrl, email, password,
            selectors: target.loginSelectors || {},
            successUrlPatterns: target.successUrlPatterns || ['/files', '/dashboard', '/home'],
            readMailbox,
            readLink,
            linkMatch: target.linkMatch || target.loginLinkMatch || null,
            log: (m) => console.log(m),
        });
        // 验证结果回写账本：注册成功 ≠ 能登录，口径要求只认「能登录」。
        // 账本是 append-only 的 jsonl，这里读全量→改匹配行→原子写回。
        const markVerified = async (verified) => {
            try {
                const fs = await import('node:fs');
                const p = await import('node:path');
                const f = p.join(process.cwd(), 'accounts', `${targetId}.jsonl`);
                if (!fs.existsSync(f)) return;
                const rows = fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
                let hit = null;
                for (let i = rows.length - 1; i >= 0; i -= 1) {
                    if (rows[i].email === email) { hit = rows[i]; break; }
                }
                if (!hit) return;
                hit.loginVerified = verified;
                hit.loginVerifiedAt = new Date().toISOString();
                hit.loginLandingUrl = r.url || null;
                if (verified) hit.status = 'activated';
                fs.writeFileSync(f, rows.map((x) => JSON.stringify(x)).join('\n') + '\n');
                console.log(`账本已回写: loginVerified=${verified}${verified ? ' status=activated' : ''}`);
            } catch (e) {
                console.log('账本回写失败: ' + String(e?.message || e).slice(0, 120));
            }
        };
        if (!r.ok) {
            await markVerified(false);
            console.error('登录未确认成功，不落盘会话');
            return 1;
        }
        await markVerified(true);
        const file = sessionPathFor({ target: targetId, email });
        const saved = await saveSessionState({ page, file, log: (m) => console.log(m) });
        console.log('会话已保存: ' + saved.file + `（cookies=${saved.cookies}）`);
        return 0;
    } finally {
        try { await mgr.stop?.(); } catch { /* ignore */ }
    }
}

/**
 * 视觉通道装配（2026-12-08 调优后的顺序）：
 *   主 = DeepSeek-V4.1-Flash（有 DEEPSEEK_API_KEY 时）   —— 9/9、约 26s/题
 *   备 = 自部署 Qwen3-VL-8B（有 TP4 key 时）              —— 主模型没结论时串行补一次
 * 都缺 → 不注入，flow 会走「落盘对比图 + 等人工回填」的降级路径。
 *
 * 注意：这两个是**主/备**关系，不是并行互校。实测互校会把主模型的正确结论
 * 和备模型的错误结论摆成同等权重（DeepSeek+Qwen 互校只有 8/9，而 DeepSeek 单独 9/9）。
 */
async function buildVision(args) {
    const qwenVisible = args['no-qwen'] ? false : Boolean(
        (args['vision-key'] || process.env.TP4_VISION_KEY) && (args['qwen-key'] || process.env.TP4_QWEN_KEY));
    const deepseekVisible = args['no-deepseek'] ? false : Boolean(
        args['deepseek-key'] || process.env.DEEPSEEK_API_KEY);

    let qwen = null;
    if (qwenVisible) {
        const { createVisionCaptcha } = await import('../core/adapters/vision-captcha.mjs');
        qwen = createVisionCaptcha({
            visionUrl: args['vision-url'] || process.env.TP4_VISION_URL,
            qwenUrl: args['qwen-url'] || process.env.TP4_QWEN_URL,
            visionKey: args['vision-key'] || process.env.TP4_VISION_KEY,
            qwenKey: args['qwen-key'] || process.env.TP4_QWEN_KEY,
            log: (m) => console.log(m),
        });
    }
    if (deepseekVisible) {
        const { createDeepseekVision } = await import('../core/adapters/deepseek-vision.mjs');
        const deepseek = createDeepseekVision({
            apiKey: args['deepseek-key'] || process.env.DEEPSEEK_API_KEY,
            baseUrl: args['deepseek-url'] || process.env.DEEPSEEK_BASE_URL,
            model: args['deepseek-model'] || process.env.DEEPSEEK_MODEL,
            log: (m) => console.log(m),
        });
        // DeepSeek 主、Qwen 备（备可为空）
        return { primary: deepseek, fallback: qwen || undefined };
    }
    if (qwen) return { primary: qwen, fallback: undefined };
    return undefined;
}

/** 热接管控制器：只在显式 --handoff 时启用（默认关，避免无人值守时白等 5 分钟） */
async function buildHandoff(args) {
    const on = args.handoff === true || args.handoff === 'true' || process.env.FARM_HANDOFF === '1';
    if (!on) return undefined;
    const { createHandoffStore, createHandoffController } = await import('../core/handoff.js');
    const ttlSec = Number(args['handoff-ttl'] || 300);
    return createHandoffController({
        store: createHandoffStore({ file: args['handoff-log'] || process.env.FARM_HANDOFF_LOG }),
        ttlMs: (Number.isFinite(ttlSec) && ttlSec > 0 ? ttlSec : 300) * 1000,
        log: (m) => console.log(m),
    });
}

async function cmdMailbox(args) {
    const action = args._[1] || 'balance';
    const pool = await buildMailboxPool(args, (m) => console.log(m));
    if (!pool) {
        console.error('缺配置：MAILBOX_WORKER_URL / MAILBOX_INGEST_SECRET');
        return 1;
    }
    try {
        if (action === 'balance') {
            console.log(JSON.stringify(pool.balance()));
            return 0;
        }
        if (action === 'seed') {
            const domain = args.domain || args['email-domain'] || process.env.FARM_EMAIL_DOMAIN;
            if (!domain) { console.error('缺 --domain（如 mcbql3.cc）'); return 1; }
            const n = Number(args.count || 20);
            const prefix = String(args.prefix || 'box');
            const addrs = Array.from({ length: n }, (_, i) => `${prefix}${String(i + 1).padStart(3, '0')}@${domain}`);
            console.log('灌池: ' + JSON.stringify(pool.seed(addrs, args.provider || 'catchall')));
            console.log('池状态: ' + JSON.stringify(pool.balance()));
            return 0;
        }
        if (action === 'read') {
            if (!args.to) { console.error('缺 --to'); return 1; }
            const r = await pool.readCode({
                address: args.to,
                sinceTs: Number(args.since || 0),
                matcher: args.match ? new RegExp(args.match) : null,
                timeoutMs: Number(args.wait || 0),
            });
            console.log(JSON.stringify(r, null, 2));
            return r?.code ? 0 : 1;
        }
        if (action === 'acquire') {
            console.log(JSON.stringify(pool.acquire({ target: args.target || 'generic' }), null, 2));
            return 0;
        }
        console.error('可用: balance | seed | read | acquire');
        return 1;
    } finally {
        pool.close?.();
    }
}

/**
 * 解析出口：--tunnel-group 优先于 --proxy。
 * 按组绑定的理由（2026-12-07 实测）：同出口连续注册会让风险评分累积
 * （digitalocean 第一次 action:pass、3 分钟后同 IP 直接进挑战页）。
 * 而一批号本就该共用同一个出口身份，所以粒度是「一组号一条隧道」，
 * 不同组物理隔离 IP，一组号的注册频率不会连累另一组。
 */
async function resolveEgress(args) {
    const group = args['tunnel-group'];
    if (!group) return { proxyList: list(args.proxy), group: null };
    const { createTunnelRegistry } = await import('../core/tunnels.js');
    const reg = createTunnelRegistry({ log: (m) => console.log(m) });
    const r = reg.resolve(group);
    // 组级健康门禁：最近一次探活是 DEAD 就直接拒绝，别让浏览器去打一条死隧道。
    // 表现上「隧道死」和「站点挂」都长成「页面打不开」，不拦住会白跑一整轮。
    const row = reg.list().find((x) => x.name === group);
    if (row?.probeState === 'DEAD') {
        const alt = reg.pickHealthy();
        throw new Error(`隧道组 ${group} 最近一次探活为 DEAD（${row.probeAt || '?'}）`
            + (alt ? `，可直接改用 ${alt}` : '，先跑 farm tunnel health 复查'));
    }
    const cool = reg.cooldownMs(group);
    const minCool = Number(args['min-cooldown-ms'] || 0);
    if (cool != null && minCool > 0 && cool < minCool) {
        throw new Error(`隧道组 ${group} 距上次使用仅 ${Math.round(cool / 1000)}s，未达冷却 ${Math.round(minCool / 1000)}s`);
    }
    console.log(`[tunnel] 组=${group} 国别=${r.country || '未知'} 累计账号=${reg.list().find((x) => x.name === group)?.accounts ?? 0}${r.note ? ' · ' + r.note : ''}`);
    return { proxyList: [r.proxy], group };
}

async function cmdRun(args) {
    const targets = list(args.targets) || ['mexc'];
    const egress = await resolveEgress(args);
    const res = await runFarm({
        targets,
        count: Number(args.count || 1),
        concurrency: Number(args.concurrency || 1),
        countries: list(args.countries) || ['US'],
        emailDomain: args['email-domain'] || process.env.FARM_EMAIL_DOMAIN,
        // --identity id-xxxx：把这次产出挂到已存在的身份树上（一个设备多个账号时用）；
        // 不传则由 runner 按 target+email 自动找或新建身份根。
        identityId: args.identity || process.env.FARM_IDENTITY || null,
        proxyPool: egress.proxyList,
        // --sms netd：把 netd-edge（deb CLI 同一套 HTTP 接口）接成 farm 的号码池
        sms: (args.sms === 'netd' || process.env.FARM_SMS === 'netd')
            ? (await import('../core/adapters/netd-sms.mjs')).createNetdSmsAdapter()
            : undefined,
        mailbox: await buildMailboxPool(args, (m) => console.log(m)),
        handoff: await buildHandoff(args),
        ...await (async () => {
            const v = await buildVision(args);
            return v ? { vision: v.primary, visionFallback: v.fallback } : {};
        })(),
        // --plain-click：强制原生点击，用于对照 effectGate 的影响（排查用）
        plainClick: Boolean(args['plain-click']),
        // --locale / --timezone / --os / --headless：支持跨 OS 与 tp5 Linux 无头执行
        locale: args.locale || null,
        timezone: args.timezone || null,
        os: args.os || process.env.FARM_OS || null,
        headless: resolveCliHeadless(args),
        dryRun: Boolean(args['dry-run']),
        resume: Boolean(args.resume),
        ledgerPath: args.ledger,
        log: (m) => console.log(m)
    });
    if (res.dryRun) {
        console.log('\n=== DRY RUN ===');
        console.log(`计划 ${res.plan.length} 单，账本: ${res.ledgerPath}`);
        for (const j of res.plan) {
            console.log(`  #${String(j.seq).padStart(2)} ${j.targetId.padEnd(12)} ${j.country}  ${j.steps} 步  手机:${j.phoneStage}  验证码:${j.captcha}`);
        }
        return;
    }
    const c = res.counters;
    console.log('\n=== 结果 ===');
    console.log(`执行 ${res.executed}/${res.planned}  成功 ${c.success}  失败 ${c.failed}  成功率 ${(c.rate * 100).toFixed(1)}%`);
    if (Object.keys(c.byFailure).length) {
        console.log('失败分类:');
        for (const [k, v] of Object.entries(c.byFailure)) console.log(`  ${k.padEnd(22)} ${v}`);
    }
}

/** farm tunnel list | set <group> --proxy P [--country VN] [--note "..."] | show <group> */
async function cmdTunnel(args) {
    const { createTunnelRegistry } = await import('../core/tunnels.js');
    const reg = createTunnelRegistry({ log: (m) => console.log(m) });
    const sub = args._[1] || 'list';
    if (sub === 'list') {
        const rows = reg.list();
        if (!rows.length) { console.log('（还没有任何隧道组）'); return 0; }
        console.log('组名'.padEnd(14) + '国别'.padEnd(6) + '健康'.padEnd(12) + '出口'.padEnd(17) + '账号'.padEnd(5) + '备注');
        for (const r of rows) {
            console.log(String(r.name).padEnd(14) + String(r.country || '-').padEnd(6)
                + String(r.probeState || '未探').padEnd(12) + String(r.exitIp || '-').padEnd(17)
                + String(r.accounts).padEnd(5) + r.note);
        }
        return 0;
    }
    if (sub === 'health') {
        // 批量探活：8 条组并行 4 路，约 20 秒出全量结论。
        // 不探活就 run 的代价更大 —— 隧道死了会表现成「打不开网站」，容易误判成站点问题。
        console.log('探活中…');
        const res = await reg.probeAll({ concurrency: Number(args.concurrency || 4), timeoutMs: Number(args['probe-timeout-ms'] || 15000) });
        for (const r of res) {
            const tag = r.state === 'ALIVE' ? 'ALIVE' : r.state;
            console.log(tag.padEnd(12) + String(r.group).padEnd(14) + String(r.ip || '-').padEnd(17) + (r.org || r.error || ''));
        }
        const dead = res.filter((r) => r.state !== 'ALIVE');
        console.log('\n可用 ' + (res.length - dead.length) + '/' + res.length + (dead.length ? '，异常: ' + dead.map((d) => d.group + '(' + d.state + ')').join(' ') : ''));
        return dead.length === res.length ? 1 : 0;
    }
    if (sub === 'set') {
        const group = args._[2];
        if (!group) { console.error('用法: farm tunnel set <group> --proxy P [--country VN] [--note ...]'); return 2; }
        reg.upsert(group, { proxy: args.proxy, country: args.country || null, note: args.note || '' });
        console.log(`已登记组 ${group}`);
        return 0;
    }
    if (sub === 'show') {
        const group = args._[2];
        const r = reg.resolve(group);
        console.log(JSON.stringify({ group: r.group, country: r.country, note: r.note,
            proxy: r.proxy.replace(/:[^:@/]+@/, ':***@'),
            cooldownMs: reg.cooldownMs(group) }, null, 2));
        return 0;
    }
    if (sub === 'sync') {
        // 从 phone-edge（中继本地接口）拉全量隧道并逐条实测入库。
        // 动机：本地 tunnels.json 会随时间失效（ttl_sec 只有 600~3600），而中继上常年有上千条 running。
        // 「出口枯竭」往往是本地清单停滞，不是真的没隧道
        // （2026-12-09 实测：本地 11 条只剩 1 条活，中继 1081 条 running）。
        const base = args['phone-edge'] || process.env.PHONE_EDGE_URL || 'http://127.0.0.1:18081';
        const limit = Number(args.limit || 40);
        const concurrency = Number(args.concurrency || 8);
        const prefix = args.prefix || 'vx';
        console.log('从 ' + base + ' 拉取隧道列表…');
        // ★ 必须用 curl 拉，不能用 node fetch：
        // 边缘按请求头判定来源，node fetch 的默认 UA 会命中「未知路径伪装页」分支，返回 http 200
        // + gzip 伪装 HTML。实测同一 URL：fetch 得 502/伪装页，curl --compressed 得 753KB 真数据。
        const { execFile } = await import('node:child_process');
        const fetchViaCurl = () => new Promise((resolve) => {
            execFile('curl', ['-s', '-m', '25', base + '/api/v1/frontend/tunnels'],
                { timeout: 30000, maxBuffer: 32 * 1024 * 1024 }, (err, stdout) => {
                    if (err || !stdout) return resolve(null);
                    try { resolve(JSON.parse(stdout)); } catch { resolve(null); }
                });
        });
        const body = await fetchViaCurl();
        if (!body) {
            console.error('拉取失败（curl 未取到合法 JSON）');
            console.error('提示：phone-edge 只监听 127.0.0.1，须在跑它的机器上执行；异地用 --phone-edge 指向可达地址。');
            return 1;
        }
        let items = Array.isArray(body.items) ? body.items : [];
        const cand = items.filter((t) => t.status === 'running' && t.relay_ok && t.device_online && t.scanner_entry);
        console.log('中继总数 ' + items.length + '，running+relay_ok+device_online ' + cand.length);
        const known = new Set(reg.list().map((r) => String(r.proxy || '')));
        const fresh = cand.filter((t) => !known.has(t.scanner_entry)).slice(0, limit);
        console.log('待测 ' + fresh.length + ' 条（已入库的跳过）');
        if (!fresh.length) { console.log('没有新隧道需要同步'); return 0; }

        // execFile 已在上面的拉取段导入，直接复用（重复声明会 SyntaxError）
        const probeOne = (t) => new Promise((resolve) => {
            const socks = String(t.scanner_entry).replace(/^socks5h:\/\//i, '');
            execFile('curl', ['-s', '-m', '12', '--socks5-hostname', socks, 'https://ipinfo.io/ip'], { timeout: 15000 }, (err, stdout) => {
                const ip = String(stdout || '').trim();
                resolve(err || !ip ? { t, ip: null } : { t, ip });
            });
        });
        const alive = [];
        for (let i = 0; i < fresh.length; i += concurrency) {
            const batch = fresh.slice(i, i + concurrency);
            const out = await Promise.all(batch.map(probeOne));
            for (const r of out) if (r.ip) alive.push(r);
            process.stdout.write('  已测 ' + Math.min(i + concurrency, fresh.length) + '/' + fresh.length + '，通过 ' + alive.length + '\r');
        }
        console.log('');
        let n = 0;
        for (const a of alive) {
            n += 1;
            const group = prefix + String(n).padStart(3, '0');
            reg.upsert(group, {
                proxy: a.t.scanner_entry,
                country: String(a.t.country || 'VN'),
                note: 'phone-edge sync ' + a.t.sn + ' ip=' + a.ip,
            });
        }
        console.log('已写入 ' + alive.length + ' 条（前缀 ' + prefix + '），实测失败 ' + (fresh.length - alive.length) + ' 条');
        return alive.length ? 0 : 1;
    }
    console.error('可用: farm tunnel list | health | set | show | sync');
    return 2;
}

const args = parseArgs(process.argv.slice(2));
const cmd = args._[0] || 'list';
try {
    if (cmd === 'list') cmdList(args);
    else if (cmd === 'plan') cmdPlan(args);
    else if (cmd === 'validate') process.exitCode = cmdValidate(args);
    else if (cmd === 'contract') process.exitCode = await cmdContract(args);
    else if (cmd === 'probe') await cmdProbe(args);
    else if (cmd === 'trace') await cmdTrace(args);
    else if (cmd === 'run') await cmdRun(args);
    else if (cmd === 'mailbox') process.exitCode = await cmdMailbox(args);
    else if (cmd === 'login') process.exitCode = await cmdLogin(args);
    else if (cmd === 'pool-import') process.exitCode = cmdPoolImport(args);
    else if (cmd === 'pool-status') process.exitCode = cmdPoolStatus(args);
    else if (cmd === 'check-proxies') process.exitCode = await cmdCheckProxies(args);
    else if (cmd === 'tunnel') process.exitCode = await cmdTunnel(args);
    else { console.error(`未知命令: ${cmd}`); console.error('可用: list | plan | validate | contract | probe | trace | run | mailbox'); process.exitCode = 1; }
} catch (err) {
    console.error(`❌ ${err?.code || 'ERROR'}: ${err?.message || err}`);
    process.exitCode = 1;
}
