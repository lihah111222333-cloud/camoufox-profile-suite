/**
 * farm/core/runner.js
 * 批量注册编排：队列 + 并发 + 节流 + 环境绑定 + 落库 + resume
 *
 * 依赖注入点（全部可选，缺省时降级）：
 *   sms     { acquire({target,country}), waitCode({lease,timeoutMs}), release(lease) }
 *   mailbox { readCode({address,timeoutMs}) }
 *   captcha { solve({page,kind}) }
 */

import path from 'node:path';
import { appendFileSync, mkdirSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { Ledger } from './ledger.js';
import { FlowRunner, FarmError, FAILURE, classifyError } from './flow.js';
import { resolveTarget, listTargets, SELECTORS } from './registry.js';
import { buildEnvSlice, parseCountryList } from './env-matrix.js';
import { generateIdentity } from './identity.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** 规划阶段：只算不跑，用于 dry-run 与容量评估 */
export function buildPlan({ targets, count = 1, countries = ['US'] }) {
    const codes = parseCountryList(countries);
    const plan = [];
    let seq = 0;
    for (const id of targets) {
        const target = resolveTarget(id);
        for (let i = 0; i < count; i += 1) {
            const country = codes[seq % codes.length];
            plan.push({
                seq: seq++,
                targetId: target.id,
                sku: target.sku,
                tier: target.tier,
                country,
                phoneStage: target.phoneStage,
                captcha: target.captcha,
                signupUrl: target.signupUrl,
                steps: target.flow.length
            });
        }
    }
    return plan;
}

/** 校验 flow 里的选择器键是否都有定义 */
export function validateTargets(targetIds) {
    const problems = [];
    for (const id of targetIds) {
        const t = resolveTarget(id);
        for (const [i, step] of t.flow.entries()) {
            const keys = [];
            if (step.to) keys.push(...(Array.isArray(step.to) ? step.to : [step.to]));
            if (step.codeTo) keys.push(step.codeTo);
            for (const k of keys) {
                const custom = (t.selectors || {})[k];
                if (!custom && !SELECTORS[k]) problems.push(`${t.id} step#${i} 未定义选择器键: ${k}`);
            }
        }
    }
    return problems;
}

function pickProxy(proxyPool, index) {
    if (!Array.isArray(proxyPool) || proxyPool.length === 0) return null;
    return proxyPool[index % proxyPool.length];
}

/**
 * 执行一个 job
 */
async function runJob({ job, options, ledger, log }) {
    const target = resolveTarget(job.targetId);
    const profileId = `farm-${target.id}-${job.country.toLowerCase()}-${job.seq}-${randomUUID().slice(0, 8)}`;
    const env = buildEnvSlice({
        country: job.country,
        profileId,
        index: job.seq,
        locale: options.locale || null,
        timezone: options.timezone || null
    });
    const identity = generateIdentity({ country: job.country, seed: profileId });
    identity.email = `${identity.localpart}@${options.emailDomain}`;

    // 邮箱池优先：有池就租一个真 catch-all 地址，池空/未注入则退回随机地址（不阻断本单）
    let mailboxLease = null;
    if (options.mailbox?.acquire) {
        try {
            mailboxLease = options.mailbox.acquire({ target: target.id });
            identity.email = mailboxLease.address;
            identity.localpart = mailboxLease.address.split('@')[0];
            log?.(`[${profileId}] 邮箱池租借 ${mailboxLease.address}`);
        } catch (e) {
            log?.(`[${profileId}] 邮箱池无可用地址（${e?.code || e?.message}），退回随机地址 ${identity.email}`);
        }
    }

    // runner 要在 catch 里用（记录失败落点），所以声明必须在 try 之外
    let runner = null;
    const record = {
        profileId, targetId: target.id, sku: target.sku, country: job.country,
        email: identity.email, status: 'pending', failureCode: null, step: null, ms: 0
    };
    const started = Date.now();
    let manager = null;

    try {
        const { createAndStartProfile } = await import('../../src/camoufox/profile.js');
        log?.(`[${profileId}] 启动 Camoufox 环境 (${job.country})`);
        // Firefox 不认 socks5h：远端 DNS 要靠 prefs 打开，否则 figma.com 在本地解析失败，
        // 表现是 goto 60s 超时（不是站点拒绝、也不是隧道不可用）。
        const rawProxy = pickProxy(options.proxyPool, job.seq);
        const proxy = rawProxy ? String(rawProxy).replace(/^socks5h:\/\//i, 'socks5://') : null;
        if (proxy) log?.(`[${profileId}] 出口: ${String(proxy).replace(/:[^:@/]+@/, ':***@')}`);

        manager = await createAndStartProfile(profileId, proxy, {
            os: env.os,
            // 关掉 geoip 推断：本机出口经代理常常不在目标国（实测 US 单实际出口日本），
            // Camoufox 会据此把语言设成日文，页面返回「メールアドレスで続行」，
            // 英文选择器全部失配，最终报成「按钮不可点」。语言/时区一律由目标国别显式给定。
            geoip: false,
            locale: env.locale,
            timezoneId: env.timezone,
            // camoufox 自带的 humanize 层不走原生 Playwright 事件链：它把 page/element 包成
            // Actions，click 在 measure→here 处抛 "(intermediate value) is not iterable"，
            // 异常被上游 catch 吞掉后降级成"直接写值"，受控组件（React）收不到 onChange，
            // 表现为「值写对了但按钮一直 disabled」。实测：humanize=false 时按钮 enabled。
            // 人工节奏改由 flow.typeInto → human-behavior.humanType 承担（原生 ElementHandle.type）。
            humanize: false,
            firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
            // WebGL renderer 去破绽。
            //
            // camoufox 的指纹预设库里 284 条 renderer 全部以 ", or similar" 结尾
            // (dist/data-files/fingerprint-presets-v150.json)；它把这个后缀当模糊化，
            // 但真实浏览器永远不会返回这种字符串 —— 任何读 UNMASKED_RENDERER_WEBGL 的
            // 检测脚本一眼就能认出这是 camoufox，而且这个标记是所有 profile 共用的。
            //
            // 实测 2026-12-07：不覆盖时 renderer 形如
            //   "ANGLE (NVIDIA, NVIDIA GeForce GTX 980 Direct3D11 vs_5_0 ps_5_0), or similar"
            // 用 config 覆盖后变成干净的真实形态
            //   "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
            // 覆盖键名来自 camoufox/dist/fingerprints.js:1203 config["webGl:renderer"]。
            // config 覆盖单独验证过有效（renderer 破绽消除），但接进 runner 后
            // createAndStartProfile 直接抛「Camoufox profile initialization failed」，
            // 二分测试里同样的 config 参数却能正常启动 —— 差异待定位（可能与 farm 传入的
            // profileId 形态或 env 组合有关）。先按「已验证路径不得被未验证实现破坏」的原则
            // 回退，避免把 digitalocean/outlook 的启动一起打挂。
            ...(env.webglConfig ? { config: env.webglConfig } : {})
        });

        const page = await manager.getPage();
        // 站点按 Accept-Language 本地化时，英文选择器会在越南/日本出口下全部失配。
        // locale 只影响 navigator.language，请求头必须单独钉。
        try { await page.context().setExtraHTTPHeaders({ 'Accept-Language': 'en-US,en;q=0.9' }); } catch { /* 忽略 */ }

        // warmup：先访问无关页面，产生正常轨迹
        if (target.warmup?.pages > 0) {
            const { humanScroll, simulateReading } = await import('../../src/utils/human-behavior.js');
            try {
                await page.goto('https://example.com', { waitUntil: 'domcontentloaded', timeout: 30000 });
                for (let i = 0; i < target.warmup.pages; i += 1) {
                    await humanScroll(page, {}).catch(() => {});
                    await simulateReading(page, {}).catch(() => {});
                    await sleep(target.warmup.dwellMs[0] + Math.random() * (target.warmup.dwellMs[1] - target.warmup.dwellMs[0]));
                }
            } catch { /* warmup 失败不阻断 */ }
        }

        const human = await import('../../src/utils/human-behavior.js').catch(() => null);

        // 专用 handler：Google 复用仓库已有的分步流程，不在 farm 里重写
        const handlers = {
            gmail: async ({ page: p2, identity: id }) => {
                const { createGmailAccount } = await import('../../src/gmail/creator.js');
                return createGmailAccount(p2, {
                    firstName: id.firstName,
                    lastName: id.lastName,
                    username: id.localpart,
                    password: id.password,
                    email: id.email
                }, { profile: manager });
            }
        };
        // 这行原本是 try 内的 const，catch 引用它会抛 ReferenceError，
        // 把真实失败原因盖成「调度异常: runner is not defined」（2026-12-07 实测踩到，
        // 一单被误报成 UNKNOWN）。现由外层 let 承载，catch 里仍能读 currentStep。
        runner = new FlowRunner({
            page, target, env, identity,
            deps: {
                sms: options.sms,
                mailbox: options.mailbox,
                handoff: options.handoff,
                // 视觉模型：只用于「看得见的那一类」挑战；PoW/行为型由 flow 内部短路转人工
                vision: options.vision,
                // 单变量对照开关：true 时强制原生点击，绕过 effectGate
                plainClick: options.plainClick,
                // 远端带来的另一套邮箱池（IMAP/HTTP 通道），与本地的 adapters/mailbox-pool 并存：
                // 本地那套走 Cloudflare Worker+KV，这套走 IMAP/HTTP 自助邮箱，按需注入
                emailPool: options.emailPool,
                captcha: options.captcha,
                captchaPolicy: options.captchaPolicy,
                human,
                handlers,
                log
            }
        });

        // 接管需要这些上下文：profileId 用于人工定位窗口，exitProxy 用于确认出口没被换掉
        runner.vars.jobId = profileId;
        runner.vars.profileId = profileId;
        runner.vars.exitProxy = proxy ? String(proxy).replace(/:[^:@/]+@/, ':***@') : '(直连)';

        await runner.run();
        record.status = 'success';
        log?.(`[${profileId}] 成功`);
        // 账号必须落盘：密码是 generateIdentity 按 profileId 派生出来的，
        // 只留在账本里等于"能复现但没人记得"，规则一改账号就废。
        try {
            const dir = path.join(process.cwd(), 'accounts');
            mkdirSync(dir, { recursive: true });
            const account = {
                ts: new Date().toISOString(),
                target: target.id,
                email: identity.email,
                password: identity.password,
                fullName: identity.fullName,
                country: job.country,
                profileId,
                // 登录方式必须显式标注：notion 走邮件链接/验证码登录，注册时设的密码对它无效；
                // 不标清楚，后续登录器会拿着无用密码反复失败。
                authMethod: target.loginMode === 'emailLink' ? 'email_link' : (target.loginMode === 'emailOtp' ? 'email_otp' : 'password'),
                twoFactor: null,          // farm 目前没有 2FA 步骤，字段留位便于后续对齐"
                exitProxy: proxy ? String(proxy).replace(/:[^:@/]+@/, ':***@') : '(直连)',
            };
            appendFileSync(path.join(dir, `${target.id}.jsonl`), JSON.stringify(account) + '\n');
            log?.(`[${profileId}] 账号已写入 accounts/${target.id}.jsonl`);
        } catch (e) {
            log?.(`[${profileId}] 账号落盘失败: ${e?.message || e}`);
        }
        if (mailboxLease) options.mailbox.commit?.({ leaseId: mailboxLease.leaseId, target: target.id, status: 'bound' });
    } catch (err) {
        record.status = 'failed';
        record.failureCode = classifyError(err);
        record.error = String(err?.message || err).slice(0, 300);
        // 落点是排查第一要素：只记 failureCode 不记「挂在哪一步」，事后只能靠时间猜。
        // 2026-12-07 外部复核指出账本 step 字段一直是 null。
        record.step = err?.step || runner?.currentStep || null;
        log?.(`[${profileId}] 失败 ${record.failureCode}: ${record.error}`);
        // 失败一律先释放租约（地址可复用），死亡判定交给 noteFailure 的门禁：
        // 单次收不到码只记账；只有「读信通道正常 + 原始来信 0 + 跨≥2 目标连续≥3 次」才判死。
        if (mailboxLease) {
            if (record.failureCode === 'EMAIL_CODE_REQUIRED' && options.mailbox?.noteFailure) {
                const verdict = options.mailbox.noteFailure({
                    address: identity.email, target: target.id, evidence: err?.evidence || null,
                });
                log?.(`[${profileId}] 邮箱健康评估: ${verdict.reason} streak=${verdict.streak ?? '-'} targets=${(verdict.targets || []).length}${verdict.dead ? ' → dead' : ' → 保留'}`);
            }
            options.mailbox.commit?.({ leaseId: mailboxLease.leaseId, target: target.id, status: 'released' });
        }
    } finally {
        record.ms = Date.now() - started;
        record.profileId = profileId;
        ledger.append(record);
        if (manager?.stop) {
            try { await manager.stop(); } catch { /* 关闭失败不影响结论 */ }
        }
    }
    return record;
}

/**
 * @param {object} options
 * @param {string[]} options.targets      目标 id 列表
 * @param {number}  [options.count=1]     每个目标跑几单
 * @param {number}  [options.concurrency=1]
 * @param {string[]} [options.countries=['US']]
 * @param {string}  [options.emailDomain] catch-all 域名
 * @param {string[]} [options.proxyPool]
 * @param {boolean} [options.dryRun=false]
 * @param {boolean} [options.resume=false] 跳过账本里已成功的 (target,country)
 * @param {string}  [options.ledgerPath]
 * @param {AbortSignal} [options.signal]
 */
export async function runFarm(options = {}) {
    const {
        targets = ['mexc'],
        count = 1,
        concurrency = 1,
        countries = ['US'],
        requireProxy = process.env.FARM_REQUIRE_PROXY === '1',
        emailDomain = process.env.FARM_EMAIL_DOMAIN || 'example.com',
        proxyPool = null,
        emailPool = null,
        emailPoolPath = process.env.FARM_EMAIL_POOL_PATH || null,
        dryRun = false,
        resume = false,
        signal
    } = options;

    const ledgerPath = options.ledgerPath
        || path.join(process.cwd(), 'farm', 'state', 'ledger.jsonl');
    const ledger = new Ledger(ledgerPath);
    const log = options.log || ((msg) => console.log(msg));

    for (const id of targets) resolveTarget(id);       // 提前校验目标存在

    // 出口纪律：注册类任务必须经手机隧道。没给代理就直连，等于用本机出口去撞站点风控，
    // 既污染结论（地域/风控现象会被误记成站点行为），也不符合「自有蜂窝出口」的设计前提。
    const noProxy = !Array.isArray(proxyPool) || proxyPool.length === 0;
    if (requireProxy && noProxy) {
        const err = new Error('已要求走代理（--require-proxy / FARM_REQUIRE_PROXY=1），但未提供 --proxy，拒绝直连运行');
        err.code = 'PROXY_REQUIRED';
        throw err;
    }
    if (noProxy && !dryRun) {
        log?.('⚠️ 未提供 --proxy：本次走本机出口（只适合链路验证；生产注册必须走隧道）');
    }

    let plan = buildPlan({ targets, count, countries });
    if (resume) {
        const done = ledger.succeededKeys();
        plan = plan.filter((j) => !done.has(`${j.targetId}:${j.country}`));
    }

    if (dryRun) {
        return { dryRun: true, plan, ledgerPath, counters: ledger.counters() };
    }

    const queue = [...plan];
    const results = [];

    const worker = async () => {
        while (queue.length > 0) {
            if (signal?.aborted) return;
            const job = queue.shift();
            if (!job) return;
            try {
                const target = resolveTarget(job.targetId);
                const res = await runJob({ job, options: { ...options, emailDomain, proxyPool }, ledger, log });
                results.push(res);
                // 节流：按 target 的最小间隔
                const gap = target.limits.minIntervalMs;
                if (gap > 0 && queue.length > 0) {
                    log?.(`  节流 ${Math.round(gap / 1000)}s（${target.id}）`);
                    await sleep(gap);
                }
            } catch (err) {
                // 只打 message 会把「runner is not defined」这类 ReferenceError 的
                // 出错位置完全藏掉（2026-12-07 实测踩到，查了半天找不到源头）。
                log?.(`  调度异常: ${err?.message || err}`);
                if (process.env.FARM_DEBUG_JOBS) log?.(String(err?.stack || '').split('\n').slice(0, 6).join('\n'));
            }
        }
    };

    const lanes = Math.max(1, Math.min(concurrency, plan.length || 1));
    await Promise.all(Array.from({ length: lanes }, worker));

    return {
        dryRun: false,
        planned: plan.length,
        executed: results.length,
        counters: ledger.counters(),
        results,
        ledgerPath
    };
}

export { listTargets, resolveTarget, FAILURE, FarmError };
export default { runFarm, buildPlan, validateTargets };
