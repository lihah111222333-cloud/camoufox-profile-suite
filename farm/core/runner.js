/**
 * farm/core/runner.js
 * 批量注册编排：队列 + 并发 + 节流 + 环境绑定 + 落库 + resume
 *
 * 依赖注入点（全部可选，缺省时降级）：
 *   sms     { acquire({target,country}), waitCode({lease,timeoutMs}), release(lease) }
 *   mailbox { readCode({address,timeoutMs}) }
 *   captcha { solve({page,kind}) }
 */

import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { Ledger } from './ledger.js';
import { FlowRunner, FarmError, FAILURE, classifyError } from './flow.js';
import { resolveTarget, listTargets, SELECTORS } from './registry.js';
import { buildEnvSlice, parseCountryList } from './env-matrix.js';
import { generateIdentity } from './identity.js';
import { ProxyPool, isProxyTransportError, redactProxyUrl } from './proxy-pool.js';
import { EmailPool, EMAIL_POOL_PROVIDERS, buildSelfEmailAddress, normalizeEmailProvider } from './email-pool.js';
import { createPoolMailbox } from './mailbox.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * 把邮箱池中持久化下来的 storage-state.json 里的有效 cookie 注入当前隔离的 BrowserContext。
 * 注意：Camoufox 客户端刻意屏蔽了 contextOptions.storageState 以保障 profile 隔离，
 * 因此 Stage 2 通过 context.addCookies() 显式导入邮箱会话 cookie，不破坏 Camoufox 边界。
 */
async function hydrateEmailPoolSession(page, storageStatePath, log) {
    if (!storageStatePath || !fs.existsSync(storageStatePath)) return 0;
    const context = typeof page?.context === 'function' ? page.context() : null;
    if (!context || typeof context.addCookies !== 'function') return 0;
    try {
        const raw = JSON.parse(fs.readFileSync(storageStatePath, 'utf8'));
        const cookies = Array.isArray(raw?.cookies)
            ? raw.cookies.filter((c) => c && typeof c.name === 'string' && typeof c.value === 'string' && typeof c.domain === 'string')
            : [];
        if (cookies.length === 0) return 0;
        await context.addCookies(cookies);
        return cookies.length;
    } catch (err) {
        log?.(`[email-pool] 加载 storageState cookie 失败: ${String(err?.message || err).slice(0, 120)}`);
        return 0;
    }
}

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
            if (step.ifPresent) keys.push(step.ifPresent);
            if (step.codeTo) keys.push(step.codeTo);
            if (step.sendTrigger) keys.push(step.sendTrigger);
            if (typeof step.submit === 'string') keys.push(step.submit);
            for (const k of keys) {
                const custom = (t.selectors || {})[k];
                if (!custom && !SELECTORS[k]) problems.push(`${t.id} step#${i} 未定义选择器键: ${k}`);
            }
        }
    }
    return problems;
}

function ensureEmailPool(options) {
    if (options.emailPool instanceof EmailPool) return options.emailPool;
    const poolPath = options.emailPoolPath
        || process.env.FARM_EMAIL_POOL_PATH
        || path.join(process.cwd(), 'farm', 'state', 'email-pool.jsonl');
    return new EmailPool(poolPath);
}

/** 构造代理池实例：支持传入已有 ProxyPool 或字符串/对象数组 */
function ensureProxyPool(proxyPool, { proxyProbe, proxyHealthTtlMs, proxyCooldownMs, minHealthyProxies, log }) {
    if (!proxyPool) return null;
    if (proxyPool instanceof ProxyPool) return proxyPool;
    if (Array.isArray(proxyPool) && proxyPool.length > 0) {
        return new ProxyPool({
            proxies: proxyPool,
            probe: proxyProbe,
            healthCheckTtlMs: proxyHealthTtlMs,
            cooldownMs: proxyCooldownMs,
            minHealthy: minHealthyProxies ?? 3,
            log
        });
    }
    return null;
}

/**
 * 执行一个 job（支持出口掉线自动切换代理重试、Stage 1 邮箱入池与 Stage 2 借号消费）
 */
async function runJob({ job, options, ledger, proxyPool, emailPool, log }) {
    const target = resolveTarget(job.targetId);
    const isSelfEmailTarget = target.emailMode === 'self' || EMAIL_POOL_PROVIDERS.has(target.id);
    const profileId = `farm-${target.id}-${job.country.toLowerCase()}-${job.seq}-${randomUUID().slice(0, 8)}`;
    const env = buildEnvSlice({ country: job.country, profileId, index: job.seq });
    const identity = generateIdentity({ country: job.country, seed: profileId });

    // 决定邮箱来源：
    //   1) Stage 1（google/outlook/proton/zoho/chatgpt）：自己生成邮箱，成功后写入邮箱池
    //   2) Stage 2（其他业务站）：优先从邮箱池借用未注册过本站的邮箱；
    //      若显式指定了 catch-all 域名且邮箱池未开启/为空且未强制要求池，则退回 catch-all
    let leasedEmail = null;
    let emailSource = 'catchall';
    if (isSelfEmailTarget) {
        identity.email = buildSelfEmailAddress(target.id, identity.localpart) || `${identity.localpart}@gmail.com`;
        emailSource = 'self';
    } else if (emailPool && (options.useEmailPool !== false)) {
        leasedEmail = emailPool.acquire({
            targetId: target.id,
            country: job.country,
            providers: options.emailPoolProviders
        });
        if (leasedEmail) {
            identity.email = leasedEmail.email;
            identity.emailAccount = leasedEmail;
            emailSource = `pool:${leasedEmail.provider}`;
        } else if (options.emailDomain && options.emailDomain !== 'example.com') {
            identity.email = `${identity.localpart}@${options.emailDomain}`;
            emailSource = 'catchall';
        } else {
            const record = {
                profileId, targetId: target.id, sku: target.sku, country: job.country,
                email: null, emailSource: 'pool:empty', status: 'failed',
                failureCode: FAILURE.EMAIL_CODE_REQUIRED,
                error: `邮箱池中没有未用于 ${target.id} 的可用邮箱（请先执行 stage-1 注册邮箱池：node farm/bin/farm.mjs pool-seed 或 pool-import）`,
                attempts: 0, ms: 0
            };
            ledger.append(record);
            log?.(`[${profileId}] 失败 ${record.failureCode}: ${record.error}`);
            return record;
        }
    } else {
        identity.email = `${identity.localpart}@${options.emailDomain}`;
    }

    const record = {
        profileId, targetId: target.id, sku: target.sku, country: job.country,
        email: identity.email, emailSource, status: 'pending', failureCode: null, step: null,
        proxy: null, exitIp: null, attempts: 0, ms: 0
    };
    const started = Date.now();
    const maxProxySwitches = proxyPool ? Math.max(1, Number(options.maxProxySwitches ?? 3)) : 1;
    const triedProxyIds = new Set();

    // 若从邮箱池借到了账号，用复合 mailbox 适配器包装（支持账号自有 IMAP + 同浏览器 Webmail 读码 + fallback）
    const effectiveMailbox = leasedEmail
        ? createPoolMailbox({ emailPool, fallbackMailbox: options.mailbox || null, log })
        : options.mailbox;

    try {
        for (let attempt = 1; attempt <= maxProxySwitches; attempt += 1) {
            record.attempts = attempt;
            let lease = null;
            let manager = null;

            if (proxyPool) {
                lease = await proxyPool.acquire({
                    country: job.country,
                    excludeIds: triedProxyIds,
                    verify: options.verifyProxy !== false
                });
                if (!lease) {
                    throw new FarmError(
                        FAILURE.NAV_FAILED,
                        `无可用健康出口（已排除 ${triedProxyIds.size} 条，country=${job.country}）`
                    );
                }
                triedProxyIds.add(lease.id);
                record.proxy = redactProxyUrl(lease.url);
                record.exitIp = lease.exitIp || null;
            }

            let transportFailed = false;
            try {
                const startProfile = options.startProfile || (async (id, proxy, opts) => {
                    const { createAndStartProfile } = await import('../../src/camoufox/profile.js');
                    return createAndStartProfile(id, proxy, opts);
                });

                // Camoufox 0.5.10-beta.2 的内置 myuri humanize 与 Playwright 1.62 viewport() 存在兼容性崩溃，
                // 拟人鼠标/打字统一由仓库的 src/utils/human-behavior.js 驱动，因此默认关闭 Camoufox 内置 humanize。
                const launchOpts = {
                    os: env.os,
                    country: env.country,
                    locale: env.locale,
                    timezoneId: env.timezone,
                    geoip: options.geoip ?? false,
                    humanize: options.camoufoxHumanize ?? false
                };

                log?.(`[${profileId}] 启动 Camoufox 环境 (${job.country}, email=${emailSource}${lease ? `, exit=${lease.exitIp || redactProxyUrl(lease.url)}` : ', direct'})`);
                manager = await startProfile(profileId, lease ? lease.proxyString : null, launchOpts);

                const page = await manager.getPage();

                // 若借用的邮箱带有 Stage 1 落盘的 storageState，把其 cookie 注入当前隔离 context，便于同浏览器读 Webmail OTP
                if (leasedEmail?.storageStatePath) {
                    const loadedCookies = await hydrateEmailPoolSession(page, leasedEmail.storageStatePath, log);
                    if (loadedCookies > 0) {
                        log?.(`[${profileId}] 已注入邮箱池会话 cookie (${loadedCookies} 条)`);
                    }
                }

                // warmup：先访问无关页面，产生正常轨迹
                if (target.warmup?.pages > 0 && !options.skipWarmup) {
                    const { humanScroll, simulateReading } = await import('../../src/utils/human-behavior.js');
                    try {
                        await page.goto('https://example.com', { waitUntil: 'domcontentloaded', timeout: Number(options.gotoTimeoutMs || 90_000) });
                        for (let i = 0; i < target.warmup.pages; i += 1) {
                            await humanScroll(page, {}).catch(() => {});
                            await simulateReading(page, {}).catch(() => {});
                            await sleep(target.warmup.dwellMs[0] + Math.random() * (target.warmup.dwellMs[1] - target.warmup.dwellMs[0]));
                        }
                    } catch (warmupErr) {
                        if (lease && isProxyTransportError(warmupErr)) {
                            throw warmupErr;
                        }
                        /* 非代理掉线的 warmup 失败不阻断 */
                    }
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
                    },
                    ...(options.handlers || {})
                };

                const runner = new FlowRunner({
                    page, target, env, identity,
                    deps: {
                        sms: options.sms,
                        mailbox: effectiveMailbox,
                        captcha: options.captcha,
                        captchaPolicy: options.captchaPolicy,
                        gotoTimeoutMs: options.gotoTimeoutMs,
                        human,
                        handlers,
                        log
                    }
                });

                try {
                    await runner.run();
                } catch (runErr) {
                    record.step = runner.currentStep || record.step;
                    try {
                        if (typeof page?.url === 'function') record.lastUrl = page.url();
                    } catch { /* ignore */ }
                    throw runErr;
                }
                record.step = runner.currentStep || 'done';
                try {
                    if (typeof page?.url === 'function') record.lastUrl = page.url();
                } catch { /* ignore */ }
                if (proxyPool && lease) proxyPool.reportSuccess(lease);
                record.status = 'success';
                record.failureCode = null;
                record.error = undefined;

                // Stage 1 邮箱目标成功 → 先显式落盘 storageState，再写入邮箱池供 Stage 2 消费
                if (isSelfEmailTarget && emailPool && EMAIL_POOL_PROVIDERS.has(target.id)) {
                    let storageStatePath = manager?.storageStatePath || null;
                    if (typeof manager?.saveStorageState === 'function') {
                        try {
                            const saved = await manager.saveStorageState();
                            if (saved) storageStatePath = saved;
                        } catch (saveErr) {
                            log?.(`[${profileId}] 保存 storageState 失败: ${String(saveErr?.message || saveErr).slice(0, 120)}`);
                        }
                    }
                    const provider = normalizeEmailProvider(target.id, identity.email);
                    emailPool.addAccount({
                        email: identity.email,
                        password: identity.password,
                        provider,
                        country: job.country,
                        profileId,
                        storageStatePath,
                        proxy: record.proxy || null
                    });
                    log?.(`[${profileId}] 已入邮箱池: ${identity.email} (${provider}, ${job.country})`);
                }
                log?.(`[${profileId}] 成功`);
                break;
            } catch (err) {
                transportFailed = Boolean(lease && isProxyTransportError(err));
                if (proxyPool && lease) {
                    if (transportFailed) {
                        proxyPool.reportFailure(lease, err?.message || 'proxy_transport_error', { immediate: true });
                    } else {
                        proxyPool.release(lease);
                    }
                }
                if (transportFailed && attempt < maxProxySwitches) {
                    log?.(`[${profileId}] 出口掉线 (${String(err?.message || err).slice(0, 120)})，切换下一条健康出口重试 (${attempt + 1}/${maxProxySwitches})`);
                    continue;
                }
                throw err;
            } finally {
                if (manager?.stop) {
                    try { await manager.stop(); } catch { /* 关闭失败不影响结论 */ }
                }
            }
        }
    } catch (err) {
        record.status = 'failed';
        record.failureCode = classifyError(err);
        record.error = String(err?.message || err).slice(0, 300);
        log?.(`[${profileId}] 失败 ${record.failureCode}: ${record.error}`);
    } finally {
        if (leasedEmail && emailPool) {
            emailPool.release(leasedEmail.email, {
                targetId: target.id,
                succeeded: record.status === 'success'
            });
        }
        record.ms = Date.now() - started;
        record.profileId = profileId;
        ledger.append(record);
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
        emailDomain = process.env.FARM_EMAIL_DOMAIN || 'example.com',
        proxyPool = null,
        dryRun = false,
        resume = false,
        signal
    } = options;

    const ledgerPath = options.ledgerPath
        || path.join(process.cwd(), 'farm', 'state', 'ledger.jsonl');
    const ledger = new Ledger(ledgerPath);
    const emailPool = ensureEmailPool(options);
    const log = options.log || ((msg) => console.log(msg));

    for (const id of targets) resolveTarget(id);       // 提前校验目标存在

    let plan = buildPlan({ targets, count, countries });
    // 两阶段排序：若同一批里既含邮箱池目标（google/outlook/proton/zoho）又含其他业务站，
    // 自动把邮箱池目标排到最前面先跑，确保产出的邮箱立即可供后续站点消费
    const isPoolSeedJob = (j) => EMAIL_POOL_PROVIDERS.has(j.targetId);
    const seedJobs = plan.filter(isPoolSeedJob);
    const appJobs = plan.filter((j) => !isPoolSeedJob(j));
    if (seedJobs.length > 0 && appJobs.length > 0) {
        plan = [...seedJobs, ...appJobs].map((j, idx) => ({ ...j, seq: idx }));
    }

    if (resume) {
        const done = ledger.succeededKeys();
        plan = plan.filter((j) => !done.has(`${j.targetId}:${j.country}`));
    }

    if (dryRun) {
        return {
            dryRun: true,
            plan,
            ledgerPath,
            emailPoolStats: emailPool.stats(),
            counters: ledger.counters()
        };
    }

    const pool = ensureProxyPool(proxyPool, {
        proxyProbe: options.proxyProbe,
        proxyHealthTtlMs: options.proxyHealthTtlMs,
        proxyCooldownMs: options.proxyCooldownMs,
        minHealthyProxies: options.minHealthyProxies,
        log
    });
    if (pool && options.preflightProxies !== false) {
        const st = await pool.checkAll({ concurrency: Math.min(4, Math.max(1, pool.size())) });
        log?.(`[proxy-pool] 启动探活完成: 健康 ${st.healthy}/${st.total}，冷却 ${st.cooldown}`);
    }

    const results = [];
    const lastFinishByTarget = new Map(); // 仅对同一 targetId 施加最小间隔，不阻塞不同站点

    const runStage = async (stageJobs, stageLabel) => {
        if (stageJobs.length === 0) return;
        log?.(`[farm] 开始 ${stageLabel}（${stageJobs.length} 单）`);
        const queue = [...stageJobs];
        const worker = async () => {
            while (queue.length > 0) {
                if (signal?.aborted) return;
                const job = queue.shift();
                if (!job) return;
                try {
                    const target = resolveTarget(job.targetId);
                    const gap = options.noThrottle ? 0 : target.limits.minIntervalMs;
                    const lastAt = lastFinishByTarget.get(target.id);
                    if (gap > 0 && lastAt) {
                        const waitMs = gap - (Date.now() - lastAt);
                        if (waitMs > 0) {
                            log?.(`  同站节流 ${Math.round(waitMs / 1000)}s（${target.id}）`);
                            await sleep(waitMs);
                        }
                    }
                    const res = await runJob({
                        job,
                        options: { ...options, emailDomain, proxyPool },
                        ledger,
                        proxyPool: pool,
                        emailPool,
                        log
                    });
                    results.push(res);
                    lastFinishByTarget.set(target.id, Date.now());
                } catch (err) {
                    log?.(`  调度异常: ${err?.message || err}`);
                }
            }
        };
        const lanes = Math.max(1, Math.min(concurrency, stageJobs.length || 1));
        await Promise.all(Array.from({ length: lanes }, worker));
    };

    // 严格串行两个阶段：先跑完 Stage 1（注册邮箱池），再跑 Stage 2（用邮箱池注册其他站）
    const stage1 = plan.filter(isPoolSeedJob);
    const stage2 = plan.filter((j) => !isPoolSeedJob(j));
    await runStage(stage1, 'Stage 1 · 邮箱池注册');
    await runStage(stage2, 'Stage 2 · 用邮箱池注册业务站');

    return {
        dryRun: false,
        planned: plan.length,
        executed: results.length,
        counters: ledger.counters(),
        proxyStats: pool ? pool.stats() : null,
        emailPoolStats: emailPool.stats(),
        results,
        ledgerPath
    };
}

export { listTargets, resolveTarget, FAILURE, FarmError };
export default { runFarm, buildPlan, validateTargets };
