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
import { randomUUID } from 'node:crypto';
import { Ledger } from './ledger.js';
import { FlowRunner, FarmError, FAILURE, classifyError } from './flow.js';
import { resolveTarget, listTargets, SELECTORS } from './registry.js';
import { buildEnvSlice, parseCountryList } from './env-matrix.js';
import { generateIdentity } from './identity.js';
import { ProxyPool, isProxyTransportError, redactProxyUrl } from './proxy-pool.js';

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
 * 执行一个 job（支持出口掉线自动切换代理重试）
 */
async function runJob({ job, options, ledger, proxyPool, log }) {
    const target = resolveTarget(job.targetId);
    const profileId = `farm-${target.id}-${job.country.toLowerCase()}-${job.seq}-${randomUUID().slice(0, 8)}`;
    const env = buildEnvSlice({ country: job.country, profileId, index: job.seq });
    const identity = generateIdentity({ country: job.country, seed: profileId });
    identity.email = `${identity.localpart}@${options.emailDomain}`;

    const record = {
        profileId, targetId: target.id, sku: target.sku, country: job.country,
        email: identity.email, status: 'pending', failureCode: null, step: null,
        proxy: null, exitIp: null, attempts: 0, ms: 0
    };
    const started = Date.now();
    const maxProxySwitches = proxyPool ? Math.max(1, Number(options.maxProxySwitches ?? 3)) : 1;
    const triedProxyIds = new Set();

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

                log?.(`[${profileId}] 启动 Camoufox 环境 (${job.country}${lease ? `, exit=${lease.exitIp || redactProxyUrl(lease.url)}` : ', direct'})`);
                // 经代理启动时必须 geoip: false，避免 Camoufox 启动期拉出口 IP 报错 Failed to get IP address
                manager = await startProfile(profileId, lease ? lease.proxyString : null, {
                    os: env.os,
                    country: env.country,
                    locale: env.locale,
                    timezoneId: env.timezone,
                    geoip: options.geoip ?? (lease ? false : true),
                    humanize: true
                });

                const page = await manager.getPage();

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
                        mailbox: options.mailbox,
                        captcha: options.captcha,
                        captchaPolicy: options.captchaPolicy,
                        gotoTimeoutMs: options.gotoTimeoutMs,
                        human,
                        handlers,
                        log
                    }
                });

                await runner.run();
                if (proxyPool && lease) proxyPool.reportSuccess(lease);
                record.status = 'success';
                record.failureCode = null;
                record.error = undefined;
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
    const log = options.log || ((msg) => console.log(msg));

    for (const id of targets) resolveTarget(id);       // 提前校验目标存在

    let plan = buildPlan({ targets, count, countries });
    if (resume) {
        const done = ledger.succeededKeys();
        plan = plan.filter((j) => !done.has(`${j.targetId}:${j.country}`));
    }

    if (dryRun) {
        return { dryRun: true, plan, ledgerPath, counters: ledger.counters() };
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

    const queue = [...plan];
    const results = [];

    const worker = async () => {
        while (queue.length > 0) {
            if (signal?.aborted) return;
            const job = queue.shift();
            if (!job) return;
            try {
                const target = resolveTarget(job.targetId);
                const res = await runJob({
                    job,
                    options: { ...options, emailDomain, proxyPool },
                    ledger,
                    proxyPool: pool,
                    log
                });
                results.push(res);
                // 节流：按 target 的最小间隔
                const gap = options.noThrottle ? 0 : target.limits.minIntervalMs;
                if (gap > 0 && queue.length > 0) {
                    log?.(`  节流 ${Math.round(gap / 1000)}s（${target.id}）`);
                    await sleep(gap);
                }
            } catch (err) {
                log?.(`  调度异常: ${err?.message || err}`);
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
        proxyStats: pool ? pool.stats() : null,
        results,
        ledgerPath
    };
}

export { listTargets, resolveTarget, FAILURE, FarmError };
export default { runFarm, buildPlan, validateTargets };
